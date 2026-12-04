use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    task::Waker,
    time::Duration,
};

use super::{
    dns::{SimDns, ToSimSocketAddrs},
    endpoint::{self, EndpointSlot},
    ipvs::{IpvsScheduler, ServiceAddr, SimIpvs},
    tcp::{self, ConnKey, ListenerSlot, Side, TcpConfig, TcpConn, TcpTimer},
    udp::{self, UdpSlot},
    unix::{self, UnixDgramSlot, UnixListenerSlot, UnixPath, UnixStreamSlot},
};
use crate::{
    clock::{Clock, SimClock},
    entropy::SimRng,
    node::{NodeId, NodeState},
    plugin::current_node_id,
};

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DEFAULT_NODE_INDEX: usize = 0x00FF_FFFD;

pub fn try_default_node_ip(index: usize) -> io::Result<IpAddr> {
    if index > MAX_DEFAULT_NODE_INDEX {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            "default node ip exhausted",
        ));
    }
    let base = u32::from_be_bytes([10, 0, 0, 1]);
    Ok(IpAddr::V4(Ipv4Addr::from(base + index as u32)))
}

pub fn default_node_ip(index: usize) -> IpAddr {
    try_default_node_ip(index).expect("index within default node range")
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointId(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundFrame {
    pub from: EndpointId,
    pub payload: Vec<u8>,
}

pub trait FrameTransport: Send + Sync + std::fmt::Debug {
    fn send_frame(&self, from: &EndpointId, to: &EndpointId, payload: &[u8]) -> io::Result<()>;
    fn poll_frames(&self, local: &EndpointId) -> io::Result<Vec<InboundFrame>>;
}

#[derive(Debug, Default)]
struct TcpInner {
    listeners: BTreeMap<String, TcpListener>,
}

pub struct OsTcpFrameTransport {
    inner: Mutex<TcpInner>,
}

impl OsTcpFrameTransport {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(TcpInner::default()),
        }
    }

    pub fn bind(&self, endpoint: &EndpointId) -> io::Result<SocketAddr> {
        let addr = parse_addr(endpoint)?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        self.inner
            .lock()
            .expect("tcp transport")
            .listeners
            .insert(endpoint.0.clone(), listener);
        Ok(bound)
    }

    pub fn bind_ephemeral(&self) -> io::Result<EndpointId> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let id = EndpointId(addr.to_string());
        self.inner
            .lock()
            .expect("tcp transport")
            .listeners
            .insert(id.0.clone(), listener);
        Ok(id)
    }
}

impl Default for OsTcpFrameTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for OsTcpFrameTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self
            .inner
            .lock()
            .map(|guard| guard.listeners.len())
            .unwrap_or(0);
        f.debug_struct("OsTcpFrameTransport")
            .field("listeners", &n)
            .finish()
    }
}

impl FrameTransport for OsTcpFrameTransport {
    fn send_frame(&self, from: &EndpointId, to: &EndpointId, payload: &[u8]) -> io::Result<()> {
        let _ = from;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "frame exceeds 16 MiB cap",
            ));
        }
        let addr = parse_addr(to)?;
        let mut stream = TcpStream::connect(addr)?;
        let len = (payload.len() as u32).to_le_bytes();
        stream.write_all(&len)?;
        stream.write_all(payload)?;
        stream.flush()?;
        Ok(())
    }

    fn poll_frames(&self, local: &EndpointId) -> io::Result<Vec<InboundFrame>> {
        let guard = self.inner.lock().expect("tcp transport");
        let listener = guard
            .listeners
            .get(&local.0)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "endpoint is not bound"))?;
        let mut out = Vec::new();
        loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let payload = read_frame(&mut stream)?;
                    out.push(InboundFrame {
                        from: EndpointId(peer.to_string()),
                        payload,
                    });
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }
}

fn parse_addr(endpoint: &EndpointId) -> io::Result<SocketAddr> {
    endpoint.0.parse().map_err(|err| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("endpoint `{}` is not a socket address: {err}", endpoint.0),
        )
    })
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "frame exceeds 16 MiB cap",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok(payload)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidLinkPolicy {
    pub drop_ppm: u32,
}

impl std::fmt::Display for InvalidLinkPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "drop_ppm {} exceeds 1_000_000", self.drop_ppm)
    }
}

impl std::error::Error for InvalidLinkPolicy {}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LinkPolicy {
    pub partitioned: bool,
    pub drop_ppm: u32,
    pub delay_ns: u64,
    pub jitter_ns: u64,
}

impl LinkPolicy {
    pub fn try_new(
        partitioned: bool,
        drop_ppm: u32,
        delay_ns: u64,
        jitter_ns: u64,
    ) -> Result<Self, InvalidLinkPolicy> {
        if drop_ppm > 1_000_000 {
            return Err(InvalidLinkPolicy { drop_ppm });
        }
        Ok(Self {
            partitioned,
            drop_ppm,
            delay_ns,
            jitter_ns,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeNetFilter {
    pub clog_in: bool,
    pub clog_out: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStat {
    pub frames_submitted: u64,
    pub frames_enqueued: u64,
    pub frames_delivered: u64,
    pub frames_dropped: u64,
    pub frames_in_flight: u64,
    pub frames_purged_on_reset: u64,
    pub bytes_submitted: u64,
    pub bytes_delivered: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NetConfig {
    pub default_link: LinkPolicy,
    pub tcp: TcpConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SocketToken(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PortNamespace {
    Endpoint,
    Udp,
    Tcp,
}

#[derive(Debug)]
pub(crate) struct PortTable {
    bound: BTreeMap<u16, SocketToken>,
    next_ephemeral_port: u16,
}

impl PortTable {
    fn new() -> Self {
        Self {
            bound: BTreeMap::new(),
            next_ephemeral_port: 49_152,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum TransitBody {
    Endpoint { tag: u64, payload: Vec<u8> },
    Udp { payload: Vec<u8> },
    Tcp(tcp::TcpSegment),
}

#[derive(Clone, Debug)]
pub(crate) struct Outbound {
    pub from_node: NodeId,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub wire_len: usize,
    pub body: TransitBody,
}

pub(crate) struct RawPacket {
    from: EndpointId,
    to: EndpointId,
    payload: Vec<u8>,
}

pub(crate) struct TransitPacket {
    from: EndpointId,
    to: EndpointId,
    src: SocketAddr,
    dst: SocketAddr,
    wire_len: usize,
    body: TransitBody,
}

pub(crate) struct DeadlineEntry {
    node: Option<NodeId>,
    waker: Waker,
}

pub(crate) struct NetInner {
    pub default_link: LinkPolicy,
    pub tcp: TcpConfig,
    pub links: BTreeMap<(EndpointId, EndpointId), LinkPolicy>,
    pub filters: BTreeMap<EndpointId, NodeNetFilter>,
    pub stat: NetStat,
    pub dns: SimDns,
    pub raw_queue: BTreeMap<(u64, u64), RawPacket>,
    pub socket_transit: BTreeMap<(u64, u64), TransitPacket>,
    pub node_ip: BTreeMap<NodeId, IpAddr>,
    pub ip_node: BTreeMap<IpAddr, NodeId>,
    pub generations: BTreeMap<NodeId, (NodeState, u64)>,
    pub ports: BTreeMap<(IpAddr, PortNamespace), PortTable>,
    pub endpoints: BTreeMap<SocketToken, EndpointSlot>,
    pub endpoint_by_addr: BTreeMap<SocketAddr, SocketToken>,
    pub udps: BTreeMap<SocketToken, UdpSlot>,
    pub udp_by_addr: BTreeMap<SocketAddr, SocketToken>,
    pub listeners: BTreeMap<SocketToken, ListenerSlot>,
    pub listener_by_addr: BTreeMap<SocketAddr, SocketToken>,
    pub conns: BTreeMap<ConnKey, TcpConn>,
    pub tcp_tokens: BTreeMap<SocketToken, (ConnKey, Side)>,
    pub tcp_timers: BTreeMap<(u64, u64), TcpTimer>,
    pub tcp_errors: BTreeMap<SocketToken, ErrorKind>,
    pub tcp_error_msg: BTreeMap<SocketToken, String>,
    pub unix_paths: BTreeMap<(NodeId, String), UnixPath>,
    pub unix_listeners: BTreeMap<SocketToken, UnixListenerSlot>,
    pub unix_streams: BTreeMap<SocketToken, UnixStreamSlot>,
    pub unix_dgrams: BTreeMap<SocketToken, UnixDgramSlot>,
    pub deadlines: BTreeMap<(u64, u64), DeadlineEntry>,
    pub ipvs: SimIpvs,
    pub next_token: u64,
    pub next_conn: u64,
    pub timer_seq: u64,
    next_seq: u64,
}

impl NetInner {
    fn new(config: NetConfig) -> Self {
        Self {
            default_link: config.default_link,
            tcp: config.tcp.normalized(),
            links: BTreeMap::new(),
            filters: BTreeMap::new(),
            stat: NetStat::default(),
            dns: SimDns::new(),
            raw_queue: BTreeMap::new(),
            socket_transit: BTreeMap::new(),
            node_ip: BTreeMap::new(),
            ip_node: BTreeMap::new(),
            generations: BTreeMap::new(),
            ports: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            endpoint_by_addr: BTreeMap::new(),
            udps: BTreeMap::new(),
            udp_by_addr: BTreeMap::new(),
            listeners: BTreeMap::new(),
            listener_by_addr: BTreeMap::new(),
            conns: BTreeMap::new(),
            tcp_tokens: BTreeMap::new(),
            tcp_timers: BTreeMap::new(),
            tcp_errors: BTreeMap::new(),
            tcp_error_msg: BTreeMap::new(),
            unix_paths: BTreeMap::new(),
            unix_listeners: BTreeMap::new(),
            unix_streams: BTreeMap::new(),
            unix_dgrams: BTreeMap::new(),
            deadlines: BTreeMap::new(),
            ipvs: SimIpvs::new(),
            next_token: 1,
            next_conn: 1,
            timer_seq: 0,
            next_seq: 1,
        }
    }

    pub(crate) fn alloc_token(&mut self) -> u64 {
        let id = self.next_token.max(1);
        self.next_token = id.saturating_add(1);
        id
    }

    fn alloc_seq(&mut self) -> u64 {
        let id = self.next_seq.max(1);
        self.next_seq = id.saturating_add(1);
        id
    }

    fn in_flight(&self) -> u64 {
        (self.raw_queue.len() + self.socket_transit.len()) as u64
    }
}

pub struct SimNetwork {
    clock: Arc<SimClock>,
    rng: Mutex<SimRng>,
    inner: Mutex<NetInner>,
    next_seq_fallback: AtomicU64,
}

impl SimNetwork {
    pub fn new(clock: Arc<SimClock>, rng: SimRng) -> Self {
        Self::with_config(clock, rng, NetConfig::default())
    }

    pub fn with_config(clock: Arc<SimClock>, rng: SimRng, mut config: NetConfig) -> Self {
        config.tcp = config.tcp.normalized();
        Self {
            clock,
            rng: Mutex::new(rng),
            inner: Mutex::new(NetInner::new(config)),
            next_seq_fallback: AtomicU64::new(1),
        }
    }

    pub(crate) fn lock_inner(&self) -> MutexGuard<'_, NetInner> {
        self.inner.lock().expect("sim net")
    }

    pub fn now_ns(&self) -> u64 {
        self.clock.mono_now().0
    }

    pub fn clock(&self) -> Arc<SimClock> {
        Arc::clone(&self.clock)
    }

    pub fn update_default_policy(&self, policy: LinkPolicy) {
        self.lock_inner().default_link = policy;
    }

    pub fn set_link(&self, from: &EndpointId, to: &EndpointId, policy: LinkPolicy) {
        self.lock_inner()
            .links
            .insert((from.clone(), to.clone()), policy);
    }

    fn with_filter(&self, node: &EndpointId, update: impl FnOnce(&mut NodeNetFilter)) {
        let mut inner = self.lock_inner();
        update(inner.filters.entry(node.clone()).or_default());
    }

    pub fn clog_node(&self, node: &EndpointId) {
        self.with_filter(node, |filter| {
            filter.clog_in = true;
            filter.clog_out = true;
        });
    }

    pub fn unclog_node(&self, node: &EndpointId) {
        self.with_filter(node, |filter| {
            filter.clog_in = false;
            filter.clog_out = false;
        });
    }

    pub fn clog_node_in(&self, node: &EndpointId) {
        self.with_filter(node, |filter| filter.clog_in = true);
    }

    pub fn unclog_node_in(&self, node: &EndpointId) {
        self.with_filter(node, |filter| filter.clog_in = false);
    }

    pub fn clog_node_out(&self, node: &EndpointId) {
        self.with_filter(node, |filter| filter.clog_out = true);
    }

    pub fn unclog_node_out(&self, node: &EndpointId) {
        self.with_filter(node, |filter| filter.clog_out = false);
    }

    pub fn node_filter(&self, node: &EndpointId) -> NodeNetFilter {
        self.lock_inner()
            .filters
            .get(node)
            .copied()
            .unwrap_or_default()
    }

    pub fn clog_link(&self, from: &EndpointId, to: &EndpointId) {
        let mut inner = self.lock_inner();
        let default = inner.default_link.clone();
        inner
            .links
            .entry((from.clone(), to.clone()))
            .or_insert(default)
            .partitioned = true;
    }

    pub fn unclog_link(&self, from: &EndpointId, to: &EndpointId) {
        let mut inner = self.lock_inner();
        let default = inner.default_link.clone();
        inner
            .links
            .entry((from.clone(), to.clone()))
            .or_insert(default)
            .partitioned = false;
    }

    pub fn stat(&self) -> NetStat {
        self.lock_inner().stat
    }

    pub fn add_dns_record(&self, host: &str, ip: IpAddr) {
        self.lock_inner().dns.add_record(host, ip);
    }

    pub fn remove_dns_records(&self, host: &str) {
        self.lock_inner().dns.remove(host);
    }

    pub fn lookup_dns(&self, host: &str) -> Vec<IpAddr> {
        self.lock_inner().dns.lookup(host).to_vec()
    }

    pub fn lookup_host(&self, host_port: impl ToSimSocketAddrs) -> io::Result<Vec<SocketAddr>> {
        let inner = self.lock_inner();
        let addrs = host_port.to_sim_socket_addrs(&inner.dns)?;
        if addrs.is_empty() {
            return Err(io::Error::new(ErrorKind::NotFound, "empty lookup"));
        }
        Ok(addrs)
    }

    pub fn node_ip(&self, node: &NodeId) -> Option<IpAddr> {
        self.lock_inner().node_ip.get(node).copied()
    }

    pub fn ip_owner(&self, ip: &IpAddr) -> Option<NodeId> {
        self.lock_inner().ip_node.get(ip).cloned()
    }

    pub fn set_node_ip(&self, node: &NodeId, new_ip: IpAddr) -> io::Result<()> {
        {
            let inner = self.lock_inner();
            if let Some(owner) = inner.ip_node.get(&new_ip)
                && owner != node
            {
                return Err(io::Error::new(ErrorKind::AddrInUse, "ip already bound"));
            }
            if inner.node_ip.get(node) == Some(&new_ip) {
                return Ok(());
            }
        }
        let known = self.lock_inner().node_ip.contains_key(node);
        if known {
            let _ = self.teardown_endpoint(&EndpointId(node.0.clone()), TeardownEnd::Keep);
        }
        let mut inner = self.lock_inner();
        if let Some(old) = inner.node_ip.insert(node.clone(), new_ip)
            && old != new_ip
        {
            inner.ip_node.remove(&old);
        }
        inner.ip_node.insert(new_ip, node.clone());
        inner
            .generations
            .entry(node.clone())
            .or_insert((NodeState::Running, 1));
        Ok(())
    }

    pub fn register_node(&self, node: &NodeId, ip: IpAddr, generation: u64) -> io::Result<()> {
        if let Some(owner) = self.ip_owner(&ip)
            && &owner != node
        {
            return Err(io::Error::new(ErrorKind::AddrInUse, "ip already bound"));
        }
        let old = self.node_ip(node);
        if old != Some(ip) {
            self.set_node_ip(node, ip)?;
        }
        self.lock_inner()
            .generations
            .insert(node.clone(), (NodeState::Running, generation));
        Ok(())
    }

    pub fn ipvs_add_service(&self, vip: ServiceAddr, scheduler: IpvsScheduler) {
        self.lock_inner().ipvs.add_service(vip, scheduler);
    }

    pub fn ipvs_remove_service(&self, vip: ServiceAddr) {
        self.lock_inner().ipvs.remove_service(&vip);
    }

    pub fn ipvs_add_server(&self, vip: ServiceAddr, backend: SocketAddr) -> bool {
        self.lock_inner().ipvs.add_server(&vip, backend)
    }

    pub fn ipvs_remove_server(&self, vip: ServiceAddr, backend: SocketAddr) -> bool {
        self.lock_inner().ipvs.remove_server(&vip, &backend)
    }

    pub fn arm_deadline(&self, due_ns: u64, node: Option<NodeId>, waker: Waker) -> u64 {
        let mut inner = self.lock_inner();
        inner.timer_seq = inner.timer_seq.saturating_add(1);
        let id = inner.timer_seq;
        inner
            .deadlines
            .insert((due_ns, id), DeadlineEntry { node, waker });
        id
    }

    pub fn cancel_deadline(&self, due_ns: u64, timer_id: u64) {
        self.lock_inner().deadlines.remove(&(due_ns, timer_id));
    }

    pub fn next_wakeup_ns(&self) -> Option<u64> {
        let inner = self.lock_inner();
        let transit = inner.socket_transit.keys().next().map(|key| key.0);
        let timers = inner.tcp_timers.keys().next().map(|key| key.0);
        let deadlines = inner.deadlines.keys().next().map(|key| key.0);
        [transit, timers, deadlines].into_iter().flatten().min()
    }

    pub fn deliver_due(&self) {
        for _ in 0..1_000_000 {
            let mut outgoing = Vec::new();
            let mut wakers = Vec::new();
            let progressed = {
                let mut inner = self.lock_inner();
                let now = self.now_ns();
                pump_one(&mut inner, now, &mut outgoing, &mut wakers)
            };
            for packet in outgoing {
                let _ = self.submit_outbound(packet);
            }
            for waker in wakers {
                waker.wake();
            }
            if !progressed {
                break;
            }
        }
    }

    pub fn reset_node(&self, node: &EndpointId) -> usize {
        self.teardown_endpoint(node, TeardownEnd::Bump)
    }

    pub fn on_node_kill(&self, node: &NodeId, next_generation: u64) -> usize {
        self.teardown_endpoint(
            &EndpointId(node.0.clone()),
            TeardownEnd::Set(NodeState::Killed, next_generation),
        )
    }

    pub fn on_node_restart(&self, node: &NodeId, new_generation: u64) -> usize {
        self.teardown_endpoint(
            &EndpointId(node.0.clone()),
            TeardownEnd::Set(NodeState::Running, new_generation),
        )
    }

    pub fn on_node_exit(&self, node: &NodeId, generation: u64) -> usize {
        self.teardown_endpoint(
            &EndpointId(node.0.clone()),
            TeardownEnd::Set(NodeState::Exited, generation),
        )
    }

    pub(crate) fn submit_outbound(&self, packet: Outbound) -> io::Result<()> {
        if packet.wire_len > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "frame exceeds 16 MiB cap",
            ));
        }
        let (from_ep, to_ep, policy, src_filter, dst_filter, owner_dead) = {
            let inner = self.lock_inner();
            let owner = inner.ip_node.get(&packet.dst.ip()).cloned();
            let owner_dead = match &owner {
                None => true,
                Some(node) => matches!(
                    inner.generations.get(node).map(|(state, _)| *state),
                    Some(NodeState::Killed | NodeState::Exited)
                ),
            };
            let from_ep = EndpointId(packet.from_node.0.clone());
            let to_ep = owner
                .as_ref()
                .map(|node| EndpointId(node.0.clone()))
                .unwrap_or_else(|| EndpointId(String::new()));
            let policy = inner
                .links
                .get(&(from_ep.clone(), to_ep.clone()))
                .cloned()
                .unwrap_or_else(|| inner.default_link.clone());
            let src_filter = inner.filters.get(&from_ep).copied().unwrap_or_default();
            let dst_filter = inner.filters.get(&to_ep).copied().unwrap_or_default();
            (from_ep, to_ep, policy, src_filter, dst_filter, owner_dead)
        };
        let (dropped, jitter) = self.roll_drop(owner_dead, src_filter, dst_filter, &policy);
        let mut inner = self.lock_inner();
        inner.stat.frames_submitted = inner.stat.frames_submitted.saturating_add(1);
        inner.stat.bytes_submitted = inner
            .stat
            .bytes_submitted
            .saturating_add(packet.wire_len as u64);
        if dropped {
            inner.stat.frames_dropped = inner.stat.frames_dropped.saturating_add(1);
            return Ok(());
        }
        let due = self
            .now_ns()
            .saturating_add(policy.delay_ns)
            .saturating_add(jitter);
        let seq = inner.alloc_seq();
        inner.socket_transit.insert(
            (due, seq),
            TransitPacket {
                from: from_ep,
                to: to_ep,
                src: packet.src,
                dst: packet.dst,
                wire_len: packet.wire_len,
                body: packet.body,
            },
        );
        inner.stat.frames_enqueued = inner.stat.frames_enqueued.saturating_add(1);
        inner.stat.frames_in_flight = inner.in_flight();
        Ok(())
    }

    fn roll_drop(
        &self,
        forced: bool,
        src_filter: NodeNetFilter,
        dst_filter: NodeNetFilter,
        policy: &LinkPolicy,
    ) -> (bool, u64) {
        let mut rng = self.rng.lock().expect("sim net");
        let dropped = forced
            || src_filter.clog_out
            || dst_filter.clog_in
            || policy.partitioned
            || rng.chance_ppm(policy.drop_ppm);
        let jitter = if dropped || policy.jitter_ns == 0 {
            0
        } else {
            rng.next_bounded(policy.jitter_ns.saturating_add(1))
        };
        (dropped, jitter)
    }

    fn teardown_endpoint(&self, node: &EndpointId, end: TeardownEnd) -> usize {
        let mut outgoing = Vec::new();
        let mut wakers = Vec::new();
        let purged = {
            let mut inner = self.lock_inner();
            let id = NodeId(node.0.clone());
            let before = inner.raw_queue.len() + inner.socket_transit.len();
            inner
                .raw_queue
                .retain(|_, packet| packet.from != *node && packet.to != *node);
            inner
                .socket_transit
                .retain(|_, packet| packet.from != *node && packet.to != *node);
            let purged = before - (inner.raw_queue.len() + inner.socket_transit.len());
            inner.stat.frames_purged_on_reset = inner
                .stat
                .frames_purged_on_reset
                .saturating_add(purged as u64);
            inner.stat.frames_in_flight = inner.in_flight();
            endpoint::close_node(&mut inner, &id, &mut wakers);
            udp::close_node(&mut inner, &id, &mut wakers);
            tcp::teardown_node(&mut inner, &id, &mut outgoing, &mut wakers);
            unix::close_node(&mut inner, &id, &mut wakers);
            let deadline_keys: Vec<(u64, u64)> = inner
                .deadlines
                .iter()
                .filter(|(_, entry)| entry.node.as_ref() == Some(&id))
                .map(|(key, _)| *key)
                .collect();
            for key in deadline_keys {
                if let Some(entry) = inner.deadlines.remove(&key) {
                    wakers.push(entry.waker);
                }
            }
            match end {
                TeardownEnd::Bump => {
                    let (state, r#gen) = inner
                        .generations
                        .get(&id)
                        .copied()
                        .unwrap_or((NodeState::Running, 1));
                    inner
                        .generations
                        .insert(id, (state, r#gen.saturating_add(1)));
                }
                TeardownEnd::Set(state, generation) => {
                    inner.generations.insert(id, (state, generation));
                }
                TeardownEnd::Keep => {}
            }
            purged
        };
        for packet in outgoing {
            let _ = self.submit_outbound(packet);
        }
        for waker in wakers {
            waker.wake();
        }
        purged
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn tcp_conn_count(&self) -> usize {
        tcp::conn_count(&self.lock_inner())
    }
}

enum TeardownEnd {
    Bump,
    Set(NodeState, u64),
    Keep,
}

fn pump_one(
    inner: &mut NetInner,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) -> bool {
    let packet_due = inner
        .socket_transit
        .keys()
        .next()
        .filter(|key| key.0 <= now)
        .copied();
    let timer_due = inner
        .tcp_timers
        .keys()
        .next()
        .filter(|key| key.0 <= now)
        .copied();
    let deadline_due = inner
        .deadlines
        .keys()
        .next()
        .filter(|key| key.0 <= now)
        .copied();
    let kind = match (packet_due, timer_due, deadline_due) {
        (None, None, None) => return false,
        (packet, timer, deadline) => {
            let mut best = u64::MAX;
            let mut which = 0u8;
            if let Some((due, _)) = packet {
                best = due;
                which = 1;
            }
            if let Some((due, _)) = timer
                && (due < best || which == 0)
            {
                best = due;
                which = 2;
            }
            if let Some((due, _)) = deadline
                && (due < best || which == 0)
            {
                which = 3;
            }
            which
        }
    };
    match kind {
        1 => {
            let key = packet_due.unwrap();
            let Some(packet) = inner.socket_transit.remove(&key) else {
                return false;
            };
            inner.stat.frames_delivered = inner.stat.frames_delivered.saturating_add(1);
            inner.stat.bytes_delivered = inner
                .stat
                .bytes_delivered
                .saturating_add(packet.wire_len as u64);
            inner.stat.frames_in_flight = inner.in_flight();
            match packet.body {
                TransitBody::Endpoint { tag, payload } => {
                    endpoint::deliver(inner, packet.dst, packet.src, tag, payload, wakers);
                }
                TransitBody::Udp { payload } => {
                    udp::deliver(inner, packet.dst, packet.src, payload, wakers);
                }
                TransitBody::Tcp(seg) => {
                    let dst = packet.dst;
                    tcp::deliver_segment(inner, seg, dst, now, outgoing, wakers);
                }
            }
            true
        }
        2 => {
            let key = timer_due.unwrap();
            let Some(timer) = inner.tcp_timers.remove(&key) else {
                return false;
            };
            tcp::fire_timer(inner, timer, now, outgoing, wakers);
            true
        }
        3 => {
            let key = deadline_due.unwrap();
            if let Some(entry) = inner.deadlines.remove(&key) {
                wakers.push(entry.waker);
            }
            true
        }
        _ => false,
    }
}

impl std::fmt::Debug for SimNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let queued = self
            .inner
            .lock()
            .map(|inner| inner.raw_queue.len() + inner.socket_transit.len())
            .unwrap_or(0);
        f.debug_struct("SimNetwork")
            .field("queued", &queued)
            .field("mono", &self.clock.mono_now())
            .finish()
    }
}

impl FrameTransport for SimNetwork {
    fn send_frame(&self, from: &EndpointId, to: &EndpointId, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "frame exceeds 16 MiB cap",
            ));
        }
        let (policy, src_filter, dst_filter) = {
            let inner = self.lock_inner();
            let policy = inner
                .links
                .get(&(from.clone(), to.clone()))
                .cloned()
                .unwrap_or_else(|| inner.default_link.clone());
            let src_filter = inner.filters.get(from).copied().unwrap_or_default();
            let dst_filter = inner.filters.get(to).copied().unwrap_or_default();
            (policy, src_filter, dst_filter)
        };
        // Raw frames keep L1 EndpointId semantics. IP owner and killed-node
        // drops apply only to socket submissions.
        let (dropped, jitter) = self.roll_drop(false, src_filter, dst_filter, &policy);
        let mut inner = self.lock_inner();
        inner.stat.frames_submitted = inner.stat.frames_submitted.saturating_add(1);
        inner.stat.bytes_submitted = inner
            .stat
            .bytes_submitted
            .saturating_add(payload.len() as u64);
        if dropped {
            inner.stat.frames_dropped = inner.stat.frames_dropped.saturating_add(1);
            return Ok(());
        }
        let due = self
            .now_ns()
            .saturating_add(policy.delay_ns)
            .saturating_add(jitter);
        let seq = inner.alloc_seq();
        inner.raw_queue.insert(
            (due, seq),
            RawPacket {
                from: from.clone(),
                to: to.clone(),
                payload: payload.to_vec(),
            },
        );
        inner.stat.frames_enqueued = inner.stat.frames_enqueued.saturating_add(1);
        inner.stat.frames_in_flight = inner.in_flight();
        let _ = self.next_seq_fallback.fetch_add(0, Ordering::Relaxed);
        Ok(())
    }

    fn poll_frames(&self, local: &EndpointId) -> io::Result<Vec<InboundFrame>> {
        let now = self.now_ns();
        let mut inner = self.lock_inner();
        let due: Vec<(u64, u64)> = inner
            .raw_queue
            .iter()
            .filter(|(key, packet)| key.0 <= now && packet.to == *local)
            .map(|(key, _)| *key)
            .collect();
        let mut out = Vec::with_capacity(due.len());
        let mut delivered_bytes = 0u64;
        for key in due {
            if let Some(packet) = inner.raw_queue.remove(&key) {
                delivered_bytes = delivered_bytes.saturating_add(packet.payload.len() as u64);
                out.push(InboundFrame {
                    from: packet.from,
                    payload: packet.payload,
                });
            }
        }
        inner.stat.frames_delivered = inner.stat.frames_delivered.saturating_add(out.len() as u64);
        inner.stat.bytes_delivered = inner.stat.bytes_delivered.saturating_add(delivered_bytes);
        inner.stat.frames_in_flight = inner.in_flight();
        Ok(out)
    }
}

pub(crate) fn socket_dead(inner: &NetInner, owner: &NodeId, generation: u64, closed: bool) -> bool {
    if closed {
        return true;
    }
    let (state, r#gen) = inner
        .generations
        .get(owner)
        .copied()
        .unwrap_or((NodeState::Running, 1));
    r#gen != generation || matches!(state, NodeState::Killed | NodeState::Exited)
}

pub(crate) fn node_bindable(inner: &NetInner, node: &NodeId) -> bool {
    let (state, _) = inner
        .generations
        .get(node)
        .copied()
        .unwrap_or((NodeState::Running, 1));
    matches!(state, NodeState::Running | NodeState::Paused)
}

pub(crate) fn ip_healthy(inner: &NetInner, ip: IpAddr) -> bool {
    match inner.ip_node.get(&ip) {
        Some(node) => node_bindable(inner, node),
        None => false,
    }
}

pub(crate) fn concretize_ip(inner: &NetInner, ip: IpAddr) -> io::Result<IpAddr> {
    if ip.is_unspecified() {
        let node = current_node_id().ok_or_else(|| {
            io::Error::new(
                ErrorKind::AddrNotAvailable,
                "no current node for wildcard bind",
            )
        })?;
        inner
            .node_ip
            .get(&node)
            .copied()
            .ok_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, "current node has no ip"))
    } else {
        Ok(ip)
    }
}

pub(crate) fn require_bindable(inner: &NetInner, ip: IpAddr) -> io::Result<NodeId> {
    let node =
        inner.ip_node.get(&ip).cloned().ok_or_else(|| {
            io::Error::new(ErrorKind::AddrNotAvailable, "ip has no running owner")
        })?;
    if !node_bindable(inner, &node) {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            "ip owner is not bindable",
        ));
    }
    Ok(node)
}

pub(crate) fn alloc_specific(
    inner: &mut NetInner,
    ip: IpAddr,
    namespace: PortNamespace,
    port: u16,
    token: SocketToken,
) -> io::Result<()> {
    let table = inner
        .ports
        .entry((ip, namespace))
        .or_insert_with(PortTable::new);
    if table.bound.contains_key(&port) {
        return Err(io::Error::new(ErrorKind::AddrInUse, "port in use"));
    }
    table.bound.insert(port, token);
    Ok(())
}

pub(crate) fn alloc_ephemeral(
    inner: &mut NetInner,
    ip: IpAddr,
    namespace: PortNamespace,
    token: SocketToken,
) -> io::Result<u16> {
    let table = inner
        .ports
        .entry((ip, namespace))
        .or_insert_with(PortTable::new);
    if (49_152..=65_535)
        .filter(|port| table.bound.contains_key(port))
        .count()
        == 16_384
    {
        return Err(io::Error::new(
            ErrorKind::AddrInUse,
            "ephemeral ports exhausted",
        ));
    }
    let start = table.next_ephemeral_port;
    for offset in 0..16_384u32 {
        let port = 49_152 + ((u32::from(start.saturating_sub(49_152)) + offset) % 16_384) as u16;
        if let std::collections::btree_map::Entry::Vacant(e) = table.bound.entry(port) {
            e.insert(token);
            table.next_ephemeral_port = if port == 65_535 { 49_152 } else { port + 1 };
            return Ok(port);
        }
    }
    Err(io::Error::new(
        ErrorKind::AddrInUse,
        "ephemeral ports exhausted",
    ))
}

pub(crate) fn unbind_port(
    inner: &mut NetInner,
    ip: IpAddr,
    namespace: PortNamespace,
    port: u16,
    token: SocketToken,
) {
    if let Some(table) = inner.ports.get_mut(&(ip, namespace))
        && table.bound.get(&port) == Some(&token)
    {
        table.bound.remove(&port);
    }
}

#[allow(dead_code)]
fn _deque_anchor() -> VecDeque<u8> {
    VecDeque::new()
}

#[cfg(test)]
#[path = "l1_tests.rs"]
mod l1_tests;
