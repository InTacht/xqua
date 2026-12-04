use std::{
    future::Future,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use crate::{
    RpcError, RpcRouter, SimConfig, SimKernel,
    clock::{Clock, SimClock},
    entropy::{SimRng, SimSeed},
    fs::{
        EphemeralFsConfig, EphemeralFsPolicy, MAX_EPHEMERAL_FILE_BYTES, SimEphemeralFs, VirtualFs,
    },
    net::{
        EndpointId, FrameTransport, IpvsScheduler, LinkPolicy, MAX_DEFAULT_NODE_INDEX,
        MAX_ENDPOINT_MAILBOX_MESSAGES, MAX_UDP_MAILBOX_DATAGRAMS, MAX_UNIX_ACCEPT_BACKLOG,
        MAX_UNIX_DATAGRAM_MAILBOX, NetConfig, NetStat, ServiceAddr, SimEndpoint, SimNetwork,
        SimTcpListener, SimTcpStream, SimUdpSocket, SimUnixDatagram, SimUnixListener,
        SimUnixStream, TcpConfig, TcpState, tcp::ConnectFut,
    },
    node::{NodeBuilder, NodeId},
    plugin::set_current_node,
};

fn ip(octets: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

fn sock(octets: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(ip(octets), port)
}

fn conserved(stat: &NetStat) {
    assert_eq!(
        stat.frames_submitted,
        stat.frames_enqueued + stat.frames_dropped
    );
    assert_eq!(
        stat.frames_enqueued,
        stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
    );
}

fn poll_fut<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    fut.poll(&mut cx)
}

fn drive(clock: &SimClock, net: &SimNetwork, horizon: u64) {
    let start = clock.mono_now().0;
    for _ in 0..20_000 {
        net.deliver_due();
        let now = clock.mono_now().0;
        if now >= start.saturating_add(horizon) {
            break;
        }
        let Some(due) = net.next_wakeup_ns() else {
            break;
        };
        if due > start.saturating_add(horizon) {
            break;
        }
        if due > now {
            clock.advance_ns(due - now);
        }
    }
    net.deliver_due();
}

fn net_with(seed: u64, tcp: TcpConfig) -> (Arc<SimClock>, Arc<SimNetwork>, NodeId, NodeId) {
    let clock = Arc::new(SimClock::new());
    let net = Arc::new(SimNetwork::with_config(
        Arc::clone(&clock),
        SimRng::new(SimSeed(seed)),
        NetConfig {
            tcp,
            ..NetConfig::default()
        },
    ));
    let n0 = NodeId("n0".into());
    let n1 = NodeId("n1".into());
    net.register_node(&n0, ip([10, 0, 0, 1]), 1).unwrap();
    net.register_node(&n1, ip([10, 0, 0, 2]), 1).unwrap();
    (clock, net, n0, n1)
}

fn wait_connect(
    clock: &SimClock,
    net: &SimNetwork,
    fut: &mut ConnectFut,
    horizon: u64,
) -> io::Result<SimTcpStream> {
    let start = clock.mono_now().0;
    for _ in 0..20_000 {
        match poll_fut(Pin::new(&mut *fut)) {
            Poll::Ready(result) => return result,
            Poll::Pending => {}
        }
        net.deliver_due();
        let now = clock.mono_now().0;
        if now >= start.saturating_add(horizon) {
            break;
        }
        let Some(due) = net.next_wakeup_ns() else {
            break;
        };
        if due > start.saturating_add(horizon) {
            break;
        }
        if due > now {
            clock.advance_ns(due - now);
        }
    }
    match poll_fut(Pin::new(fut)) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::Error::new(ErrorKind::TimedOut, "connect pending")),
    }
}

fn read_avail(stream: &SimTcpStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 128];
    loop {
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

#[test]
fn default_node_ip_carry_and_exhaustion() {
    assert_eq!(crate::try_default_node_ip(0).unwrap(), ip([10, 0, 0, 1]));
    assert_eq!(
        crate::try_default_node_ip(254).unwrap(),
        ip([10, 0, 0, 255])
    );
    assert_eq!(crate::try_default_node_ip(255).unwrap(), ip([10, 0, 1, 0]));
    assert_eq!(
        crate::try_default_node_ip(MAX_DEFAULT_NODE_INDEX).unwrap(),
        ip([10, 255, 255, 254])
    );
    assert_eq!(
        crate::try_default_node_ip(MAX_DEFAULT_NODE_INDEX + 1)
            .unwrap_err()
            .kind(),
        ErrorKind::AddrNotAvailable
    );
}

#[test]
fn spawn_ip_conflict_remap_and_raw_frame_keeps_l1_semantics() {
    let mut kernel = SimKernel::with_seed_and_config(
        SimSeed(1),
        SimConfig {
            nodes: 0,
            ..SimConfig::default()
        },
    );
    let taken = ip([10, 0, 0, 1]);
    kernel
        .net
        .register_node(&NodeId("pre".into()), taken, 1)
        .unwrap();
    let spawned = kernel
        .try_spawn_node(NodeBuilder::new("n9").build_spec())
        .unwrap()
        .unwrap();
    let crate::NodeEvent::Spawned { node, .. } = spawned else {
        panic!("expected spawn");
    };
    assert_eq!(kernel.net.node_ip(&node).unwrap(), ip([10, 0, 0, 2]));
    let err = kernel
        .try_spawn_node(NodeBuilder::new("n8").ip(ip([10, 0, 0, 2])).build_spec())
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AddrInUse);
    let dup = kernel
        .net
        .register_node(&NodeId("other".into()), ip([10, 0, 0, 2]), 1)
        .unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::AddrInUse);

    let (clock, net, n0, n1) = net_with(1, TcpConfig::default());
    net.send_frame(
        &EndpointId(n0.0.clone()),
        &EndpointId(n1.0.clone()),
        b"inflight",
    )
    .unwrap();
    let replacement = ip([10, 1, 0, 9]);
    net.set_node_ip(&n0, replacement).unwrap();
    assert_eq!(net.node_ip(&n0), Some(replacement));
    assert!(net.stat().frames_purged_on_reset >= 1);
    conserved(&net.stat());
    net.on_node_kill(&n0, 2);
    net.send_frame(
        &EndpointId(n0.0.clone()),
        &EndpointId(n1.0.clone()),
        b"raw-after-kill",
    )
    .unwrap();
    clock.advance_ns(1);
    let frames = net.poll_frames(&EndpointId(n1.0.clone())).unwrap();
    assert_eq!(frames[0].payload, b"raw-after-kill");
    conserved(&net.stat());
}

#[test]
fn ipvs_refusal_does_not_touch_netstat_and_mailboxes_overflow() {
    let (clock, net, n0, _n1) = net_with(3, TcpConfig::default());
    let vip = sock([10, 9, 0, 1], 80);
    net.ipvs_add_service(ServiceAddr::endpoint(vip), IpvsScheduler::RoundRobin);
    set_current_node(Some(n0.clone()));
    let local = SimEndpoint::bind(&net, sock([10, 0, 0, 1], 1)).unwrap();
    let before = net.stat();
    let err = local.send_to(vip, 1, b"nope").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::HostUnreachable);
    assert_eq!(net.stat(), before);

    net.ipvs_add_service(ServiceAddr::udp(vip), IpvsScheduler::SourceHash);
    let udp = SimUdpSocket::bind(&net, sock([10, 0, 0, 1], 2)).unwrap();
    let err = udp.send_to(vip, b"nope").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::HostUnreachable);
    assert_eq!(net.stat(), before);

    net.ipvs_add_service(ServiceAddr::tcp(vip), IpvsScheduler::RoundRobin);
    set_current_node(Some(n0.clone()));
    let mut connect = SimTcpStream::connect(&net, vip);
    match poll_fut(Pin::new(&mut connect)) {
        Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::ConnectionRefused),
        _other => panic!("expected immediate refusal"),
    }
    assert_eq!(net.stat(), before);

    let remote = SimEndpoint::bind(&net, sock([10, 0, 0, 2], 9)).unwrap();
    let payload = b"x";
    for tag in 0..MAX_ENDPOINT_MAILBOX_MESSAGES as u64 {
        local
            .send_to(remote.local_addr().unwrap(), tag, payload)
            .unwrap();
    }
    local
        .send_to(remote.local_addr().unwrap(), 99_999, payload)
        .unwrap();
    drive(&clock, &net, 0);
    assert_eq!(remote.dropped_mailbox_overflow(), 1);
    assert!(net.stat().frames_delivered >= MAX_ENDPOINT_MAILBOX_MESSAGES as u64);
    assert!(net.stat().bytes_delivered >= payload.len() as u64);
    conserved(&net.stat());

    let udp_remote = SimUdpSocket::bind(&net, sock([10, 0, 0, 2], 10)).unwrap();
    let body = [7u8; 4];
    for _ in 0..MAX_UDP_MAILBOX_DATAGRAMS {
        udp.send_to(udp_remote.local_addr().unwrap(), &body)
            .unwrap();
    }
    udp.send_to(udp_remote.local_addr().unwrap(), &body)
        .unwrap();
    drive(&clock, &net, 0);
    assert_eq!(udp_remote.dropped_mailbox_overflow(), 1);
    conserved(&net.stat());
}

#[test]
fn dead_socket_error_kinds_are_pinned() {
    let (_clock, net, n0, n1) = net_with(1, TcpConfig::default());
    set_current_node(Some(n0.clone()));
    let ep = SimEndpoint::bind(&net, sock([10, 0, 0, 1], 11)).unwrap();
    let udp = SimUdpSocket::bind(&net, sock([10, 0, 0, 1], 12)).unwrap();
    set_current_node(Some(n1.clone()));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 13)).unwrap();
    set_current_node(Some(n0.clone()));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 13));
    let client = wait_connect(&_clock, &net, &mut connect, 1_000_000_000).unwrap();
    let server = listener.try_accept().unwrap();
    let unix_l = SimUnixListener::bind_on_node(&net, &n0, "/sock").unwrap();
    let unix_c = SimUnixStream::connect_on_node(&net, &n0, "/sock").unwrap();
    let _unix_s = unix_l.try_accept().unwrap();
    let dgram = SimUnixDatagram::bind(&net, &n0, "/dg").unwrap();
    net.on_node_kill(&n0, 2);
    assert_eq!(
        ep.send_to(sock([10, 0, 0, 2], 1), 1, b"z")
            .unwrap_err()
            .kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        ep.try_recv_from(1).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        udp.send_to(sock([10, 0, 0, 2], 1), b"z")
            .unwrap_err()
            .kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        udp.try_recv_from(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        client.try_read(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        client.try_write(b"z").unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        unix_l.try_accept().unwrap_err().kind(),
        ErrorKind::ConnectionAborted
    );
    assert_eq!(
        unix_c.try_read(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        unix_c.try_write(b"z").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        dgram.send_to("/missing", b"z").unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        dgram.try_recv_from(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    net.on_node_kill(&n1, 2);
    assert_eq!(
        listener.try_accept().unwrap_err().kind(),
        ErrorKind::ConnectionAborted
    );
    assert_eq!(
        server.try_read(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    let _ = server;
}

#[test]
fn tcp_lossy_echo_zero_window_half_close_and_conn_eviction() {
    let tcp = TcpConfig {
        rto_initial_ns: 1_000,
        connect_timeout_ns: 50_000_000,
        max_retransmits: 20,
        nodelay: true,
        ..TcpConfig::default()
    };
    let (clock, net, n0, n1) = net_with(11, tcp);
    net.update_default_policy(LinkPolicy::try_new(false, 400_000, 0, 0).unwrap());
    set_current_node(Some(n1.clone()));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 80)).unwrap();
    set_current_node(Some(n0.clone()));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 80));
    let client = wait_connect(&clock, &net, &mut connect, 50_000_000).unwrap();
    drive(&clock, &net, 1_000_000);
    let server = listener.try_accept().unwrap();
    client.try_write(b"abc-xyz").unwrap();
    drive(&clock, &net, 5_000_000);
    assert_eq!(read_avail(&server).unwrap(), b"abc-xyz");
    server.shutdown_write().unwrap();
    drive(&clock, &net, 5_000_000);
    assert_eq!(client.try_read(&mut [0u8; 8]).unwrap(), 0);
    client.shutdown_write().unwrap();
    server.shutdown_write().ok();
    drive(&clock, &net, 5_000_000);
    drop(client);
    drop(server);
    drive(&clock, &net, 1_000);
    assert_eq!(net.tcp_conn_count(), 0);
    conserved(&net.stat());

    let tcp = TcpConfig {
        recv_buf_bytes: 4,
        mss_bytes: 4,
        rto_initial_ns: 1_000,
        connect_timeout_ns: 5_000_000,
        ..TcpConfig::default()
    };
    let (clock, net, n0, n1) = net_with(2, tcp);
    set_current_node(Some(n1.clone()));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 81)).unwrap();
    set_current_node(Some(n0));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 81));
    let client = wait_connect(&clock, &net, &mut connect, 5_000_000).unwrap();
    drive(&clock, &net, 1_000_000);
    let server = listener.try_accept().unwrap();
    let payload: Vec<u8> = (0..12u8).collect();
    let mut sent = 0;
    while sent < payload.len() {
        match client.try_write(&payload[sent..]) {
            Ok(n) => sent += n,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                drive(&clock, &net, 50_000);
            }
            Err(err) => panic!("{err}"),
        }
    }
    drive(&clock, &net, 200_000);
    assert_eq!(client.state(), TcpState::Established);
    let mut got = Vec::new();
    for _ in 0..16 {
        match read_avail(&server) {
            Ok(chunk) => got.extend(chunk),
            Err(_) => break,
        }
        if got.len() >= payload.len() {
            break;
        }
        drive(&clock, &net, 50_000);
    }
    assert_eq!(got, payload);
    conserved(&net.stat());

    let tcp = TcpConfig {
        nodelay: false,
        mss_bytes: 32,
        rto_initial_ns: 1_000,
        ..TcpConfig::default()
    };
    let (clock, net, n0, n1) = net_with(4, tcp);
    net.update_default_policy(LinkPolicy::try_new(false, 0, 5_000, 0).unwrap());
    set_current_node(Some(n1));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 82)).unwrap();
    set_current_node(Some(n0));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 82));
    let client = wait_connect(&clock, &net, &mut connect, 1_000_000).unwrap();
    drive(&clock, &net, 100_000);
    let server = listener.try_accept().unwrap();
    client.try_write(b"ab").unwrap();
    client.try_write(b"cd").unwrap();
    drive(&clock, &net, 100_000);
    assert_eq!(read_avail(&server).unwrap(), b"abcd");

    let (clock, net, n0, _n1) = net_with(5, TcpConfig::default());
    set_current_node(Some(n0));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 9));
    let err = wait_connect(&clock, &net, &mut connect, 20_000_000).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(net.tcp_conn_count(), 0);

    let tcp = TcpConfig {
        connect_timeout_ns: 500_000,
        rto_initial_ns: 20_000,
        ..TcpConfig::default()
    };
    let (clock, net, n0, n1) = net_with(6, tcp);
    net.update_default_policy(LinkPolicy::try_new(false, 0, 30_000, 0).unwrap());
    set_current_node(Some(n1.clone()));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 83)).unwrap();
    set_current_node(Some(n0.clone()));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 83));
    let _ = poll_fut(Pin::new(&mut connect));
    drive(&clock, &net, 30_000);
    net.update_default_policy(LinkPolicy::try_new(true, 0, 0, 0).unwrap());
    net.on_node_kill(&n1, 2);
    drop(listener);
    let err = wait_connect(&clock, &net, &mut connect, 2_000_000).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert_eq!(net.tcp_conn_count(), 0);

    let (clock, net, n0, n1) = net_with(7, TcpConfig::default());
    set_current_node(Some(n1.clone()));
    let listener = SimTcpListener::bind(&net, sock([10, 0, 0, 2], 84)).unwrap();
    set_current_node(Some(n0));
    let mut connect = SimTcpStream::connect(&net, sock([10, 0, 0, 2], 84));
    let client = wait_connect(&clock, &net, &mut connect, 1_000_000).unwrap();
    drive(&clock, &net, 10_000);
    let _server = listener.try_accept().unwrap();
    net.on_node_kill(&n1, 2);
    drive(&clock, &net, 10_000);
    assert_eq!(
        client.try_read(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    conserved(&net.stat());
}

#[test]
fn unix_backlog_datagram_and_rpc_timeouts() {
    let (clock, net, n0, n1) = net_with(1, TcpConfig::default());
    let _listener = SimUnixListener::bind_on_node(&net, &n0, "/q").unwrap();
    let mut held = Vec::new();
    for _ in 0..MAX_UNIX_ACCEPT_BACKLOG {
        held.push(SimUnixStream::connect_on_node(&net, &n0, "/q").unwrap());
    }
    let err = SimUnixStream::connect_on_node(&net, &n0, "/q").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    let err = SimUnixListener::bind_on_node(&net, &n0, "/q").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AddrInUse);

    let bound = SimUnixDatagram::bind(&net, &n0, "/in").unwrap();
    let loose = SimUnixDatagram::unbound(&net, &n0).unwrap();
    loose.send_to("/in", b"hello!!!").unwrap();
    let mut buf = [0u8; 3];
    let (n, from) = bound.try_recv_from(&mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf, b"hel");
    assert!(from.is_none());
    let filler = [1u8; 8];
    for _ in 0..MAX_UNIX_DATAGRAM_MAILBOX {
        loose.send_to("/in", &filler).unwrap();
    }
    assert_eq!(
        loose.send_to("/in", &filler).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    set_current_node(Some(n1.clone()));
    let server_ep = Arc::new(SimEndpoint::bind(&net, sock([10, 0, 0, 2], 90)).unwrap());
    let router = RpcRouter::new(Arc::clone(&server_ep));
    router.register_handler(crate::MethodId(7), Ok);
    set_current_node(Some(n0.clone()));
    let client_ep = Arc::new(SimEndpoint::bind(&net, sock([10, 0, 0, 1], 91)).unwrap());
    let client = RpcRouter::new(client_ep);
    net.update_default_policy(LinkPolicy::try_new(true, 0, 0, 0).unwrap());
    let mut call = client.call(
        sock([10, 0, 0, 2], 90),
        crate::MethodId(7),
        b"ping",
        Some(25_000),
    );
    let _ = poll_fut(Pin::new(&mut call));
    drive(&clock, &net, 25_000);
    match poll_fut(Pin::new(&mut call)) {
        Poll::Ready(Err(RpcError::TimedOut { .. })) => {}
        _other => panic!("expected timeout"),
    }
    drop(call);

    net.update_default_policy(LinkPolicy::default());
    let mut call = client.call(
        sock([10, 0, 0, 2], 90),
        crate::MethodId(7),
        b"ping",
        Some(5_000_000),
    );
    let _ = poll_fut(Pin::new(&mut call));
    net.on_node_kill(&n0, 2);
    match poll_fut(Pin::new(&mut call)) {
        Poll::Ready(Err(RpcError::Transport(_))) => {}
        _other => panic!("expected transport reset"),
    }
    let _ = router;
    let _ = n1;
}

#[test]
fn ephemeral_fs_fence_dirty_quota_and_sync_dir() {
    let fs = SimEphemeralFs::new(EphemeralFsConfig {
        policy: EphemeralFsPolicy::RevertUnsyncedOnKill,
    });
    let node = NodeId("n0".into());
    fs.on_node_create(&node, 1);
    fs.write(&node, "/a", b"v1").unwrap();
    assert_eq!(fs.read(&node, "/a").unwrap(), b"v1");
    let file = fs.open_rw(&node, "/a", false, false).unwrap();
    file.set_len(4).unwrap();
    assert!(file.metadata().unwrap().len >= 4);
    assert_eq!(fs.read(&node, "/a").unwrap().len(), 4);
    file.sync_all().unwrap();
    fs.sync_dir(&node).unwrap();
    fs.write(&node, "/a", b"dirty-unsynced").unwrap();
    fs.rename(&node, "/a", "/b").unwrap();
    fs.write(&node, "/c", b"temp").unwrap();
    fs.remove_file(&node, "/c").unwrap();
    fs.on_node_kill(&node);
    let stale = fs.open_rw(&node, "/a", true, true).unwrap_err();
    assert_eq!(stale.kind(), ErrorKind::Other);
    assert!(stale.to_string().contains("ephemeral fs node not live"));
    fs.on_node_restart(&node, 3);
    assert_eq!(fs.read(&node, "/a").unwrap(), b"v1\0\0");
    assert!(fs.read(&node, "/b").is_err());
    fs.write(&node, "/b", b"kept").unwrap();
    fs.open_rw(&node, "/b", false, false)
        .unwrap()
        .sync_all()
        .unwrap();
    fs.rename(&node, "/b", "/d").unwrap();
    fs.remove_file(&node, "/a").unwrap();
    fs.sync_dir(&node).unwrap();
    fs.on_node_kill(&node);
    fs.on_node_restart(&node, 5);
    assert!(fs.read(&node, "/a").is_err());
    assert_eq!(fs.read(&node, "/d").unwrap(), b"kept");
    let ro = fs.open_read(&node, "/d").unwrap();
    assert_eq!(
        ro.write_all_at(b"no", 0).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        ro.set_len(1).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fs.remove_file(&node, "/d").unwrap();
    let big = fs.create(&node, "/big").unwrap();
    assert_eq!(
        big.set_len(MAX_EPHEMERAL_FILE_BYTES + 1)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    big.set_len(MAX_EPHEMERAL_FILE_BYTES).unwrap();
    let extra = fs.create(&node, "/extra").unwrap();
    extra.set_len(MAX_EPHEMERAL_FILE_BYTES).unwrap();
    let more = fs.create(&node, "/more").unwrap();
    assert_eq!(
        more.write_all_at(&[1], 0).unwrap_err().kind(),
        ErrorKind::Other
    );
}
