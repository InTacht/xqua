use std::{
    io::{ErrorKind, Write},
    net::{IpAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

use super::*;
use crate::{
    clock::{Clock, MonoNanos, SimClock},
    entropy::{SimRng, SimSeed},
};

// A completed `connect` on loopback does not guarantee the listener's accept
// queue is visible to a non-blocking `accept` on the first poll, so wait for
// readiness with a bounded deadline instead of assuming one poll sees it.
fn poll_until_frame(transport: &OsTcpFrameTransport, local: &EndpointId) -> Vec<InboundFrame> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let frames = transport.poll_frames(local).unwrap();
        if !frames.is_empty() {
            return frames;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a frame on {}",
            local.0
        );
        std::thread::yield_now();
    }
}

fn poll_until_error(transport: &OsTcpFrameTransport, local: &EndpointId) -> std::io::Error {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match transport.poll_frames(local) {
            Ok(frames) => assert!(
                frames.is_empty(),
                "unexpected frames before error: {frames:?}"
            ),
            Err(err) => return err,
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a poll error on {}",
            local.0
        );
        std::thread::yield_now();
    }
}

#[test]
fn tcp_frame_roundtrip_and_oversize_header_rejected() {
    let transport = OsTcpFrameTransport::new();
    let a = transport.bind_ephemeral().unwrap();
    let b = transport.bind_ephemeral().unwrap();
    transport.send_frame(&a, &b, b"ping-frame").unwrap();
    let frames = poll_until_frame(&transport, &b);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, b"ping-frame");

    let mut stream = TcpStream::connect(b.0.parse::<std::net::SocketAddr>().unwrap()).unwrap();
    stream
        .write_all(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes())
        .unwrap();
    stream.write_all(&[0u8]).unwrap();
    let err = poll_until_error(&transport, &b);
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

#[test]
fn delivery_is_ordered_and_partition_or_drop_suppresses_frames() {
    let clock = Arc::new(SimClock::new());
    let net = SimNetwork::new(Arc::clone(&clock), SimRng::new(SimSeed(1)));
    let a = EndpointId("a".into());
    let b = EndpointId("b".into());
    net.set_link(&a, &b, LinkPolicy::try_new(false, 0, 10, 0).unwrap());
    net.send_frame(&a, &b, b"second").unwrap();
    net.set_link(&a, &b, LinkPolicy::try_new(false, 0, 5, 0).unwrap());
    net.send_frame(&a, &b, b"first").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(clock.advance_ns(5), MonoNanos(5));
    let frames = net.poll_frames(&b).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, b"first");
    assert_eq!(clock.advance_ns(5), MonoNanos(10));
    let frames = net.poll_frames(&b).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, b"second");

    net.set_link(&a, &b, LinkPolicy::try_new(false, 0, 0, 0).unwrap());
    net.send_frame(&a, &b, b"seq-a").unwrap();
    net.send_frame(&a, &b, b"seq-b").unwrap();
    let frames = net.poll_frames(&b).unwrap();
    assert_eq!(
        frames
            .iter()
            .map(|frame| frame.payload.as_slice())
            .collect::<Vec<_>>(),
        [b"seq-a".as_slice(), b"seq-b".as_slice()]
    );

    net.set_link(&a, &b, LinkPolicy::try_new(true, 0, 0, 0).unwrap());
    net.send_frame(&a, &b, b"blocked").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());

    net.set_link(&a, &b, LinkPolicy::try_new(false, 1_000_000, 0, 0).unwrap());
    net.send_frame(&a, &b, b"dropped").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());

    net.set_link(&a, &b, LinkPolicy::try_new(false, 0, 0, 5).unwrap());
    net.send_frame(&a, &b, b"jitter").unwrap();
    clock.advance_ns(5);
    assert_eq!(net.poll_frames(&b).unwrap().len(), 1);
}

#[test]
fn oversize_send_is_rejected_before_partition_and_policy_is_validated() {
    assert_eq!(MAX_FRAME_BYTES, 16 * 1024 * 1024);
    let err = LinkPolicy::try_new(false, 1_000_001, 0, 0).unwrap_err();
    assert_eq!(err.drop_ppm, 1_000_001);
    assert!(LinkPolicy::try_new(false, 1_000_000, 0, 0).is_ok());

    let clock = Arc::new(SimClock::new());
    let net = SimNetwork::new(Arc::clone(&clock), SimRng::new(SimSeed(1)));
    let a = EndpointId("a".into());
    let b = EndpointId("b".into());
    net.set_link(&a, &b, LinkPolicy::try_new(true, 0, 0, 0).unwrap());
    let err = net
        .send_frame(&a, &b, &vec![0u8; MAX_FRAME_BYTES + 1])
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err.to_string().contains("16 MiB"));
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(net.stat(), NetStat::default());
}

fn assert_conserved(stat: &NetStat) {
    assert_eq!(
        stat.frames_submitted,
        stat.frames_enqueued + stat.frames_dropped
    );
    assert_eq!(
        stat.frames_enqueued,
        stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
    );
}

#[test]
fn clog_reset_dns_and_stat_conservation() {
    let clock = Arc::new(SimClock::new());
    let net = SimNetwork::new(Arc::clone(&clock), SimRng::new(SimSeed(1)));
    let a = EndpointId("a".into());
    let b = EndpointId("b".into());
    let c = EndpointId("c".into());

    net.set_link(
        &a,
        &b,
        LinkPolicy::try_new(false, 1_000_000, 40, 3).unwrap(),
    );
    net.clog_link(&a, &b);
    net.unclog_link(&a, &b);
    net.send_frame(&a, &b, b"still-dropped").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(net.stat().frames_dropped, 1);

    net.set_link(&a, &b, LinkPolicy::try_new(false, 0, 40, 0).unwrap());
    net.clog_link(&a, &b);
    net.unclog_link(&a, &b);
    net.send_frame(&a, &b, b"delayed").unwrap();
    clock.advance_ns(39);
    assert!(net.poll_frames(&b).unwrap().is_empty());
    clock.advance_ns(1);
    assert_eq!(net.poll_frames(&b).unwrap()[0].payload, b"delayed");

    net.clog_node_out(&a);
    net.send_frame(&a, &b, b"out-clog").unwrap();
    net.send_frame(&b, &a, b"reverse").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(net.poll_frames(&a).unwrap()[0].payload, b"reverse");
    net.unclog_node_out(&a);

    net.clog_node_in(&b);
    net.send_frame(&a, &b, b"in-clog").unwrap();
    net.send_frame(&b, &a, b"egress").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(net.poll_frames(&a).unwrap()[0].payload, b"egress");
    net.unclog_node_in(&b);
    assert_eq!(
        net.node_filter(&b),
        NodeNetFilter {
            clog_in: false,
            clog_out: false,
        }
    );

    net.clog_node(&a);
    net.send_frame(&a, &b, b"both").unwrap();
    net.send_frame(&b, &a, b"both-in").unwrap();
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert!(net.poll_frames(&a).unwrap().is_empty());
    net.unclog_node(&a);

    net.send_frame(&a, &b, b"ab").unwrap();
    net.send_frame(&b, &c, b"bc").unwrap();
    net.send_frame(&c, &a, b"ca").unwrap();
    assert_eq!(net.reset_node(&a), 2);
    assert!(net.poll_frames(&b).unwrap().is_empty());
    assert_eq!(net.poll_frames(&c).unwrap()[0].payload, b"bc");
    assert_conserved(&net.stat());

    let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
    let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
    let mut dns = SimDns::new();
    dns.add_record("node.example", ip_a);
    dns.add_record("node.example", ip_b);
    dns.add_record("node.example", ip_a);
    assert_eq!(dns.lookup("node.example"), &[ip_a, ip_b]);
    assert!(dns.lookup("missing.example").is_empty());
    dns.insert("node.example", vec![ip_b]);
    assert_eq!(dns.lookup("node.example"), &[ip_b]);
    dns.remove("node.example");
    assert!(dns.lookup("node.example").is_empty());

    net.add_dns_record("node.example", ip_a);
    net.add_dns_record("node.example", ip_b);
    net.add_dns_record("node.example", ip_a);
    assert_eq!(net.lookup_dns("node.example"), vec![ip_a, ip_b]);
    assert_eq!(
        net.lookup_dns("node.example"),
        net.lookup_dns("node.example")
    );
    net.remove_dns_records("node.example");
    assert!(net.lookup_dns("node.example").is_empty());
    assert_conserved(&net.stat());
    let _ = Clock::mono_now(clock.as_ref());
}
