#![cfg(feature = "kimojio_shim")]

use std::{
    cell::RefCell,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use xqua_rs::{
    CampaignConfig, CampaignRunner, EndpointId, ExecutionBackend, FaultKind, LinkPolicy, NetStat,
    NodeId, ScheduledFault, ShardId, SimContext, SimError, SimHarness, SimSeed,
    StaticFaultSchedule, SuiteKind,
    kimojio_shim::{
        AsyncLock, KimojioShimDriver, SimErrno,
        operations::{self, io_scope},
    },
};

struct KimojioCampaign {
    done: Arc<AtomicU64>,
    errors: Arc<Mutex<Vec<String>>>,
}

impl KimojioCampaign {
    fn new() -> Self {
        Self {
            done: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

fn note(errors: &Mutex<Vec<String>>, message: impl Into<String>) {
    errors.lock().expect("errors").push(message.into());
}

fn conserved(stat: &NetStat) -> bool {
    stat.frames_submitted == stat.frames_enqueued + stat.frames_dropped
        && stat.frames_enqueued
            == stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
}

fn addr(octets: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((
        Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
        port,
    ))
}

impl SimHarness for KimojioCampaign {
    fn setup(&mut self, ctx: &mut SimContext) {
        let mut schedule = StaticFaultSchedule::new();
        schedule.push(ScheduledFault {
            trigger_step: 0,
            kind: FaultKind::RingErrnoFault {
                node: "n0".into(),
                thread_index: 0,
                op_count: 2,
                errno: SimErrno::EIO.0,
            },
        });
        ctx.faults = Box::new(schedule);

        let done = Arc::clone(&self.done);
        let errors = Arc::clone(&self.errors);
        let done_n0 = Arc::clone(&done);
        let errors_n0 = Arc::clone(&errors);
        ctx.kernel
            .spawn_on_shard(
                ShardId {
                    node: NodeId("n0".into()),
                    thread_index: 0,
                },
                async move {
                    let local = Rc::new(RefCell::new(0u32));
                    let lock = AsyncLock::new(0u8);
                    {
                        let mut guard = lock.lock().await;
                        *guard = 1;
                        *local.borrow_mut() = u32::from(*guard);
                    }
                    io_scope(async {
                        let mut nop = Box::pin(operations::nop());
                        std::future::poll_fn(|cx| {
                            let _ = nop.as_mut().poll(cx);
                            std::task::Poll::Ready(())
                        })
                        .await;
                        drop(nop);
                    })
                    .await;
                    let mut opened = None;
                    for _ in 0..4 {
                        match operations::open("note", true, true, false).await {
                            Ok(fd) => {
                                opened = Some(fd);
                                break;
                            }
                            Err(SimErrno::EIO) => continue,
                            Err(err) => {
                                note(&errors_n0, format!("open {err}"));
                                return;
                            }
                        }
                    }
                    let Some(fd) = opened else {
                        note(&errors_n0, "eio retries exhausted");
                        return;
                    };
                    let mut wrote = false;
                    for _ in 0..4 {
                        match operations::write_at(&fd, b"ok", 0).await {
                            Ok(_) => {
                                wrote = true;
                                break;
                            }
                            Err(SimErrno::EIO) => continue,
                            Err(err) => {
                                note(&errors_n0, format!("write {err}"));
                                return;
                            }
                        }
                    }
                    if !wrote {
                        note(&errors_n0, "eio retries exhausted");
                        return;
                    }
                    let mut synced = false;
                    for _ in 0..4 {
                        match operations::fdatasync(&fd).await {
                            Ok(()) => {
                                synced = true;
                                break;
                            }
                            Err(SimErrno::EIO) => continue,
                            Err(err) => {
                                note(&errors_n0, format!("sync {err}"));
                                return;
                            }
                        }
                    }
                    if !synced {
                        note(&errors_n0, "eio retries exhausted");
                        return;
                    }
                    let mut buf = [0u8; 2];
                    let mut nread = None;
                    for _ in 0..4 {
                        match operations::read_at(&fd, &mut buf, 0).await {
                            Ok(n) => {
                                nread = Some(n);
                                break;
                            }
                            Err(SimErrno::EIO) => continue,
                            Err(err) => {
                                note(&errors_n0, format!("read {err}"));
                                return;
                            }
                        }
                    }
                    if nread != Some(2) || &buf != b"ok" || *local.borrow() != 1 {
                        note(&errors_n0, "file or lock mismatch");
                        return;
                    }
                    let listener = match operations::socket_tcp().await {
                        Ok(fd) => fd,
                        Err(err) => {
                            note(&errors_n0, format!("socket {err}"));
                            return;
                        }
                    };
                    if let Err(err) = operations::bind(&listener, addr([10, 0, 0, 1], 9_000)).await
                    {
                        note(&errors_n0, format!("bind {err}"));
                        return;
                    }
                    let stream = match operations::accept(&listener).await {
                        Ok(fd) => fd,
                        Err(err) => {
                            note(&errors_n0, format!("accept {err}"));
                            return;
                        }
                    };
                    let mut ping = [0u8; 4];
                    match operations::recv(&stream, &mut ping).await {
                        Ok(4) if &ping == b"ping" => {}
                        Ok(_) => {
                            note(&errors_n0, "payload mismatch");
                            return;
                        }
                        Err(err) => {
                            note(&errors_n0, format!("recv {err}"));
                            return;
                        }
                    }
                    done_n0.fetch_add(1, Ordering::SeqCst);
                },
            )
            .expect("spawn n0");

        let done_n1 = done;
        let errors_n1 = errors;
        ctx.kernel
            .spawn_on_shard(
                ShardId {
                    node: NodeId("n1".into()),
                    thread_index: 0,
                },
                async move {
                    let sock = match operations::socket_tcp().await {
                        Ok(fd) => fd,
                        Err(err) => {
                            note(&errors_n1, format!("n1 socket {err}"));
                            return;
                        }
                    };
                    if let Err(err) = operations::connect(&sock, addr([10, 0, 0, 1], 9_000)).await {
                        note(&errors_n1, format!("connect {err}"));
                        return;
                    }
                    if let Err(err) = operations::send(&sock, b"ping").await {
                        note(&errors_n1, format!("send {err}"));
                        return;
                    }
                    if let Err(err) = operations::sleep(Duration::from_millis(1)).await {
                        note(&errors_n1, format!("hold {err}"));
                        return;
                    }
                    done_n1.fetch_add(1, Ordering::SeqCst);
                },
            )
            .expect("spawn n1");
    }

    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
        match tick {
            4 => {
                let policy =
                    LinkPolicy::try_new(true, 0, 0, 0).map_err(|err| SimError::HarnessStep {
                        detail: err.to_string(),
                    })?;
                let n0 = EndpointId("n0".into());
                let n1 = EndpointId("n1".into());
                ctx.kernel.net.set_link(&n0, &n1, policy.clone());
                ctx.kernel.net.set_link(&n1, &n0, policy);
            }
            5 => {
                ctx.kernel.pause_node(&NodeId("n0".into()));
            }
            6 => {
                ctx.kernel.resume_node(&NodeId("n0".into()));
                ctx.kernel.kill_node(&NodeId("n1".into()));
            }
            7 => {
                ctx.kernel.restart_node(&NodeId("n1".into()));
                let errors = self.errors.lock().expect("errors");
                if !errors.is_empty() {
                    return Err(SimError::HarnessStep {
                        detail: errors.join("; "),
                    });
                }
                if self.done.load(Ordering::SeqCst) != 2 {
                    return Err(SimError::HarnessStep {
                        detail: format!(
                            "kimojio campaign finished {}",
                            self.done.load(Ordering::SeqCst)
                        ),
                    });
                }
                if !conserved(&ctx.kernel.net.stat()) {
                    return Err(SimError::HarnessStep {
                        detail: "netstat conservation failed".into(),
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[test]
fn kimojio_shim_driver_is_deterministic_across_faults() {
    let config = CampaignConfig {
        suite: SuiteKind::Integration,
        backend: ExecutionBackend::Instrumented,
        root_seed: SimSeed(0x2a),
        seed_count: 8,
        ticks_per_seed: 8,
        tick_ns: 2_000_000_000,
        nodes: 2,
        max_skew_ms: 0,
        time_limit_ns: None,
    };
    let report = CampaignRunner::check_determinism_with_driver(
        &config,
        || KimojioShimDriver::from_seed(SimSeed(0x2a)),
        KimojioCampaign::new,
    )
    .unwrap_or_else(|err| {
        let detail = match &err {
            SimError::CampaignFailed(report) => report
                .runs
                .iter()
                .find(|run| !run.passed)
                .map(|run| run.failures.join("; "))
                .unwrap_or_default(),
            other => other.to_string(),
        };
        panic!("{err}: {detail}");
    });
    assert!(report.passed);
    assert_eq!(report.driver, "kimojio_shim");
    assert!(report.seeds_total >= 8);
    assert_eq!(report.seeds_failed, 0);
}
