#![cfg(feature = "dual_runtime")]

use std::{
    cell::RefCell,
    net::Ipv4Addr,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use xqua_rs::{
    CampaignConfig, CampaignRunner, EndpointId, ExecutionBackend, LinkPolicy, NetStat, NodeId,
    ShardId, SimContext, SimError, SimHarness, SimSeed, SimTcpStream, SuiteKind,
    kimojio_shim::{DualPlaneDriver, message_pipe, operations},
    tokio_shim::{self, TcpListener, TcpStream},
};

struct DualCampaign {
    done: Arc<AtomicU64>,
    errors: Arc<std::sync::Mutex<Vec<String>>>,
}

impl DualCampaign {
    fn new() -> Self {
        Self {
            done: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

fn note(errors: &std::sync::Mutex<Vec<String>>, message: impl Into<String>) {
    errors.lock().expect("errors").push(message.into());
}

fn conserved(stat: &NetStat) -> bool {
    stat.frames_submitted == stat.frames_enqueued + stat.frames_dropped
        && stat.frames_enqueued
            == stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
}

impl SimHarness for DualCampaign {
    fn setup(&mut self, ctx: &mut SimContext) {
        let (tx, rx) = message_pipe::<Vec<u8>>(4);
        let net = Arc::clone(&ctx.kernel.net);
        let done = Arc::clone(&self.done);
        let errors = Arc::clone(&self.errors);

        let errors_n1 = Arc::clone(&errors);
        let done_n1 = Arc::clone(&done);
        ctx.kernel
            .spawn_on_node(NodeId("n1".into()), async move {
                let listener = match TcpListener::bind((Ipv4Addr::new(10, 0, 0, 2), 9_101)).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        note(&errors_n1, format!("replica bind {err}"));
                        return;
                    }
                };
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        note(&errors_n1, format!("replica accept {err}"));
                        return;
                    }
                };
                let mut buf = [0u8; 4];
                if let Err(err) = tokio_shim::AsyncReadExt::read_exact(&mut stream, &mut buf).await
                {
                    note(&errors_n1, format!("replica read {err}"));
                    return;
                }
                if &buf != b"ping" {
                    note(&errors_n1, "replica payload");
                    return;
                }
                done_n1.fetch_add(1, Ordering::SeqCst);
            })
            .expect("spawn n1 replica");

        let errors_in = Arc::clone(&errors);
        ctx.kernel
            .spawn_on_node(NodeId("n0".into()), async move {
                let listener = match TcpListener::bind((Ipv4Addr::new(10, 0, 0, 1), 9_000)).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        note(&errors_in, format!("ingress bind {err}"));
                        return;
                    }
                };
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        note(&errors_in, format!("ingress accept {err}"));
                        return;
                    }
                };
                let mut buf = [0u8; 4];
                if let Err(err) = tokio_shim::AsyncReadExt::read_exact(&mut stream, &mut buf).await
                {
                    note(&errors_in, format!("ingress read {err}"));
                    return;
                }
                if let Err(err) = tx.send(buf.to_vec()).await {
                    note(&errors_in, format!("pipe {err}"));
                }
            })
            .expect("spawn n0 ingress");

        let errors_shard = Arc::clone(&errors);
        let done_shard = Arc::clone(&done);
        ctx.kernel
            .spawn_on_shard(
                ShardId {
                    node: NodeId("n0".into()),
                    thread_index: 0,
                },
                async move {
                    let local = Rc::new(RefCell::new(0u8));
                    let msg = match rx.recv().await {
                        Ok(msg) => msg,
                        Err(_) => {
                            note(&errors_shard, "pipe closed");
                            return;
                        }
                    };
                    *local.borrow_mut() = msg.len() as u8;
                    let fd = match operations::open("replica", true, true, false).await {
                        Ok(fd) => fd,
                        Err(err) => {
                            note(&errors_shard, format!("open {err}"));
                            return;
                        }
                    };
                    if let Err(err) = operations::write_at(&fd, &msg, 0).await {
                        note(&errors_shard, format!("write {err}"));
                        return;
                    }
                    let stream = match SimTcpStream::connect(
                        &net,
                        (Ipv4Addr::new(10, 0, 0, 2), 9_101),
                    )
                    .await
                    {
                        Ok(stream) => stream,
                        Err(err) => {
                            note(&errors_shard, format!("replicate {err}"));
                            return;
                        }
                    };
                    if let Err(err) = stream.write_all(&msg).await {
                        note(&errors_shard, format!("replicate write {err}"));
                        return;
                    }
                    if let Err(err) = operations::sleep(Duration::from_millis(1)).await {
                        note(&errors_shard, format!("hold {err}"));
                        return;
                    }
                    if *local.borrow() != 4 {
                        note(&errors_shard, "shard length");
                        return;
                    }
                    done_shard.fetch_add(1, Ordering::SeqCst);
                },
            )
            .expect("spawn n0 shard");

        let errors_client = errors;
        ctx.kernel
            .spawn_on_node(NodeId("n1".into()), async move {
                let mut stream = match TcpStream::connect((Ipv4Addr::new(10, 0, 0, 1), 9_000)).await
                {
                    Ok(stream) => stream,
                    Err(err) => {
                        note(&errors_client, format!("client connect {err}"));
                        return;
                    }
                };
                if let Err(err) = tokio_shim::AsyncWriteExt::write_all(&mut stream, b"ping").await {
                    note(&errors_client, format!("client write {err}"));
                    return;
                }
                tokio_shim::sleep(Duration::from_millis(1)).await;
            })
            .expect("spawn n1 client");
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
                            "dual campaign finished {}",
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
fn dual_plane_driver_is_deterministic_across_faults() {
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
        || DualPlaneDriver::from_seed(SimSeed(0x2a)),
        DualCampaign::new,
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
    assert_eq!(report.driver, "dual");
    assert!(report.seeds_total >= 8);
    assert_eq!(report.seeds_failed, 0);
}
