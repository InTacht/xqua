#![cfg(feature = "tokio_shim")]

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use xqua_rs::{
    CampaignConfig, CampaignRunner, EndpointId, ExecutionBackend, LinkPolicy, NetStat, NodeId,
    SimContext, SimError, SimHarness, SimSeed, SuiteKind,
    tokio_shim::{self, JoinSet, TcpListener, TcpStream, TokioShimDriver, sleep, spawn, timeout},
};

struct TokioCampaign {
    done: Arc<AtomicU64>,
    errors: Arc<std::sync::Mutex<Vec<String>>>,
}

impl TokioCampaign {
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

impl SimHarness for TokioCampaign {
    fn setup(&mut self, ctx: &mut SimContext) {
        let done = Arc::clone(&self.done);
        let errors = Arc::clone(&self.errors);
        let shared = Arc::new(tokio_shim::sync::Mutex::new(0u64));
        let (tx, mut rx) = tokio_shim::sync::mpsc::channel::<u32>(4);
        let shared_n0 = Arc::clone(&shared);
        let errors_n0 = Arc::clone(&errors);
        let done_n0 = Arc::clone(&done);
        ctx.kernel
            .spawn_on_node(NodeId("n0".into()), async move {
                let listener = match TcpListener::bind((Ipv4Addr::new(10, 0, 0, 1), 9_000)).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        note(&errors_n0, format!("bind {err}"));
                        return;
                    }
                };
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        note(&errors_n0, format!("accept {err}"));
                        return;
                    }
                };
                let mut buf = [0u8; 4];
                if let Err(err) = tokio_shim::AsyncReadExt::read_exact(&mut stream, &mut buf).await
                {
                    note(&errors_n0, format!("read {err}"));
                    return;
                }
                if &buf != b"ping" {
                    note(&errors_n0, "payload mismatch");
                    return;
                }
                {
                    let mut guard = shared_n0.lock().await;
                    *guard = guard.saturating_add(1);
                }
                if let Err(err) = tokio_shim::fs::write("note.txt", b"ok").await {
                    note(&errors_n0, format!("fs write {err}"));
                    return;
                }
                match tokio_shim::fs::read("note.txt").await {
                    Ok(bytes) if bytes == b"ok" => {}
                    Ok(_) => {
                        note(&errors_n0, "fs bytes mismatch");
                        return;
                    }
                    Err(err) => {
                        note(&errors_n0, format!("fs read {err}"));
                        return;
                    }
                }
                if let Err(err) = tokio_shim::ctrl_c().await {
                    note(&errors_n0, format!("ctrl_c {err}"));
                    return;
                }
                match rx.recv().await {
                    Some(7) => {}
                    other => {
                        note(&errors_n0, format!("mpsc {other:?}"));
                        return;
                    }
                }
                done_n0.fetch_add(1, Ordering::SeqCst);
            })
            .expect("spawn n0");

        let errors_n1 = errors;
        let done_n1 = done;
        let shared_n1 = shared;
        ctx.kernel
            .spawn_on_node(NodeId("n1".into()), async move {
                let mut stream = match TcpStream::connect((Ipv4Addr::new(10, 0, 0, 1), 9_000)).await
                {
                    Ok(stream) => stream,
                    Err(err) => {
                        note(&errors_n1, format!("connect {err}"));
                        return;
                    }
                };
                if let Err(err) = tokio_shim::AsyncWriteExt::write_all(&mut stream, b"ping").await {
                    note(&errors_n1, format!("write {err}"));
                    return;
                }
                {
                    let mut guard = shared_n1.lock().await;
                    *guard = guard.saturating_add(1);
                }
                match timeout(
                    Duration::from_millis(20),
                    TcpStream::connect((Ipv4Addr::new(10, 0, 0, 1), 1)),
                )
                .await
                {
                    Ok(Err(_)) | Err(_) => {}
                    Ok(Ok(_)) => {
                        note(&errors_n1, "closed port accepted a connection");
                        return;
                    }
                }
                let mut set = JoinSet::new();
                set.spawn(async { 1u32 });
                match set.join_next().await {
                    Some(Ok(1)) => {}
                    other => {
                        note(&errors_n1, format!("joinset {other:?}"));
                        return;
                    }
                }
                if let Err(err) = tx.send(7).await {
                    note(&errors_n1, format!("send {err}"));
                    return;
                }
                spawn(async {
                    sleep(Duration::from_millis(1)).await;
                });
                if !tokio_shim::Handle::current().send_ctrl_c(&NodeId("n0".into())) {
                    note(&errors_n1, "ctrl_c send rejected");
                    return;
                }
                done_n1.fetch_add(1, Ordering::SeqCst);
            })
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
                let policy =
                    LinkPolicy::try_new(false, 0, 0, 0).map_err(|err| SimError::HarnessStep {
                        detail: err.to_string(),
                    })?;
                let n0 = EndpointId("n0".into());
                let n1 = EndpointId("n1".into());
                ctx.kernel.net.set_link(&n0, &n1, policy.clone());
                ctx.kernel.net.set_link(&n1, &n0, policy);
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
                            "tokio shim campaign finished {}",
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
fn tokio_shim_driver_is_deterministic_across_faults() {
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
        || TokioShimDriver::from_seed(SimSeed(0x2a)),
        TokioCampaign::new,
    )
    .unwrap_or_else(|err| panic!("{err}"));
    assert!(report.passed);
    assert_eq!(report.driver, "tokio_shim");
    assert!(report.seeds_total >= 8);
    assert_eq!(report.seeds_failed, 0);
}
