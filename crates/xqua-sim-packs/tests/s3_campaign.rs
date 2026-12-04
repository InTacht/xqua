#![forbid(unsafe_code)]

use std::{
    future::Future,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use xqua_rs::{
    AssertionKind, Clock, ExecutionBackend, FaultKind, NetStat, NodeId, NodeState, ScheduledFault,
    SimSeed, StaticFaultSchedule,
};
use xqua_sim::{CampaignConfig, CampaignRunner, SimContext, SimError, SimHarness, SuiteKind};
use xqua_sim_packs::{
    PutCondition, PutObjectRequest, S3Client, S3Config, S3Error, S3NodePlugin, S3Server,
    S3ServiceState, S3StorageMode,
};

fn conserved(stat: &NetStat) -> bool {
    stat.frames_submitted == stat.frames_enqueued + stat.frames_dropped
        && stat.frames_enqueued
            == stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
}

fn record(
    ctx: &mut SimContext,
    id: &str,
    kind: AssertionKind,
    cond: bool,
    detail: &str,
) -> Result<(), SimError> {
    ctx.assertions
        .record(id, kind, cond, detail)
        .map_err(|err| SimError::HarnessStep {
            detail: err.to_string(),
        })
}

fn step_err(err: impl ToString) -> SimError {
    SimError::HarnessStep {
        detail: err.to_string(),
    }
}

fn drive<T>(
    ctx: &SimContext,
    server: &S3Server,
    fut: impl Future<Output = T>,
) -> Result<T, String> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    for _ in 0..16 {
        if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
            return Ok(value);
        }
        ctx.net.deliver_due();
        loop {
            match server.pump_once() {
                Ok(true) => continue,
                Ok(false) => break,
                Err(err) => return Err(err.to_string()),
            }
        }
        ctx.net.deliver_due();
    }
    Err("rpc did not complete".into())
}

fn stays_pending(ctx: &SimContext, server: &S3Server, fut: impl Future) -> Result<bool, String> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    let _ = fut.as_mut().poll(&mut cx);
    ctx.net.deliver_due();
    loop {
        match server.pump_once() {
            Ok(true) => continue,
            Ok(false) => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    ctx.net.deliver_due();
    Ok(matches!(fut.as_mut().poll(&mut cx), Poll::Pending))
}

struct S3Campaign {
    state: Option<Arc<S3ServiceState>>,
    n1: Option<S3Client>,
    n2: Option<S3Client>,
    upload_id: Option<String>,
    seq_at_kill: u64,
}

impl S3Campaign {
    fn new() -> Self {
        Self {
            state: None,
            n1: None,
            n2: None,
            upload_id: None,
            seq_at_kill: 0,
        }
    }
}

fn server_addr() -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 9000))
}

fn put(key: &str, body: &[u8], condition: PutCondition) -> PutObjectRequest {
    PutObjectRequest {
        bucket: "wal".into(),
        key: key.into(),
        body: body.to_vec(),
        content_type: None,
        metadata: Default::default(),
        condition,
    }
}

impl SimHarness for S3Campaign {
    fn setup(&mut self, ctx: &mut SimContext) {
        ctx.assertions
            .declare("netstat", AssertionKind::Always)
            .expect("declare");
        ctx.assertions
            .declare("wal_exclusive", AssertionKind::Always)
            .expect("declare");
        ctx.assertions
            .declare("multipart_reclaimed", AssertionKind::Always)
            .expect("declare");
        ctx.assertions
            .declare("objects_survive", AssertionKind::Always)
            .expect("declare");
        ctx.assertions
            .declare("restarted", AssertionKind::Sometimes)
            .expect("declare");
        let mut faults = StaticFaultSchedule::new();
        faults.push(ScheduledFault {
            trigger_step: 1,
            kind: FaultKind::NetPartition {
                a: "n0".into(),
                b: "n1".into(),
                partitioned: true,
            },
        });
        faults.push(ScheduledFault {
            trigger_step: 2,
            kind: FaultKind::NetPartition {
                a: "n0".into(),
                b: "n1".into(),
                partitioned: false,
            },
        });
        faults.push(ScheduledFault {
            trigger_step: 3,
            kind: FaultKind::NodePause { node: "n2".into() },
        });
        faults.push(ScheduledFault {
            trigger_step: 4,
            kind: FaultKind::NodeResume { node: "n2".into() },
        });
        faults.push(ScheduledFault {
            trigger_step: 8,
            kind: FaultKind::NodeKill { node: "n0".into() },
        });
        faults.push(ScheduledFault {
            trigger_step: 9,
            kind: FaultKind::NodeRestart { node: "n0".into() },
        });
        ctx.faults = Box::new(faults);

        let clock: Arc<dyn Clock> = ctx.scheduler.clock().base();
        let state = S3ServiceState::new(
            S3Config {
                storage_mode: S3StorageMode::DurableAcrossRestart,
                abort_inflight_multipart_on_kill: true,
                ..S3Config::default()
            },
            clock,
        );
        let server = Arc::new(
            S3Server::bind(&ctx.net, server_addr(), Arc::clone(&state)).expect("bind server"),
        );
        let n1 = S3Client::bind(&ctx.net, "10.0.0.2:0", server_addr(), Some(5_000_000_000))
            .expect("bind n1");
        let n2 = S3Client::bind(&ctx.net, "10.0.0.3:0", server_addr(), Some(5_000_000_000))
            .expect("bind n2");
        let mut plugin = S3NodePlugin::new(NodeId("n0".into()), Arc::clone(&state));
        plugin.attach_server(server);
        ctx.plugins.register(plugin);
        self.state = Some(state);
        self.n1 = Some(n1);
        self.n2 = Some(n2);
    }

    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
        let state = Arc::clone(self.state.as_ref().expect("state"));
        let n1 = self.n1.clone().expect("n1");
        let n2 = self.n2.clone().expect("n2");
        if ctx.nodes.is_running(&NodeId("n0".into())) {
            let bound = ctx
                .plugins
                .get::<S3NodePlugin>()
                .and_then(|plugin| plugin.server())
                .is_some();
            if !bound {
                let rebound = S3Server::bind(&ctx.net, server_addr(), Arc::clone(&state))
                    .map_err(step_err)?;
                ctx.plugins
                    .get_mut::<S3NodePlugin>()
                    .expect("plugin")
                    .attach_server(Arc::new(rebound));
            }
        }
        let server = ctx
            .plugins
            .get::<S3NodePlugin>()
            .and_then(|plugin| plugin.server());

        if tick == 0 {
            let server = server.as_ref().expect("server");
            drive(ctx, server, n1.create_bucket("wal"))
                .map_err(step_err)?
                .map_err(step_err)?;
            let won = drive(
                ctx,
                server,
                n1.put_object(put(
                    "wal/n1/0001",
                    b"from-n1",
                    PutCondition::IfNoneMatchStar,
                )),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            let lost = drive(
                ctx,
                server,
                n2.put_object(put(
                    "wal/n1/0001",
                    b"from-n2",
                    PutCondition::IfNoneMatchStar,
                )),
            )
            .map_err(step_err)?
            .unwrap_err();
            let exclusive = matches!(lost, S3Error::PreconditionFailed { .. })
                && drive(ctx, server, n1.get_object("wal", "wal/n1/0001", None))
                    .map_err(step_err)?
                    .map_err(step_err)?
                    .body
                    == b"from-n1"
                && won.etag.starts_with('"');
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                exclusive,
                "split brain",
            )?;
            let upload = drive(
                ctx,
                server,
                n2.create_multipart_upload("wal", "snap", None, Default::default()),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            drive(
                ctx,
                server,
                n2.upload_part("wal", "snap", &upload, 1, b"snap-part".to_vec()),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            self.upload_id = Some(upload);
            drive(
                ctx,
                server,
                n1.put_object(put(
                    "manifest.bin",
                    b"manifest-v1",
                    PutCondition::Unconditional,
                )),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
        } else if tick == 1 {
            let server = server.as_ref().expect("server");
            let pending = stays_pending(
                ctx,
                server,
                n1.put_object(put("blocked", b"nope", PutCondition::Unconditional)),
            )
            .map_err(step_err)?;
            let absent = matches!(
                state.get_object("wal", "blocked", None),
                Err(S3Error::NoSuchKey { .. })
            );
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                pending && absent && wal_held(&state),
                "partition delivered a write",
            )?;
        } else if tick == 2 {
            let server = server.as_ref().expect("server");
            drive(
                ctx,
                server,
                n1.put_object(put("wal/n1/0002", b"seg-2", PutCondition::IfNoneMatchStar)),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                wal_held(&state),
                "wal lost",
            )?;
        } else if tick == 3 {
            let paused = ctx.nodes.state(&NodeId("n2".into())) == Some(NodeState::Paused);
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                paused && wal_held(&state),
                "pause",
            )?;
        } else if tick == 4 {
            let server = server.as_ref().expect("server");
            let running = ctx.nodes.state(&NodeId("n2".into())) == Some(NodeState::Running);
            let head = drive(ctx, server, n2.head_object("wal", "manifest.bin"))
                .map_err(step_err)?
                .map_err(step_err)?;
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                running && head.content_length == b"manifest-v1".len() as u64 && wal_held(&state),
                "resume",
            )?;
        } else if tick < 8 {
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                wal_held(&state),
                "hold",
            )?;
            if tick == 7 {
                self.seq_at_kill = state.next_upload_seq();
                record(
                    ctx,
                    "multipart_reclaimed",
                    AssertionKind::Always,
                    state.active_upload_count() == 1,
                    "upload missing before kill",
                )?;
            }
        } else if tick == 8 {
            let reclaimed = state.active_upload_count() == 0
                && state.used_bytes() == b"from-n1".len() + b"manifest-v1".len() + b"seg-2".len()
                && state.next_upload_seq() == self.seq_at_kill
                && state.get_object("wal", "manifest.bin", None).unwrap().body == b"manifest-v1";
            let killed = ctx
                .plugins
                .get::<S3NodePlugin>()
                .and_then(|plugin| plugin.killed_generation())
                == Some(1)
                && server.is_none();
            record(
                ctx,
                "multipart_reclaimed",
                AssertionKind::Always,
                reclaimed,
                "inflight survived kill",
            )?;
            record(
                ctx,
                "objects_survive",
                AssertionKind::Always,
                reclaimed,
                "committed bytes",
            )?;
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                killed && wal_held(&state),
                "kill",
            )?;
        } else if tick == 9 {
            let server = server.as_ref().expect("rebound server");
            let body = drive(ctx, server, n1.get_object("wal", "manifest.bin", None))
                .map_err(step_err)?
                .map_err(step_err)?;
            let generation = ctx.nodes.generation(&NodeId("n0".into()));
            let restarted = ctx
                .plugins
                .get::<S3NodePlugin>()
                .and_then(|plugin| plugin.restart_generation());
            let fresh = drive(
                ctx,
                server,
                n2.create_multipart_upload("wal", "after", None, Default::default()),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            drive(
                ctx,
                server,
                n2.abort_multipart_upload("wal", "after", &fresh),
            )
            .map_err(step_err)?
            .map_err(step_err)?;
            let seq_advanced = fresh != self.upload_id.clone().unwrap_or_default()
                && state.next_upload_seq() == self.seq_at_kill.saturating_add(1);
            let live = generation.is_some_and(|r#gen| r#gen >= 2)
                && restarted == generation
                && body.body == b"manifest-v1"
                && state.active_upload_count() == 0
                && seq_advanced;
            record(
                ctx,
                "objects_survive",
                AssertionKind::Always,
                live,
                "restart lost objects",
            )?;
            record(ctx, "restarted", AssertionKind::Sometimes, live, "restart")?;
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                wal_held(&state),
                "after restart",
            )?;
            record(
                ctx,
                "multipart_reclaimed",
                AssertionKind::Always,
                state.used_bytes() == b"from-n1".len() + b"manifest-v1".len() + b"seg-2".len(),
                "bytes after restart",
            )?;
        } else {
            record(
                ctx,
                "wal_exclusive",
                AssertionKind::Always,
                wal_held(&state),
                "tail",
            )?;
            record(
                ctx,
                "objects_survive",
                AssertionKind::Always,
                state
                    .get_object("wal", "manifest.bin", None)
                    .ok()
                    .map(|obj| obj.body)
                    == Some(b"manifest-v1".to_vec()),
                "tail objects",
            )?;
        }

        record(
            ctx,
            "netstat",
            AssertionKind::Always,
            conserved(&ctx.net.stat()),
            "netstat",
        )?;
        Ok(())
    }
}

fn wal_held(state: &S3ServiceState) -> bool {
    matches!(
        state.get_object("wal", "wal/n1/0001", None),
        Ok(obj) if obj.body == b"from-n1"
    )
}

#[test]
fn s3_campaign_is_deterministic_across_faults() {
    let config = CampaignConfig {
        suite: SuiteKind::Integration,
        backend: ExecutionBackend::Instrumented,
        root_seed: SimSeed(0x5EED),
        seed_count: 12,
        ticks_per_seed: 16,
        tick_ns: 1_000_000,
        nodes: 3,
        max_skew_ms: 1_000,
        time_limit_ns: None,
    };
    let report =
        CampaignRunner::check_determinism(&config, S3Campaign::new).unwrap_or_else(|err| {
            panic!("campaign {err}");
        });
    assert!(report.passed, "{report:?}");
    assert_eq!(report.seeds_total, 12);
    assert!(report.runs.iter().all(|run| run.passed));
}

#[cfg(feature = "dual_runtime")]
#[test]
fn dual_runtime_clients_share_one_server() {
    use std::rc::Rc;

    use xqua_rs::{
        ShardId, SimConfig, SimKernel, kimojio_shim::runtime::RuntimeHandle, tokio_shim::task,
    };

    let mut kernel = SimKernel::with_seed_and_config(
        SimSeed(7),
        SimConfig {
            nodes: 2,
            ..SimConfig::default()
        },
    );
    let clock: Arc<dyn Clock> = kernel.scheduler.clock().base();
    let state = S3ServiceState::new(S3Config::default(), clock);
    let server =
        Arc::new(S3Server::bind(&kernel.net, server_addr(), Arc::clone(&state)).expect("server"));
    let tokio_client = S3Client::bind(
        &kernel.net,
        "10.0.0.2:0",
        server_addr(),
        Some(5_000_000_000),
    )
    .expect("tokio");
    let shard_client = S3Client::bind(
        &kernel.net,
        "10.0.0.2:0",
        server_addr(),
        Some(5_000_000_000),
    )
    .expect("shard");
    let driven = kernel
        .try_block_on(async move {
            let background = Arc::clone(&server);
            task::spawn(async move { background.serve().await });
            task::spawn(async move { tokio_client.create_bucket("dual").await })
                .await
                .map_err(|err| err.to_string())?
                .map_err(|err| err.to_string())?;
            let shard = ShardId {
                node: NodeId("n1".into()),
                thread_index: 0,
            };
            RuntimeHandle::try_current()
                .map_err(|err| err.to_string())?
                .spawn_on_shard(shard, async move {
                    let local = Rc::new(1u8);
                    let written = shard_client
                        .put_object(PutObjectRequest {
                            bucket: "dual".into(),
                            key: "from-shard".into(),
                            body: b"shard".to_vec(),
                            content_type: None,
                            metadata: Default::default(),
                            condition: PutCondition::Unconditional,
                        })
                        .await
                        .map_err(|err| err.to_string());
                    drop(local);
                    written
                })
                .map_err(|err| err.to_string())?
                .await
                .map_err(|err| err.to_string())?
        })
        .expect("block_on");
    driven.expect("shard put");
    assert_eq!(
        state.get_object("dual", "from-shard", None).unwrap().body,
        b"shard"
    );
}
