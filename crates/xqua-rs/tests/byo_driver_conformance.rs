//! External `RuntimeDriver` + `VirtualFs` conformance. Public `xqua_rs` traits only.

use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use xqua_rs::{
    AssertionKind, CampaignConfig, CampaignRunner, DriveOutcome, DriverError, ExecutionBackend,
    FaultKind, NetStat, NodeEvent, NodeId, NodeState, RuntimeDriver, ScheduledFault, SimContext,
    SimEndpoint, SimError, SimFileMeta, SimHarness, SimKernel, SimSeed, SimSignal,
    StaticFaultSchedule, SuiteKind, Tag, VirtualFile, VirtualFs,
};

const MAX_BYO_ACTOR_QUEUE: usize = 256;
const BYO_PORT: u16 = 7_400;
const BYO_TAG: Tag = 7;
const BYO_FILE_CAP: usize = 1 << 20;

fn conserved(stat: &NetStat) -> bool {
    stat.frames_submitted == stat.frames_enqueued + stat.frames_dropped
        && stat.frames_enqueued
            == stat.frames_delivered + stat.frames_in_flight + stat.frames_purged_on_reset
}

fn io_driver(err: io::Error) -> DriverError {
    DriverError::Custom(err.to_string())
}

#[derive(Debug)]
struct CrashBytes {
    synced: Vec<u8>,
    dirty: Vec<u8>,
    dirty_flag: bool,
    never_synced: bool,
}

impl CrashBytes {
    fn fresh() -> Self {
        Self {
            synced: Vec::new(),
            dirty: Vec::new(),
            dirty_flag: false,
            never_synced: true,
        }
    }

    fn visible(&self) -> &[u8] {
        if self.dirty_flag {
            &self.dirty
        } else {
            &self.synced
        }
    }
}

#[derive(Debug)]
struct CrashFile {
    bytes: Arc<Mutex<CrashBytes>>,
}

impl VirtualFile for CrashFile {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let bytes = self.bytes.lock().expect("crash file");
        let src = bytes.visible();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= src.len() {
            return Ok(0);
        }
        let n = buf.len().min(src.len() - start);
        buf[..n].copy_from_slice(&src[start..start + n]);
        Ok(n)
    }

    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        let mut bytes = self.bytes.lock().expect("crash file");
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "offset does not fit usize"))?;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "write exceeds address space")
        })?;
        if end > BYO_FILE_CAP {
            return Err(io::Error::new(ErrorKind::FileTooLarge, "byo file cap"));
        }
        if bytes.dirty.len() < end {
            bytes.dirty.resize(end, 0);
        }
        bytes.dirty[start..end].copy_from_slice(buf);
        bytes.dirty_flag = true;
        Ok(())
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        let len = usize::try_from(size)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "len does not fit usize"))?;
        if len > BYO_FILE_CAP {
            return Err(io::Error::new(ErrorKind::FileTooLarge, "byo file cap"));
        }
        let mut bytes = self.bytes.lock().expect("crash file");
        bytes.dirty.resize(len, 0);
        bytes.dirty_flag = true;
        Ok(())
    }

    fn sync_all(&self) -> io::Result<()> {
        self.sync_data()
    }

    fn sync_data(&self) -> io::Result<()> {
        let mut bytes = self.bytes.lock().expect("crash file");
        bytes.synced = bytes.dirty.clone();
        bytes.dirty_flag = false;
        bytes.never_synced = false;
        Ok(())
    }

    fn metadata(&self) -> io::Result<SimFileMeta> {
        let bytes = self.bytes.lock().expect("crash file");
        Ok(SimFileMeta {
            len: bytes.visible().len() as u64,
            is_dir: false,
            readonly: false,
        })
    }
}

type CrashFileKey = (NodeId, String);
type SharedCrashBytes = Arc<Mutex<CrashBytes>>;

#[derive(Debug)]
struct ExternalCrashFs {
    files: Mutex<BTreeMap<CrashFileKey, SharedCrashBytes>>,
}

impl ExternalCrashFs {
    fn new() -> Self {
        Self {
            files: Mutex::new(BTreeMap::new()),
        }
    }

    fn on_kill(&self, node: &NodeId) {
        let mut files = self.files.lock().expect("crash fs");
        let keys: Vec<_> = files
            .keys()
            .filter(|(owner, _)| owner == node)
            .cloned()
            .collect();
        for key in keys {
            let Some(slot) = files.get(&key).cloned() else {
                continue;
            };
            let mut bytes = slot.lock().expect("crash file");
            if bytes.never_synced {
                drop(bytes);
                files.remove(&key);
            } else if bytes.dirty_flag {
                bytes.dirty = bytes.synced.clone();
                bytes.dirty_flag = false;
            }
        }
    }

    fn on_restart(&self, _node: &NodeId) {}

    fn require_path(path: &str) -> io::Result<&str> {
        if path.is_empty() {
            Err(io::Error::new(ErrorKind::InvalidInput, "empty path"))
        } else {
            Ok(path)
        }
    }

    fn slot(&self, node: &NodeId, path: &str, create: bool) -> io::Result<Arc<Mutex<CrashBytes>>> {
        let path = Self::require_path(path)?.to_string();
        let mut files = self.files.lock().expect("crash fs");
        if let Some(existing) = files.get(&(node.clone(), path.clone())) {
            return Ok(Arc::clone(existing));
        }
        if !create {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        }
        let bytes = Arc::new(Mutex::new(CrashBytes::fresh()));
        files.insert((node.clone(), path), Arc::clone(&bytes));
        Ok(bytes)
    }
}

impl VirtualFs for ExternalCrashFs {
    fn create(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>> {
        let bytes = self.slot(node, path, true)?;
        {
            let mut bytes = bytes.lock().expect("crash file");
            *bytes = CrashBytes::fresh();
        }
        Ok(Arc::new(CrashFile { bytes }))
    }

    fn open_read(&self, node: &NodeId, path: &str) -> io::Result<Arc<dyn VirtualFile>> {
        let bytes = self.slot(node, path, false)?;
        Ok(Arc::new(CrashFile { bytes }))
    }

    fn open_rw(
        &self,
        node: &NodeId,
        path: &str,
        create: bool,
        truncate: bool,
    ) -> io::Result<Arc<dyn VirtualFile>> {
        let bytes = self.slot(node, path, create)?;
        if truncate {
            let mut bytes = bytes.lock().expect("crash file");
            *bytes = CrashBytes::fresh();
        }
        Ok(Arc::new(CrashFile { bytes }))
    }

    fn read(&self, node: &NodeId, path: &str) -> io::Result<Vec<u8>> {
        let file = self.open_read(node, path)?;
        let meta = file.metadata()?;
        let mut buf = vec![0u8; meta.len as usize];
        let n = file.read_at(&mut buf, 0)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn remove_file(&self, node: &NodeId, path: &str) -> io::Result<()> {
        let path = Self::require_path(path)?.to_string();
        let mut files = self.files.lock().expect("crash fs");
        if files.remove(&(node.clone(), path)).is_none() {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        }
        Ok(())
    }

    fn rename(&self, node: &NodeId, from: &str, to: &str) -> io::Result<()> {
        let from = Self::require_path(from)?.to_string();
        let to = Self::require_path(to)?.to_string();
        let mut files = self.files.lock().expect("crash fs");
        let Some(bytes) = files.remove(&(node.clone(), from.clone())) else {
            return Err(io::Error::new(ErrorKind::NotFound, "file not found"));
        };
        if files.contains_key(&(node.clone(), to.clone())) {
            files.insert((node.clone(), from), bytes);
            return Err(io::Error::new(ErrorKind::AlreadyExists, "path exists"));
        }
        files.insert((node.clone(), to), bytes);
        Ok(())
    }

    fn metadata(&self, node: &NodeId, path: &str) -> io::Result<SimFileMeta> {
        self.open_read(node, path)?.metadata()
    }
}

struct ByoNodeActor {
    paused: bool,
    endpoint: Option<SimEndpoint>,
    addr: Option<SocketAddr>,
    inbox: VecDeque<Vec<u8>>,
    last_signal: Option<SimSignal>,
}

impl ByoNodeActor {
    fn new() -> Self {
        Self {
            paused: false,
            endpoint: None,
            addr: None,
            inbox: VecDeque::new(),
            last_signal: None,
        }
    }
}

struct ByoPollingRuntimeDriver {
    fs: Arc<dyn VirtualFs>,
    journal: Arc<ExternalCrashFs>,
    actors: BTreeMap<NodeId, (u64, ByoNodeActor)>,
    event_log: Vec<NodeEvent>,
}

impl ByoPollingRuntimeDriver {
    fn new(fs: Arc<dyn VirtualFs>, journal: Arc<ExternalCrashFs>) -> Self {
        Self {
            fs,
            journal,
            actors: BTreeMap::new(),
            event_log: Vec::new(),
        }
    }

    fn fresh_pair() -> (Arc<dyn VirtualFs>, Arc<ExternalCrashFs>, Self) {
        let journal = Arc::new(ExternalCrashFs::new());
        let fs: Arc<dyn VirtualFs> = journal.clone();
        let driver = Self::new(Arc::clone(&fs), Arc::clone(&journal));
        (fs, journal, driver)
    }

    fn bind_actor(
        kernel: &SimKernel,
        node: &NodeId,
        actor: &mut ByoNodeActor,
    ) -> Result<(), DriverError> {
        if actor.endpoint.is_some() {
            return Ok(());
        }
        let ip = kernel
            .net
            .node_ip(node)
            .ok_or_else(|| DriverError::Custom(format!("byo node {} has no ip", node.0)))?;
        let endpoint =
            SimEndpoint::bind(&kernel.net, SocketAddr::new(ip, BYO_PORT)).map_err(io_driver)?;
        actor.addr = Some(endpoint.local_addr().map_err(io_driver)?);
        actor.endpoint = Some(endpoint);
        Ok(())
    }

    fn ensure_conserved(kernel: &SimKernel) -> Result<(), DriverError> {
        let stat = kernel.net.stat();
        if conserved(&stat) {
            Ok(())
        } else {
            Err(DriverError::Custom(format!(
                "byo netstat conservation broken: {stat:?}"
            )))
        }
    }

    fn poll_actors(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        let live: Vec<NodeId> = self
            .actors
            .iter()
            .filter(|(id, (generation, actor))| {
                !actor.paused
                    && kernel.nodes.generation(id) == Some(*generation)
                    && matches!(kernel.nodes.state(id), Some(NodeState::Running))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for node in &live {
            let _ = kernel.buggify.fire_on_node(node, "byo", 0, &mut kernel.rng);
        }
        let peers: BTreeMap<NodeId, SocketAddr> = self
            .actors
            .iter()
            .filter_map(|(id, (_, actor))| actor.addr.map(|addr| (id.clone(), addr)))
            .collect();
        for node in &live {
            let targets: Vec<SocketAddr> = peers
                .iter()
                .filter(|(id, _)| *id != node)
                .map(|(_, addr)| *addr)
                .collect();
            if let Some((_, actor)) = self.actors.get_mut(node)
                && let Some(endpoint) = actor.endpoint.as_ref()
            {
                for addr in &targets {
                    endpoint.send_to(*addr, BYO_TAG, b"hb").map_err(io_driver)?;
                }
                loop {
                    match endpoint.try_recv_from(BYO_TAG).map_err(io_driver)? {
                        None => break,
                        Some(message) => {
                            if actor.inbox.len() >= MAX_BYO_ACTOR_QUEUE {
                                return Err(DriverError::Custom(
                                    "byo actor queue overflow".to_string(),
                                ));
                            }
                            actor.inbox.push_back(message.payload);
                        }
                    }
                }
            }
            let file = self
                .fs
                .open_rw(node, "state.bin", true, false)
                .map_err(io_driver)?;
            file.write_all_at(b"B", 0).map_err(io_driver)?;
            file.sync_all().map_err(io_driver)?;
        }
        Ok(())
    }
}

impl RuntimeDriver for ByoPollingRuntimeDriver {
    fn driver_name(&self) -> &str {
        "byo:custom_poll"
    }

    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        if kernel.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        self.actors.clear();
        self.event_log.clear();
        for id in kernel.nodes.node_ids() {
            let generation = kernel.nodes.generation(&id).unwrap_or(1);
            self.actors.insert(id, (generation, ByoNodeActor::new()));
        }
        Ok(())
    }

    fn on_node_event(
        &mut self,
        kernel: &mut SimKernel,
        event: NodeEvent,
    ) -> Result<(), DriverError> {
        self.event_log.push(event.clone());
        match event {
            NodeEvent::Spawned { node, generation } => {
                let entry = self
                    .actors
                    .entry(node.clone())
                    .or_insert_with(|| (generation, ByoNodeActor::new()));
                entry.0 = generation;
                entry.1.paused = false;
                Self::bind_actor(kernel, &node, &mut entry.1)?;
            }
            NodeEvent::Paused { node, generation } => {
                if let Some((r#gen, actor)) = self.actors.get_mut(&node)
                    && *r#gen == generation
                {
                    actor.paused = true;
                }
            }
            NodeEvent::Resumed { node, generation } => {
                if let Some((r#gen, actor)) = self.actors.get_mut(&node)
                    && *r#gen == generation
                {
                    actor.paused = false;
                }
            }
            NodeEvent::Killed { node, .. } => {
                self.journal.on_kill(&node);
                self.actors.remove(&node);
            }
            NodeEvent::Restarted { node, generation } => {
                self.journal.on_restart(&node);
                self.actors
                    .insert(node.clone(), (generation, ByoNodeActor::new()));
                if let Some((_, actor)) = self.actors.get_mut(&node) {
                    Self::bind_actor(kernel, &node, actor)?;
                }
            }
            NodeEvent::Signaled {
                node,
                generation,
                signal,
            } => {
                if let Some((r#gen, actor)) = self.actors.get_mut(&node)
                    && *r#gen == generation
                {
                    actor.last_signal = Some(signal);
                }
            }
            NodeEvent::Exited { node, .. } => {
                self.journal.on_kill(&node);
                self.actors.remove(&node);
            }
        }
        Ok(())
    }

    fn drive_tick(
        &mut self,
        kernel: &mut SimKernel,
        _tick: u64,
        horizon_ns: u64,
    ) -> Result<DriveOutcome, DriverError> {
        let outcome = kernel.step_until_ns(horizon_ns)?;
        self.poll_actors(kernel)?;
        Self::ensure_conserved(kernel)?;
        Ok(outcome)
    }

    fn on_seed_end(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        let _signaled = self
            .actors
            .values()
            .any(|(_, actor)| actor.last_signal.is_some() || !actor.inbox.is_empty());
        if self.event_log.is_empty() && !kernel.nodes.node_ids().is_empty() {
            return Err(DriverError::Custom("byo event log empty".to_string()));
        }
        let _ = _signaled;
        Self::ensure_conserved(kernel)
    }
}

fn campaign(seed_count: usize, ticks: u64, time_limit_ns: Option<u64>) -> CampaignConfig {
    CampaignConfig {
        suite: SuiteKind::Qa,
        backend: ExecutionBackend::Instrumented,
        root_seed: SimSeed(0x5A17),
        seed_count,
        ticks_per_seed: ticks,
        tick_ns: 1_000_000,
        nodes: 2,
        max_skew_ms: 1_000,
        time_limit_ns,
    }
}

struct ByoHarness {
    journal: Arc<ExternalCrashFs>,
    probe_fs: bool,
}

impl SimHarness for ByoHarness {
    fn setup(&mut self, ctx: &mut SimContext) {
        ctx.assertions
            .declare("netstat", AssertionKind::Always)
            .unwrap();
        ctx.assertions
            .declare("traffic", AssertionKind::Sometimes)
            .unwrap();
        ctx.assertions
            .declare("ghost", AssertionKind::Unreachable)
            .unwrap();
        let mut faults = StaticFaultSchedule::new();
        let schedule = [
            (
                1u64,
                FaultKind::NetPartition {
                    a: "n0".into(),
                    b: "n1".into(),
                    partitioned: true,
                },
            ),
            (
                2,
                FaultKind::NetPartition {
                    a: "n0".into(),
                    b: "n1".into(),
                    partitioned: false,
                },
            ),
            (3, FaultKind::NodePause { node: "n0".into() }),
            (4, FaultKind::NodeResume { node: "n0".into() }),
            (
                5,
                FaultKind::NodeSignal {
                    node: "n0".into(),
                    signal: SimSignal::SigUsr1,
                },
            ),
            (6, FaultKind::BuggifyToggle { enabled: false }),
            (7, FaultKind::BuggifyToggle { enabled: true }),
            (8, FaultKind::NodeKill { node: "n1".into() }),
            (9, FaultKind::NodeRestart { node: "n1".into() }),
        ];
        for (trigger_step, kind) in schedule {
            faults.push(ScheduledFault { trigger_step, kind });
        }
        ctx.faults = Box::new(faults);
        let _ = &self.journal;
    }

    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
        let stat = ctx.kernel.net.stat();
        ctx.assertions
            .record(
                "netstat",
                AssertionKind::Always,
                conserved(&stat),
                "netstat",
            )
            .map_err(|err| SimError::HarnessStep {
                detail: err.to_string(),
            })?;
        ctx.assertions
            .record(
                "traffic",
                AssertionKind::Sometimes,
                stat.frames_submitted > 0,
                "traffic",
            )
            .map_err(|err| SimError::HarnessStep {
                detail: err.to_string(),
            })?;
        if self.probe_fs && tick == 1 {
            let n1 = NodeId("n1".into());
            let file = self
                .journal
                .open_rw(&n1, "note", true, true)
                .map_err(|err| SimError::HarnessStep {
                    detail: err.to_string(),
                })?;
            file.write_all_at(b"DIRTY", 0)
                .map_err(|err| SimError::HarnessStep {
                    detail: err.to_string(),
                })?;
        }
        if self.probe_fs && tick == 8 {
            let n1 = NodeId("n1".into());
            let missing = self.journal.open_read(&n1, "note");
            if missing.is_ok() {
                return Err(SimError::HarnessStep {
                    detail: "unsynced note survived node kill".into(),
                });
            }
            let durable =
                self.journal
                    .read(&n1, "state.bin")
                    .map_err(|err| SimError::HarnessStep {
                        detail: err.to_string(),
                    })?;
            if durable != b"B" {
                return Err(SimError::HarnessStep {
                    detail: format!("durable state.bin = {durable:?}"),
                });
            }
        }
        Ok(())
    }
}

struct Idle;

impl SimHarness for Idle {
    fn setup(&mut self, _ctx: &mut SimContext) {}

    fn step(&mut self, _ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
        Ok(())
    }
}

struct RngLeak {
    extra: bool,
}

impl SimHarness for RngLeak {
    fn setup(&mut self, ctx: &mut SimContext) {
        if self.extra {
            let _ = ctx.kernel.rng.next_u64();
        }
    }

    fn step(&mut self, _ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
        Ok(())
    }
}

#[test]
fn byo_driver_full_campaign_and_determinism_parity() {
    let cfg = campaign(12, 12, None);
    let journal = Arc::new(ExternalCrashFs::new());
    let fs: Arc<dyn VirtualFs> = journal.clone();
    let report = CampaignRunner::check_determinism_with_driver(
        &cfg,
        {
            let fs = Arc::clone(&fs);
            let journal = Arc::clone(&journal);
            move || ByoPollingRuntimeDriver::new(Arc::clone(&fs), Arc::clone(&journal))
        },
        {
            let journal = Arc::clone(&journal);
            move || ByoHarness {
                journal: Arc::clone(&journal),
                probe_fs: false,
            }
        },
    )
    .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.driver, "byo:custom_poll");
    assert!(report.passed);
    assert_eq!(report.seeds_total, 12);
    assert_eq!(report.seeds_failed, 0);
    assert!(report.runs.iter().all(|run| {
        !run.rng_trace_digest.is_empty() && run.rng_trace_digest != "0x0000000000000000"
    }));
}

#[test]
fn byo_driver_stamps_repro_banner_on_time_limit_and_catches_rng_divergence() {
    let mut kernel = xqua_rs::SimKernel::with_seed_and_config(
        SimSeed(1),
        xqua_rs::SimConfig {
            allow_system_thread: true,
            ..xqua_rs::SimConfig::default()
        },
    );
    let journal = Arc::new(ExternalCrashFs::new());
    let mut driver = ByoPollingRuntimeDriver::new(journal.clone() as Arc<dyn VirtualFs>, journal);
    let err = driver.on_seed_start(&mut kernel).unwrap_err();
    assert!(matches!(err, DriverError::SystemThreadForbidden));

    let cfg = campaign(1, 1, Some(1));
    let err = CampaignRunner::run_with_driver(
        &cfg,
        || {
            let (_fs, journal, driver) = ByoPollingRuntimeDriver::fresh_pair();
            let _ = journal;
            driver
        },
        || Idle,
    )
    .unwrap_err();
    let SimError::CampaignFailed(report) = err else {
        panic!("expected campaign failure");
    };
    let banner = report.runs[0].repro_banner.clone().unwrap_or_default();
    assert!(banner.contains("XQUA_SIM_SEED=0x"), "{banner}");
    assert!(banner.contains("fault=time_limit_exceeded"), "{banner}");

    let cfg = campaign(1, 1, None);
    let calls = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let calls_factory = std::rc::Rc::clone(&calls);
    let err = CampaignRunner::check_determinism_with_driver(
        &cfg,
        || {
            let (_fs, journal, driver) = ByoPollingRuntimeDriver::fresh_pair();
            let _ = journal;
            driver
        },
        move || {
            let n = calls_factory.get();
            calls_factory.set(n.saturating_add(1));
            RngLeak { extra: n >= 1 }
        },
    )
    .unwrap_err();
    let SimError::NondeterminismDetected { detail, .. } = err else {
        panic!("expected rng divergence");
    };
    assert!(detail.contains("draw"), "{detail}");
}

#[test]
fn virtual_fs_external_impl_conformance_for_igi_phase_b() {
    let cfg = campaign(1, 12, None);
    let journal = Arc::new(ExternalCrashFs::new());
    let fs: Arc<dyn VirtualFs> = journal.clone();
    let report = CampaignRunner::run_with_driver(
        &cfg,
        {
            let fs = Arc::clone(&fs);
            let journal = Arc::clone(&journal);
            move || ByoPollingRuntimeDriver::new(Arc::clone(&fs), Arc::clone(&journal))
        },
        {
            let journal = Arc::clone(&journal);
            move || ByoHarness {
                journal: Arc::clone(&journal),
                probe_fs: true,
            }
        },
    )
    .unwrap_or_else(|err| panic!("{err}"));
    assert!(report.passed, "{report:?}");
    let n0 = NodeId("n0".into());
    let meta = fs.metadata(&n0, "state.bin").unwrap();
    assert_eq!(meta.len, 1);
    assert!(!meta.is_dir);
    assert!(!meta.readonly);
    let bytes = fs.read(&n0, "state.bin").unwrap();
    assert_eq!(bytes, b"B");
    let n1 = NodeId("n1".into());
    assert!(fs.open_read(&n1, "note").is_err());
    let restarted = fs.read(&n1, "state.bin").unwrap();
    assert_eq!(restarted, b"B");
}
