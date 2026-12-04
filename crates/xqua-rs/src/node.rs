use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
    sync::Arc,
    task::Waker,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub String);

/// Plane B shard pin. Not `Copy`: `NodeId` owns its name, and a copied shard id
/// would make generation fencing look cheap.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShardId {
    pub node: NodeId,
    pub thread_index: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimSignal {
    CtrlC,
    SigTerm,
    SigHup,
    SigUsr1,
    SigUsr2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeState {
    Running,
    Paused,
    Killed,
    Exited,
}

/// Panic restart policy. Catching panics requires `panic = "unwind"`
/// (the standard Cargo dev, test, and release profile). Under
/// `panic = "abort"`, `catch_unwind` cannot intercept panics.
///
/// `Matching` restarts are not budgeted in L1: every matching panic
/// restarts the node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RestartOnPanicPolicy {
    #[default]
    Never,
    Always,
    /// Case-sensitive substring match: `panic_message.contains(pattern)`.
    Matching(String),
}

impl RestartOnPanicPolicy {
    pub fn matches(&self, message: &str) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::Matching(sub) => message.contains(sub.as_str()),
        }
    }
}

pub type NodeInitFn = Arc<dyn Fn(&NodeId, u64) + Send + Sync>;

#[derive(Clone)]
pub struct NodeSpec {
    pub id: NodeId,
    pub ip: Option<IpAddr>,
    pub cores: usize,
    pub restart_policy: RestartOnPanicPolicy,
    pub init: Option<NodeInitFn>,
}

pub struct NodeBuilder {
    id: NodeId,
    ip: Option<IpAddr>,
    cores: usize,
    restart_policy: RestartOnPanicPolicy,
    init: Option<NodeInitFn>,
}

impl NodeBuilder {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: NodeId(id.into()),
            ip: None,
            cores: 1,
            restart_policy: RestartOnPanicPolicy::Never,
            init: None,
        }
    }

    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.ip = Some(ip);
        self
    }

    pub fn cores(mut self, cores: usize) -> Self {
        self.cores = cores;
        self
    }

    pub fn restart_on_panic(mut self) -> Self {
        self.restart_policy = RestartOnPanicPolicy::Always;
        self
    }

    pub fn restart_on_panic_matching(mut self, pattern: impl Into<String>) -> Self {
        self.restart_policy = RestartOnPanicPolicy::Matching(pattern.into());
        self
    }

    pub fn init<F>(mut self, init: F) -> Self
    where
        F: Fn(&NodeId, u64) + Send + Sync + 'static,
    {
        self.init = Some(Arc::new(init));
        self
    }

    pub fn build_spec(self) -> NodeSpec {
        NodeSpec {
            id: self.id,
            ip: self.ip,
            cores: self.cores.max(1),
            restart_policy: self.restart_policy,
            init: self.init,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: NodeId,
    pub state: NodeState,
    pub generation: u64,
    pub ctrl_c_pending: bool,
    pub cores: usize,
    pub ip: Option<IpAddr>,
    pub restart_policy: RestartOnPanicPolicy,
    pub pending_signals: BTreeSet<SimSignal>,
}

pub trait NodeLifecycleHook: Send + Sync + fmt::Debug {
    fn on_node_start(&mut self, _node: &NodeId, _generation: u64) {}
    fn on_node_kill(&mut self, _node: &NodeId, _generation: u64) {}
    fn on_node_restart(&mut self, _node: &NodeId, _new_generation: u64) {}
}

struct NodeExtra {
    init: Option<NodeInitFn>,
    signal_wakers: Vec<Waker>,
}

pub struct NodeRegistry {
    nodes: BTreeMap<NodeId, NodeInfo>,
    extras: BTreeMap<NodeId, NodeExtra>,
    hooks: Vec<Box<dyn NodeLifecycleHook>>,
}

impl NodeRegistry {
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            extras: BTreeMap::new(),
            hooks: Vec::new(),
        }
    }

    pub fn add_hook(&mut self, hook: Box<dyn NodeLifecycleHook>) {
        self.hooks.push(hook);
    }

    pub fn register(&mut self, id: NodeId, cores: usize) -> &NodeInfo {
        self.register_spec(NodeBuilder::new(id.0).cores(cores).build_spec())
            .0
    }

    pub fn register_spec(&mut self, spec: NodeSpec) -> (&NodeInfo, bool) {
        if self.nodes.contains_key(&spec.id) {
            let id = spec.id;
            return (&self.nodes[&id], false);
        }
        let NodeSpec {
            id,
            ip,
            cores,
            restart_policy,
            init,
        } = spec;
        self.nodes.insert(
            id.clone(),
            NodeInfo {
                id: id.clone(),
                state: NodeState::Running,
                generation: 1,
                ctrl_c_pending: false,
                cores: cores.max(1),
                ip,
                restart_policy,
                pending_signals: BTreeSet::new(),
            },
        );
        self.extras.insert(
            id.clone(),
            NodeExtra {
                init: init.clone(),
                signal_wakers: Vec::new(),
            },
        );
        if let Some(init) = init {
            init(&id, 1);
        }
        for hook in &mut self.hooks {
            hook.on_node_start(&id, 1);
        }
        (&self.nodes[&id], true)
    }

    pub fn state(&self, id: &NodeId) -> Option<NodeState> {
        self.nodes.get(id).map(|info| info.state)
    }

    pub fn info(&self, id: &NodeId) -> Option<&NodeInfo> {
        self.nodes.get(id)
    }

    pub fn generation(&self, id: &NodeId) -> Option<u64> {
        self.nodes.get(id).map(|info| info.generation)
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.nodes.keys().cloned().collect()
    }

    pub fn is_running(&self, id: &NodeId) -> bool {
        self.state(id) == Some(NodeState::Running)
    }

    pub fn is_exit(&self, id: &NodeId) -> bool {
        matches!(self.state(id), Some(NodeState::Killed | NodeState::Exited))
    }

    pub fn kill(&mut self, id: &NodeId) -> bool {
        let killed_gen = {
            let Some(info) = self.nodes.get_mut(id) else {
                return false;
            };
            if !matches!(info.state, NodeState::Running | NodeState::Paused) {
                return false;
            }
            let killed_gen = info.generation;
            info.state = NodeState::Killed;
            info.generation = info.generation.saturating_add(1);
            info.ctrl_c_pending = false;
            info.pending_signals.clear();
            killed_gen
        };
        self.wake_signals(id);
        for hook in &mut self.hooks {
            hook.on_node_kill(id, killed_gen);
        }
        true
    }

    pub fn restart(&mut self, id: &NodeId) -> Option<u64> {
        let generation = {
            let info = self.nodes.get_mut(id)?;
            info.generation = info.generation.saturating_add(1);
            info.state = NodeState::Running;
            info.ctrl_c_pending = false;
            info.pending_signals.clear();
            info.generation
        };
        let init = self.extras.get(id).and_then(|extra| extra.init.clone());
        self.wake_signals(id);
        if let Some(init) = init {
            init(id, generation);
        }
        for hook in &mut self.hooks {
            hook.on_node_restart(id, generation);
        }
        Some(generation)
    }

    pub fn pause(&mut self, id: &NodeId) -> bool {
        let Some(info) = self.nodes.get_mut(id) else {
            return false;
        };
        if info.state != NodeState::Running {
            return false;
        }
        info.state = NodeState::Paused;
        true
    }

    pub fn resume(&mut self, id: &NodeId) -> bool {
        let Some(info) = self.nodes.get_mut(id) else {
            return false;
        };
        if info.state != NodeState::Paused {
            return false;
        }
        info.state = NodeState::Running;
        true
    }

    pub fn mark_exited(&mut self, id: &NodeId) -> Option<u64> {
        let generation = {
            let info = self.nodes.get_mut(id)?;
            if !matches!(info.state, NodeState::Running | NodeState::Paused) {
                return None;
            }
            info.state = NodeState::Exited;
            info.ctrl_c_pending = false;
            info.pending_signals.clear();
            info.generation
        };
        self.wake_signals(id);
        Some(generation)
    }

    pub fn send_signal(&mut self, id: &NodeId, sig: SimSignal) -> bool {
        let delivered = {
            let Some(info) = self.nodes.get_mut(id) else {
                return false;
            };
            if !matches!(info.state, NodeState::Running | NodeState::Paused) {
                return false;
            }
            info.pending_signals.insert(sig);
            if sig == SimSignal::CtrlC {
                info.ctrl_c_pending = true;
            }
            true
        };
        if delivered {
            self.wake_signals(id);
        }
        delivered
    }

    pub fn contains_signal(&self, id: &NodeId, sig: SimSignal) -> bool {
        self.nodes
            .get(id)
            .is_some_and(|info| info.pending_signals.contains(&sig))
    }

    pub fn poll_signal(&mut self, id: &NodeId, sig: SimSignal) -> bool {
        let Some(info) = self.nodes.get_mut(id) else {
            return false;
        };
        let present = info.pending_signals.remove(&sig);
        if sig == SimSignal::CtrlC {
            info.ctrl_c_pending = false;
        }
        present
    }

    pub fn send_ctrl_c(&mut self, id: &NodeId) -> bool {
        self.send_signal(id, SimSignal::CtrlC)
    }

    pub fn poll_ctrl_c(&mut self, id: &NodeId) -> bool {
        self.poll_signal(id, SimSignal::CtrlC)
    }

    pub fn register_signal_waker(&mut self, id: &NodeId, waker: Waker) {
        if let Some(extra) = self.extras.get_mut(id) {
            extra.signal_wakers.push(waker);
        }
    }

    fn wake_signals(&mut self, id: &NodeId) {
        if let Some(extra) = self.extras.get_mut(id) {
            for waker in extra.signal_wakers.drain(..) {
                waker.wake();
            }
        }
    }
}

impl Default for NodeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for NodeRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeRegistry")
            .field("nodes", &self.nodes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug)]
    struct RecordingHook {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl NodeLifecycleHook for RecordingHook {
        fn on_node_start(&mut self, node: &NodeId, generation: u64) {
            self.events
                .lock()
                .expect("hook")
                .push(format!("start:{}:{generation}", node.0));
        }

        fn on_node_kill(&mut self, node: &NodeId, generation: u64) {
            self.events
                .lock()
                .expect("hook")
                .push(format!("kill:{}:{generation}", node.0));
        }

        fn on_node_restart(&mut self, node: &NodeId, generation: u64) {
            self.events
                .lock()
                .expect("hook")
                .push(format!("restart:{}:{generation}", node.0));
        }
    }

    #[test]
    fn registry_lifecycle_hooks_and_ctrl_c() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut registry = NodeRegistry::new();
        registry.add_hook(Box::new(RecordingHook {
            events: Arc::clone(&events),
        }));
        let id = NodeId("n0".into());
        let info = registry.register(id.clone(), 0);
        assert_eq!(info.cores, 1);
        assert_eq!(info.generation, 1);
        assert_eq!(info.state, NodeState::Running);
        assert!(registry.is_running(&id));
        registry.register(id.clone(), 8);
        assert_eq!(registry.info(&id).unwrap().cores, 1);

        assert!(registry.pause(&id));
        assert!(!registry.pause(&id));
        assert_eq!(registry.state(&id), Some(NodeState::Paused));
        assert!(registry.resume(&id));
        assert!(!registry.resume(&id));

        assert!(registry.send_ctrl_c(&id));
        assert!(registry.poll_ctrl_c(&id));
        assert!(!registry.poll_ctrl_c(&id));

        assert!(registry.kill(&id));
        assert!(!registry.kill(&id));
        assert!(!registry.send_ctrl_c(&id));
        assert!(!registry.poll_ctrl_c(&id));
        assert_eq!(registry.generation(&id), Some(2));
        assert_eq!(registry.restart(&id), Some(3));
        assert!(registry.is_running(&id));
        assert_eq!(registry.info(&id).unwrap().generation, 3);

        let missing = NodeId("ghost".into());
        assert!(!registry.kill(&missing));
        assert_eq!(registry.restart(&missing), None);
        assert!(!registry.pause(&missing));
        assert!(!registry.send_ctrl_c(&missing));
        assert!(!registry.poll_ctrl_c(&missing));
        assert_eq!(registry.state(&missing), None);

        assert_eq!(
            events.lock().expect("hook").as_slice(),
            [
                "start:n0:1".to_string(),
                "kill:n0:1".to_string(),
                "restart:n0:3".to_string(),
            ]
        );
        let _ = format!("{:?}", registry);
    }

    #[test]
    fn signals_stay_in_sync_and_exit_does_not_bump_generation() {
        let mut registry = NodeRegistry::new();
        let id = NodeId("n0".into());
        let spec = NodeBuilder::new("n0").cores(2).build_spec();
        assert!(registry.register_spec(spec.clone()).1);
        assert!(!registry.register_spec(spec).1);
        assert_eq!(registry.info(&id).unwrap().cores, 2);
        assert!(registry.send_signal(&id, SimSignal::SigTerm));
        assert!(registry.poll_signal(&id, SimSignal::SigTerm));
        assert!(!registry.info(&id).unwrap().ctrl_c_pending);
        assert!(registry.send_ctrl_c(&id));
        assert!(
            registry
                .info(&id)
                .unwrap()
                .pending_signals
                .contains(&SimSignal::CtrlC)
        );
        assert!(registry.poll_signal(&id, SimSignal::CtrlC));
        assert!(!registry.info(&id).unwrap().ctrl_c_pending);
        assert_eq!(registry.mark_exited(&id), Some(1));
        assert!(registry.is_exit(&id));
        assert_eq!(registry.generation(&id), Some(1));
        assert!(!registry.send_signal(&id, SimSignal::SigHup));
        assert_eq!(registry.mark_exited(&id), None);
    }
}
