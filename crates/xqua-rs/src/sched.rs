use std::{collections::BTreeMap, fmt};

use crate::{
    clock::{Clock, SimClusterClock},
    node::{NodeId, NodeState},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleNodeError {
    NodeKilled(NodeId),
}

impl fmt::Display for ScheduleNodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeKilled(node) => {
                write!(f, "cannot schedule task on killed node {}", node.0)
            }
        }
    }
}

impl std::error::Error for ScheduleNodeError {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimMetrics {
    pub tasks_scheduled: u64,
    pub tasks_executed: u64,
    pub tasks_cancelled: u64,
    pub tasks_purged_on_kill: u64,
}

struct QueuedTask {
    id: TaskId,
    node: Option<NodeId>,
    callback: Box<dyn FnOnce(&mut SimClusterClock)>,
}

struct PausedTask {
    id: TaskId,
    original_due: u64,
    seq: u64,
    callback: Box<dyn FnOnce(&mut SimClusterClock)>,
}

enum TaskLocation {
    Active { due: u64, seq: u64 },
    Paused { node: NodeId },
}

pub struct SimScheduler {
    clock: SimClusterClock,
    next_seq: u64,
    queue: BTreeMap<(u64, u64), QueuedTask>,
    by_id: BTreeMap<TaskId, TaskLocation>,
    paused: BTreeMap<NodeId, Vec<PausedTask>>,
    node_states: BTreeMap<NodeId, NodeState>,
    metrics: SimMetrics,
}

impl SimScheduler {
    pub fn new(max_skew_ms: i64) -> Self {
        Self {
            clock: SimClusterClock::new(max_skew_ms),
            next_seq: 0,
            queue: BTreeMap::new(),
            by_id: BTreeMap::new(),
            paused: BTreeMap::new(),
            node_states: BTreeMap::new(),
            metrics: SimMetrics::default(),
        }
    }

    pub fn clock(&self) -> &SimClusterClock {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut SimClusterClock {
        &mut self.clock
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    pub fn schedule_after_ns<F>(&mut self, delay_ns: u64, f: F) -> TaskId
    where
        F: FnOnce(&mut SimClusterClock) + 'static,
    {
        let now = self.clock.base().mono_now().0;
        let due = now.saturating_add(delay_ns);
        let seq = self.alloc_seq();
        let id = TaskId(seq);
        self.metrics.tasks_scheduled = self.metrics.tasks_scheduled.saturating_add(1);
        self.by_id.insert(id, TaskLocation::Active { due, seq });
        self.queue.insert(
            (due, seq),
            QueuedTask {
                id,
                node: None,
                callback: Box::new(f),
            },
        );
        id
    }

    pub fn schedule_on_node_after_ns<F>(
        &mut self,
        node: NodeId,
        delay_ns: u64,
        f: F,
    ) -> Result<TaskId, ScheduleNodeError>
    where
        F: FnOnce(&mut SimClusterClock) + 'static,
    {
        let now = self.clock.base().mono_now().0;
        match self.node_state(&node) {
            NodeState::Killed | NodeState::Exited => Err(ScheduleNodeError::NodeKilled(node)),
            NodeState::Paused => {
                let seq = self.alloc_seq();
                let id = TaskId(seq);
                let due = now.saturating_add(delay_ns);
                self.metrics.tasks_scheduled = self.metrics.tasks_scheduled.saturating_add(1);
                self.by_id
                    .insert(id, TaskLocation::Paused { node: node.clone() });
                self.paused.entry(node).or_default().push(PausedTask {
                    id,
                    original_due: due,
                    seq,
                    callback: Box::new(f),
                });
                Ok(id)
            }
            NodeState::Running => {
                let seq = self.alloc_seq();
                let id = TaskId(seq);
                let due = now.saturating_add(delay_ns);
                self.metrics.tasks_scheduled = self.metrics.tasks_scheduled.saturating_add(1);
                self.by_id.insert(id, TaskLocation::Active { due, seq });
                self.queue.insert(
                    (due, seq),
                    QueuedTask {
                        id,
                        node: Some(node),
                        callback: Box::new(f),
                    },
                );
                Ok(id)
            }
        }
    }

    /// Advance the cluster to the earliest task and run it.
    /// `Box<dyn FnOnce>` is not `Send`, so the scheduler stays `!Send`.
    pub fn step_next(&mut self) -> bool {
        let key = match self.queue.keys().next() {
            Some(key) => *key,
            None => return false,
        };
        let now = self.clock.base().mono_now().0;
        self.clock.tick_all(key.0.saturating_sub(now));
        let Some(task) = self.queue.remove(&key) else {
            return false;
        };
        self.by_id.remove(&task.id);
        (task.callback)(&mut self.clock);
        self.metrics.tasks_executed = self.metrics.tasks_executed.saturating_add(1);
        true
    }

    pub fn run_until_ns(&mut self, horizon_ns: u64) -> usize {
        let mut ran = 0usize;
        while let Some(&(due, _)) = self.queue.keys().next() {
            if due > horizon_ns {
                break;
            }
            if !self.step_next() {
                break;
            }
            ran += 1;
        }
        let now = self.clock.base().mono_now().0;
        if now < horizon_ns {
            self.clock.tick_all(horizon_ns - now);
        }
        ran
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    pub fn peek_next(&self) -> Option<(u64, Option<NodeId>)> {
        self.queue
            .iter()
            .next()
            .map(|(key, task)| (key.0, task.node.clone()))
    }

    pub fn paused_len(&self) -> usize {
        self.paused.values().map(Vec::len).sum()
    }

    pub fn node_state(&self, node: &NodeId) -> NodeState {
        self.node_states
            .get(node)
            .copied()
            .unwrap_or(NodeState::Running)
    }

    pub fn cancel(&mut self, task_id: TaskId) -> bool {
        match self.by_id.remove(&task_id) {
            Some(TaskLocation::Active { due, seq }) => {
                self.queue.remove(&(due, seq));
                self.metrics.tasks_cancelled = self.metrics.tasks_cancelled.saturating_add(1);
                true
            }
            Some(TaskLocation::Paused { node }) => {
                if let Some(list) = self.paused.get_mut(&node) {
                    list.retain(|task| task.id != task_id);
                    if list.is_empty() {
                        self.paused.remove(&node);
                    }
                }
                self.metrics.tasks_cancelled = self.metrics.tasks_cancelled.saturating_add(1);
                true
            }
            None => false,
        }
    }

    pub fn pause_node(&mut self, node: &NodeId) -> usize {
        if matches!(self.node_state(node), NodeState::Killed | NodeState::Exited) {
            return 0;
        }
        self.node_states.insert(node.clone(), NodeState::Paused);
        let keys: Vec<(u64, u64)> = self
            .queue
            .iter()
            .filter(|(_, task)| task.node.as_ref() == Some(node))
            .map(|(key, _)| *key)
            .collect();
        let moved = keys.len();
        for key in keys {
            let Some(task) = self.queue.remove(&key) else {
                continue;
            };
            self.by_id
                .insert(task.id, TaskLocation::Paused { node: node.clone() });
            self.paused
                .entry(node.clone())
                .or_default()
                .push(PausedTask {
                    id: task.id,
                    original_due: key.0,
                    seq: key.1,
                    callback: task.callback,
                });
        }
        moved
    }

    pub fn resume_node(&mut self, node: &NodeId) -> usize {
        if self.node_state(node) != NodeState::Paused {
            return 0;
        }
        self.node_states.insert(node.clone(), NodeState::Running);
        let list = self.paused.remove(node).unwrap_or_default();
        let now = self.clock.base().mono_now().0;
        let resumed = list.len();
        for task in list {
            let due = task.original_due.max(now);
            self.by_id
                .insert(task.id, TaskLocation::Active { due, seq: task.seq });
            self.queue.insert(
                (due, task.seq),
                QueuedTask {
                    id: task.id,
                    node: Some(node.clone()),
                    callback: task.callback,
                },
            );
        }
        resumed
    }

    pub fn purge_node(&mut self, node: &NodeId) -> usize {
        self.node_states.insert(node.clone(), NodeState::Killed);
        let keys: Vec<(u64, u64)> = self
            .queue
            .iter()
            .filter(|(_, task)| task.node.as_ref() == Some(node))
            .map(|(key, _)| *key)
            .collect();
        let mut removed = 0usize;
        for key in keys {
            if let Some(task) = self.queue.remove(&key) {
                self.by_id.remove(&task.id);
                removed += 1;
            }
        }
        if let Some(list) = self.paused.remove(node) {
            for task in list {
                self.by_id.remove(&task.id);
                removed += 1;
            }
        }
        self.metrics.tasks_purged_on_kill = self
            .metrics
            .tasks_purged_on_kill
            .saturating_add(removed as u64);
        removed
    }

    pub fn activate_node(&mut self, node: &NodeId) {
        self.node_states.insert(node.clone(), NodeState::Running);
    }

    pub fn metrics(&self) -> SimMetrics {
        self.metrics
    }
}

impl fmt::Debug for SimScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimScheduler")
            .field("pending_len", &self.pending_len())
            .field("base", &self.clock.base().mono_now())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::clock::{MonoNanos, WallMillis};

    #[test]
    fn tasks_run_in_due_then_seq_order_and_nodes_reach_horizon() {
        let mut sched = SimScheduler::new(-15);
        sched.clock_mut().ensure("n0");
        let log = Arc::new(Mutex::new(Vec::new()));
        let first = Arc::clone(&log);
        let second = Arc::clone(&log);
        let third = Arc::clone(&log);
        let late = sched.schedule_after_ns(30, move |_| first.lock().expect("log").push("late"));
        let early_a = sched.schedule_after_ns(10, move |_| second.lock().expect("log").push("a"));
        let early_b = sched.schedule_after_ns(10, move |_| third.lock().expect("log").push("b"));
        assert_eq!(late, TaskId(0));
        assert_eq!(early_a, TaskId(1));
        assert_eq!(early_b, TaskId(2));

        assert_eq!(sched.run_until_ns(0), 0);
        assert!(log.lock().expect("log").is_empty());
        assert_eq!(sched.clock().mono("n0"), Some(MonoNanos(0)));

        let ran = sched.run_until_ns(10);
        assert_eq!(ran, 2);
        assert_eq!(log.lock().expect("log").as_slice(), ["a", "b"]);
        assert_eq!(sched.pending_len(), 1);
        assert_eq!(sched.clock().base().mono_now(), MonoNanos(10));
        assert_eq!(sched.clock().mono("n0"), Some(MonoNanos(10)));

        assert_eq!(sched.run_until_ns(100), 1);
        assert_eq!(log.lock().expect("log").as_slice(), ["a", "b", "late"]);
        assert_eq!(sched.pending_len(), 0);
        assert_eq!(sched.clock().base().mono_now(), MonoNanos(100));
        assert_eq!(sched.clock().mono("n0"), Some(MonoNanos(100)));
        assert!(!sched.step_next());
        assert_eq!(sched.clock_mut().inject_skew("n0", 1_000), WallMillis(15));
        let _ = format!("{:?}", sched);
        assert_eq!(sched.metrics().tasks_scheduled, 3);
        assert_eq!(sched.metrics().tasks_executed, 3);
    }

    #[test]
    fn cancel_removes_active_and_paused_tasks() {
        let mut sched = SimScheduler::new(0);
        let node = NodeId("n0".into());
        let log = Arc::new(Mutex::new(0u32));
        let active_log = Arc::clone(&log);
        let active = sched.schedule_after_ns(10, move |_| {
            *active_log.lock().expect("log") += 1;
        });
        assert!(sched.cancel(active));
        assert!(!sched.cancel(active));
        assert_eq!(sched.pending_len(), 0);
        assert_eq!(sched.metrics().tasks_cancelled, 1);
        assert_eq!(sched.run_until_ns(10), 0);

        assert_eq!(sched.pause_node(&node), 0);
        let paused_log = Arc::clone(&log);
        let paused = sched
            .schedule_on_node_after_ns(node.clone(), 5, move |_| {
                *paused_log.lock().expect("log") += 1;
            })
            .unwrap();
        assert_eq!(sched.pending_len(), 0);
        assert_eq!(sched.paused_len(), 1);
        assert!(sched.cancel(paused));
        assert_eq!(sched.paused_len(), 0);
        assert_eq!(sched.metrics().tasks_cancelled, 2);
        assert_eq!(sched.resume_node(&node), 0);
        assert_eq!(*log.lock().expect("log"), 0);
    }

    #[test]
    fn node_schedule_pause_resume_and_purge() {
        let mut sched = SimScheduler::new(0);
        let node = NodeId("n0".into());
        let log = Arc::new(Mutex::new(Vec::new()));

        let running_log = Arc::clone(&log);
        let running = sched
            .schedule_on_node_after_ns(node.clone(), 100, move |_| {
                running_log.lock().expect("log").push("running");
            })
            .unwrap();
        assert_eq!(running, TaskId(0));
        assert_eq!(sched.pending_len(), 1);
        assert_eq!(sched.node_state(&node), NodeState::Running);

        assert_eq!(sched.pause_node(&node), 1);
        assert_eq!(sched.pending_len(), 0);
        assert_eq!(sched.paused_len(), 1);
        assert_eq!(sched.node_state(&node), NodeState::Paused);
        assert_eq!(sched.run_until_ns(1_000), 0);
        assert!(log.lock().expect("log").is_empty());
        assert_eq!(sched.clock().base().mono_now(), MonoNanos(1_000));

        let direct_log = Arc::clone(&log);
        let direct = sched
            .schedule_on_node_after_ns(node.clone(), 0, move |_| {
                direct_log.lock().expect("log").push("direct");
            })
            .unwrap();
        assert_ne!(direct, TaskId(0));
        assert_eq!(sched.pending_len(), 0);
        assert_eq!(sched.paused_len(), 2);

        assert_eq!(sched.resume_node(&node), 2);
        assert_eq!(sched.pending_len(), 2);
        assert_eq!(sched.paused_len(), 0);
        assert_eq!(sched.run_until_ns(1_000), 2);
        assert_eq!(log.lock().expect("log").as_slice(), ["running", "direct"]);
        assert_eq!(sched.clock().base().mono_now(), MonoNanos(1_000));

        let future_log = Arc::clone(&log);
        sched
            .schedule_on_node_after_ns(node.clone(), 50, move |_| {
                future_log.lock().expect("log").push("future");
            })
            .unwrap();
        assert_eq!(sched.pause_node(&node), 1);
        assert_eq!(sched.run_until_ns(1_020), 0);
        assert_eq!(sched.clock().base().mono_now(), MonoNanos(1_020));
        assert_eq!(sched.resume_node(&node), 1);
        assert_eq!(sched.run_until_ns(1_040), 0);
        assert_eq!(sched.run_until_ns(1_050), 1);
        assert_eq!(log.lock().expect("log").last().copied(), Some("future"));

        let orphan_log = Arc::clone(&log);
        sched
            .schedule_on_node_after_ns(node.clone(), 1, move |_| {
                orphan_log.lock().expect("log").push("orphan-active");
            })
            .unwrap();
        assert_eq!(sched.pause_node(&node), 1);
        let paused_log = Arc::clone(&log);
        sched
            .schedule_on_node_after_ns(node.clone(), 1, move |_| {
                paused_log.lock().expect("log").push("orphan-paused");
            })
            .unwrap();
        let kept = Arc::clone(&log);
        sched.schedule_after_ns(1, move |_| {
            kept.lock().expect("log").push("kept");
        });
        let purged = sched.purge_node(&node);
        assert_eq!(purged, 2);
        assert_eq!(sched.node_state(&node), NodeState::Killed);
        assert_eq!(sched.paused_len(), 0);
        assert_eq!(sched.pending_len(), 1);
        assert_eq!(sched.metrics().tasks_purged_on_kill, 2);
        let err = sched
            .schedule_on_node_after_ns(node.clone(), 1, |_| {})
            .unwrap_err();
        assert!(matches!(err, ScheduleNodeError::NodeKilled(_)));
        assert!(err.to_string().contains("killed node"));
        let scheduled_after_reject = sched.metrics().tasks_scheduled;
        sched.activate_node(&node);
        assert_eq!(sched.node_state(&node), NodeState::Running);
        sched.schedule_on_node_after_ns(node, 1, |_| {}).unwrap();
        assert_eq!(
            sched.metrics().tasks_scheduled,
            scheduled_after_reject.saturating_add(1)
        );
        assert_eq!(sched.pause_node(&NodeId("n0".into())), 1);
        let killed = NodeId("n0".into());
        sched.purge_node(&killed);
        assert_eq!(sched.pause_node(&killed), 0);
        assert_eq!(sched.resume_node(&killed), 0);
    }
}
