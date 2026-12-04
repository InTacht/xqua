use std::collections::VecDeque;

use crate::{clock::MonoNanos, node::NodeId};

pub const DEFAULT_TRACE_CAPACITY: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimTraceEvent {
    pub seq: u64,
    pub at: MonoNanos,
    pub node: Option<NodeId>,
    pub generation: u64,
    pub level: TraceLevel,
    pub target: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct SimTraceSink {
    capacity: usize,
    next_seq: u64,
    dropped_events: u64,
    events: VecDeque<SimTraceEvent>,
}

impl SimTraceSink {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            next_seq: 0,
            dropped_events: 0,
            events: VecDeque::new(),
        }
    }

    pub fn emit(
        &mut self,
        at: MonoNanos,
        node: Option<NodeId>,
        generation: u64,
        level: TraceLevel,
        target: impl Into<String>,
        message: impl Into<String>,
    ) {
        if self.capacity == 0 {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.events.push_back(SimTraceEvent {
            seq,
            at,
            node,
            generation,
            level,
            target: target.into(),
            message: message.into(),
        });
    }

    pub fn events(&self) -> &VecDeque<SimTraceEvent> {
        &self.events
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

impl Default for SimTraceSink {
    fn default() -> Self {
        Self::new(DEFAULT_TRACE_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emit(sink: &mut SimTraceSink, message: &str) {
        sink.emit(
            MonoNanos(1),
            Some(NodeId("n0".into())),
            1,
            TraceLevel::Info,
            "test",
            message,
        );
    }

    #[test]
    fn ring_evicts_oldest_and_zero_capacity_only_counts_drops() {
        let mut sink = SimTraceSink::new(2);
        emit(&mut sink, "a");
        emit(&mut sink, "b");
        emit(&mut sink, "c");
        assert_eq!(sink.dropped_events(), 1);
        assert_eq!(sink.events().len(), 2);
        assert_eq!(sink.events()[0].message, "b");
        assert_eq!(sink.events()[0].seq, 1);
        assert_eq!(sink.events()[1].message, "c");
        assert_eq!(sink.events()[1].seq, 2);
        sink.clear();
        assert!(sink.events().is_empty());
        assert_eq!(sink.dropped_events(), 1);

        let mut blocked = SimTraceSink::new(0);
        emit(&mut blocked, "gone");
        assert_eq!(blocked.dropped_events(), 1);
        assert!(blocked.events().is_empty());
        assert!(SimTraceSink::default().events().is_empty());
        assert_eq!(DEFAULT_TRACE_CAPACITY, 16_384);
    }
}
