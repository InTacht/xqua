use std::{
    future::Future,
    io::{self, ErrorKind},
    pin::Pin,
    task::{Context, Poll},
};

use crate::{
    executor::{SignalPoll, SimHandle},
    node::{NodeId, SimSignal},
};

fn addr_unavailable() -> io::Error {
    io::Error::new(ErrorKind::AddrNotAvailable, "no node context")
}

fn terminated() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, "node terminated")
}

pub struct CtrlC {
    slot: Option<u64>,
    node: Option<(NodeId, u64)>,
}

pub fn ctrl_c() -> CtrlC {
    CtrlC {
        slot: None,
        node: None,
    }
}

impl Future for CtrlC {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.node.is_none() {
            let handle = match SimHandle::try_current() {
                Ok(handle) => handle,
                Err(_) => return Poll::Ready(Err(addr_unavailable())),
            };
            let Some(node) = handle.node_id() else {
                return Poll::Ready(Err(addr_unavailable()));
            };
            let Some(generation) = handle.node_generation(&node) else {
                return Poll::Ready(Err(addr_unavailable()));
            };
            this.node = Some((node, generation));
        }
        let Ok(handle) = SimHandle::try_current() else {
            return Poll::Ready(Err(addr_unavailable()));
        };
        let (node, generation) = this.node.clone().expect("ctrl_c node");
        match handle.poll_node_signal(
            &mut this.slot,
            &node,
            generation,
            SimSignal::CtrlC,
            cx.waker(),
        ) {
            SignalPoll::Pending => Poll::Pending,
            SignalPoll::Fired => Poll::Ready(Ok(())),
            SignalPoll::Closed => Poll::Ready(Err(terminated())),
        }
    }
}

impl Drop for CtrlC {
    fn drop(&mut self) {
        if let Some(id) = self.slot.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_signal(id);
        }
    }
}

pub struct Signal {
    kind: SimSignal,
    node: NodeId,
    generation: u64,
}

pub fn signal(kind: SimSignal) -> io::Result<Signal> {
    let handle = SimHandle::try_current().map_err(|_| addr_unavailable())?;
    let node = handle.node_id().ok_or_else(addr_unavailable)?;
    let generation = handle.node_generation(&node).ok_or_else(addr_unavailable)?;
    if !matches!(
        handle.node_state(&node),
        Some(crate::node::NodeState::Running | crate::node::NodeState::Paused)
    ) {
        return Err(terminated());
    }
    Ok(Signal {
        kind,
        node,
        generation,
    })
}

impl Signal {
    pub fn recv(&self) -> Recv<'_> {
        Recv {
            signal: self,
            slot: None,
        }
    }
}

pub struct Recv<'a> {
    signal: &'a Signal,
    slot: Option<u64>,
}

impl Future for Recv<'_> {
    type Output = Option<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<()>> {
        let this = self.get_mut();
        let Ok(handle) = SimHandle::try_current() else {
            return Poll::Ready(None);
        };
        match handle.poll_node_signal(
            &mut this.slot,
            &this.signal.node,
            this.signal.generation,
            this.signal.kind,
            cx.waker(),
        ) {
            SignalPoll::Pending => Poll::Pending,
            SignalPoll::Fired => Poll::Ready(Some(())),
            SignalPoll::Closed => Poll::Ready(None),
        }
    }
}

impl Drop for Recv<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.slot.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_signal(id);
        }
    }
}
