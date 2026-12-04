use std::{
    cell::{Ref, RefCell, RefMut},
    collections::VecDeque,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

pub use crate::sync::{CanceledError, CancellationToken};
use crate::{
    executor::SimHandle,
    node::{NodeId, NodeState},
};

pub const MAX_MESSAGE_PIPE_CAPACITY: usize = 65_536;

thread_local! {
    static PIPE_BIND: RefCell<Option<(NodeId, u64)>> = const { RefCell::new(None) };
}

pub struct PipeEndpointGuard {
    prev: Option<(NodeId, u64)>,
}

impl PipeEndpointGuard {
    pub(crate) fn install(node: NodeId, generation: u64) -> Self {
        let prev = PIPE_BIND.with(|slot| slot.borrow_mut().replace((node, generation)));
        Self { prev }
    }
}

impl Drop for PipeEndpointGuard {
    fn drop(&mut self) {
        PIPE_BIND.with(|slot| *slot.borrow_mut() = self.prev.take());
    }
}

fn bind_hint() -> Option<(NodeId, u64)> {
    PIPE_BIND.with(|slot| slot.borrow().clone())
}

pub struct AsyncEvent {
    inner: Rc<RefCell<EventState>>,
    _not_send: PhantomData<Rc<()>>,
}

struct EventState {
    set: bool,
    waiters: VecDeque<(u64, Waker)>,
    next_id: u64,
}

impl AsyncEvent {
    pub fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(EventState {
                set: false,
                waiters: VecDeque::new(),
                next_id: 1,
            })),
            _not_send: PhantomData,
        }
    }

    pub fn set(&self) {
        let mut state = self.inner.borrow_mut();
        state.set = true;
        for (_, waker) in state.waiters.drain(..) {
            waker.wake();
        }
    }

    pub fn reset(&self) {
        self.inner.borrow_mut().set = false;
    }

    pub fn is_set(&self) -> bool {
        self.inner.borrow().set
    }

    pub fn wait(&self) -> EventWait {
        EventWait {
            event: Rc::clone(&self.inner),
            id: None,
        }
    }
}

impl Default for AsyncEvent {
    fn default() -> Self {
        Self::new()
    }
}

pub struct EventWait {
    event: Rc<RefCell<EventState>>,
    id: Option<u64>,
}

impl Future for EventWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut state = this.event.borrow_mut();
        if state.set {
            if let Some(id) = this.id.take() {
                state.waiters.retain(|(waiter, _)| *waiter != id);
            }
            return Poll::Ready(());
        }
        if let Some(id) = this.id {
            if let Some((_, waker)) = state.waiters.iter_mut().find(|(waiter, _)| *waiter == id) {
                *waker = cx.waker().clone();
            }
            return Poll::Pending;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.waiters.push_back((id, cx.waker().clone()));
        this.id = Some(id);
        Poll::Pending
    }
}

impl Drop for EventWait {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.event
                .borrow_mut()
                .waiters
                .retain(|(waiter, _)| *waiter != id);
        }
    }
}

struct WaitQueue {
    waiters: VecDeque<(u64, Waker)>,
    next_id: u64,
}

impl WaitQueue {
    fn new() -> Self {
        Self {
            waiters: VecDeque::new(),
            next_id: 1,
        }
    }

    fn push(&mut self, waker: Waker) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.waiters.push_back((id, waker));
        id
    }

    fn update(&mut self, id: u64, waker: Waker) {
        if let Some((_, slot)) = self.waiters.iter_mut().find(|(waiter, _)| *waiter == id) {
            *slot = waker;
        }
    }

    fn remove(&mut self, id: u64) {
        self.waiters.retain(|(waiter, _)| *waiter != id);
    }

    fn pop_wake(&mut self) {
        if let Some((_, waker)) = self.waiters.pop_front() {
            waker.wake();
        }
    }
}

pub struct AsyncLock<T> {
    inner: Rc<RefCell<LockState<T>>>,
    _not_send: PhantomData<Rc<()>>,
}

struct LockState<T> {
    value: Option<T>,
    queue: WaitQueue,
}

impl<T> AsyncLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Rc::new(RefCell::new(LockState {
                value: Some(value),
                queue: WaitQueue::new(),
            })),
            _not_send: PhantomData,
        }
    }

    pub fn lock(&self) -> LockWait<'_, T> {
        LockWait {
            lock: self,
            id: None,
        }
    }
}

pub struct LockWait<'a, T> {
    lock: &'a AsyncLock<T>,
    id: Option<u64>,
}

impl<'a, T> Future for LockWait<'a, T> {
    type Output = AsyncLockRef<'a, T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.lock.inner.borrow_mut();
        let front = state.queue.waiters.front().map(|(id, _)| *id);
        let granted = state.value.is_some() && (front.is_none() || front == this.id);
        if granted {
            if let Some(id) = this.id.take() {
                state.queue.remove(id);
            }
            let value = state.value.take().expect("granted lock");
            return Poll::Ready(AsyncLockRef {
                lock: this.lock,
                value: Some(value),
            });
        }
        if let Some(id) = this.id {
            state.queue.update(id, cx.waker().clone());
        } else {
            this.id = Some(state.queue.push(cx.waker().clone()));
        }
        Poll::Pending
    }
}

impl<T> Drop for LockWait<'_, T> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut state = self.lock.inner.borrow_mut();
            state.queue.remove(id);
            if state.value.is_some() {
                state.queue.pop_wake();
            }
        }
    }
}

pub struct AsyncLockRef<'a, T> {
    lock: &'a AsyncLock<T>,
    value: Option<T>,
}

impl<T> std::ops::Deref for AsyncLockRef<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.as_ref().expect("lock guard")
    }
}

impl<T> std::ops::DerefMut for AsyncLockRef<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().expect("lock guard")
    }
}

impl<T> Drop for AsyncLockRef<'_, T> {
    fn drop(&mut self) {
        if let Some(value) = self.value.take() {
            let mut state = self.lock.inner.borrow_mut();
            state.value = Some(value);
            state.queue.pop_wake();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RwKind {
    Read,
    Write,
}

pub struct AsyncReaderWriterLock<T> {
    value: Rc<RefCell<T>>,
    meta: Rc<RefCell<RwMeta>>,
    _not_send: PhantomData<Rc<()>>,
}

struct RwMeta {
    readers: usize,
    writer: bool,
    queue: VecDeque<(u64, RwKind, Waker)>,
    next_id: u64,
}

impl<T> AsyncReaderWriterLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            value: Rc::new(RefCell::new(value)),
            meta: Rc::new(RefCell::new(RwMeta {
                readers: 0,
                writer: false,
                queue: VecDeque::new(),
                next_id: 1,
            })),
            _not_send: PhantomData,
        }
    }

    pub fn read(&self) -> RwWait<'_, T> {
        RwWait {
            lock: self,
            kind: RwKind::Read,
            id: None,
            guard: None,
        }
    }

    pub fn write(&self) -> RwWait<'_, T> {
        RwWait {
            lock: self,
            kind: RwKind::Write,
            id: None,
            guard: None,
        }
    }
}

pub struct RwWait<'a, T> {
    lock: &'a AsyncReaderWriterLock<T>,
    kind: RwKind,
    id: Option<u64>,
    guard: Option<RwGuard<'a, T>>,
}

pub struct RwGuard<'a, T> {
    kind: RwKind,
    meta: Rc<RefCell<RwMeta>>,
    read: Option<Ref<'a, T>>,
    write: Option<RefMut<'a, T>>,
}

impl<T> std::ops::Deref for RwGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        if let Some(read) = &self.read {
            read
        } else {
            self.write.as_ref().expect("rw guard")
        }
    }
}

impl<T> std::ops::DerefMut for RwGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.write.as_mut().expect("write guard")
    }
}

impl<T> Drop for RwGuard<'_, T> {
    fn drop(&mut self) {
        self.read.take();
        self.write.take();
        let mut meta = self.meta.borrow_mut();
        match self.kind {
            RwKind::Read => meta.readers = meta.readers.saturating_sub(1),
            RwKind::Write => meta.writer = false,
        }
        wake_rw(&mut meta);
    }
}

impl<'a, T> Future for RwWait<'a, T> {
    type Output = RwGuard<'a, T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.guard.is_some() {
            return Poll::Ready(this.guard.take().expect("guard"));
        }
        let mut meta = this.lock.meta.borrow_mut();
        let front = meta.queue.front().map(|(id, kind, _)| (*id, *kind));
        let writer_waiting = meta.queue.iter().any(|(_, kind, _)| *kind == RwKind::Write);
        let can = match this.kind {
            RwKind::Read => {
                !meta.writer
                    && !writer_waiting
                    && (front.is_none() || front.is_some_and(|(id, _)| Some(id) == this.id))
            }
            RwKind::Write => {
                !meta.writer
                    && meta.readers == 0
                    && (front.is_none() || front.is_some_and(|(id, _)| Some(id) == this.id))
            }
        };
        if can {
            if let Some(id) = this.id.take() {
                meta.queue.retain(|(waiter, _, _)| *waiter != id);
            }
            match this.kind {
                RwKind::Read => meta.readers = meta.readers.saturating_add(1),
                RwKind::Write => meta.writer = true,
            }
            drop(meta);
            let guard = match this.kind {
                RwKind::Read => RwGuard {
                    kind: RwKind::Read,
                    meta: Rc::clone(&this.lock.meta),
                    read: Some(this.lock.value.borrow()),
                    write: None,
                },
                RwKind::Write => RwGuard {
                    kind: RwKind::Write,
                    meta: Rc::clone(&this.lock.meta),
                    read: None,
                    write: Some(this.lock.value.borrow_mut()),
                },
            };
            return Poll::Ready(guard);
        }
        if let Some(id) = this.id {
            if let Some((_, _, waker)) = meta.queue.iter_mut().find(|(waiter, _, _)| *waiter == id)
            {
                *waker = cx.waker().clone();
            }
        } else {
            let id = meta.next_id;
            meta.next_id = meta.next_id.wrapping_add(1);
            meta.queue.push_back((id, this.kind, cx.waker().clone()));
            this.id = Some(id);
        }
        Poll::Pending
    }
}

impl<T> Drop for RwWait<'_, T> {
    fn drop(&mut self) {
        self.guard.take();
        if let Some(id) = self.id.take() {
            let mut meta = self.lock.meta.borrow_mut();
            meta.queue.retain(|(waiter, _, _)| *waiter != id);
            wake_rw(&mut meta);
        }
    }
}

fn wake_rw(meta: &mut RwMeta) {
    if meta.writer {
        return;
    }
    if meta.readers > 0 {
        return;
    }
    let Some(kind) = meta.queue.front().map(|(_, kind, _)| *kind) else {
        return;
    };
    if kind == RwKind::Write {
        if let Some((_, _, waker)) = meta.queue.pop_front() {
            waker.wake();
        }
        return;
    }
    while meta
        .queue
        .front()
        .is_some_and(|(_, kind, _)| *kind == RwKind::Read)
    {
        if let Some((_, _, waker)) = meta.queue.pop_front() {
            waker.wake();
        }
    }
}

pub struct AsyncSemaphore {
    inner: Rc<RefCell<SemState>>,
    _not_send: PhantomData<Rc<()>>,
}

struct SemState {
    available: usize,
    queue: WaitQueue,
}

impl AsyncSemaphore {
    pub fn new(permits: usize) -> Self {
        Self {
            inner: Rc::new(RefCell::new(SemState {
                available: permits,
                queue: WaitQueue::new(),
            })),
            _not_send: PhantomData,
        }
    }

    pub fn available(&self) -> usize {
        self.inner.borrow().available
    }

    pub fn try_acquire(&self) -> Option<SemPermit<'_>> {
        let mut state = self.inner.borrow_mut();
        if state.available == 0 || !state.queue.waiters.is_empty() {
            return None;
        }
        state.available -= 1;
        Some(SemPermit { sem: self })
    }

    pub fn acquire(&self) -> SemWait<'_> {
        SemWait {
            sem: self,
            id: None,
        }
    }
}

pub struct SemWait<'a> {
    sem: &'a AsyncSemaphore,
    id: Option<u64>,
}

impl<'a> Future for SemWait<'a> {
    type Output = SemPermit<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.sem.inner.borrow_mut();
        let front = state.queue.waiters.front().map(|(id, _)| *id);
        if state.available > 0 && (front.is_none() || front == this.id) {
            if let Some(id) = this.id.take() {
                state.queue.remove(id);
            }
            state.available -= 1;
            return Poll::Ready(SemPermit { sem: this.sem });
        }
        if let Some(id) = this.id {
            state.queue.update(id, cx.waker().clone());
        } else {
            this.id = Some(state.queue.push(cx.waker().clone()));
        }
        Poll::Pending
    }
}

impl Drop for SemWait<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut state = self.sem.inner.borrow_mut();
            state.queue.remove(id);
            if state.available > 0 {
                state.queue.pop_wake();
            }
        }
    }
}

pub struct SemPermit<'a> {
    sem: &'a AsyncSemaphore,
}

impl Drop for SemPermit<'_> {
    fn drop(&mut self) {
        let mut state = self.sem.inner.borrow_mut();
        state.available = state.available.saturating_add(1);
        state.queue.pop_wake();
    }
}

pub struct MutInPlaceCell<T> {
    inner: Rc<RefCell<T>>,
    _not_send: PhantomData<Rc<()>>,
}

impl<T> MutInPlaceCell<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Rc::new(RefCell::new(value)),
            _not_send: PhantomData,
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.inner.borrow_mut())
    }

    pub fn get(&self) -> T
    where
        T: Clone,
    {
        self.inner.borrow().clone()
    }

    pub fn set(&self, value: T) {
        *self.inner.borrow_mut() = value;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessagePipeError;

impl std::fmt::Display for MessagePipeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("message pipe closed")
    }
}

impl std::error::Error for MessagePipeError {}

#[derive(Debug)]
pub enum MessagePipeTrySendError<T> {
    Full(T),
    Closed(T),
}

struct PipeCore<T> {
    queue: VecDeque<T>,
    capacity: usize,
    closed: bool,
    send_waiters: VecDeque<(u64, Waker)>,
    recv_waiters: VecDeque<(u64, Waker)>,
    next_id: u64,
}

struct PipeShared<T> {
    core: Mutex<PipeCore<T>>,
}

impl<T> PipeShared<T> {
    fn close(&self) {
        let mut core = self.core.lock().expect("pipe");
        if core.closed {
            return;
        }
        core.closed = true;
        let senders: Vec<Waker> = core
            .send_waiters
            .drain(..)
            .map(|(_, waker)| waker)
            .collect();
        let receivers: Vec<Waker> = core
            .recv_waiters
            .drain(..)
            .map(|(_, waker)| waker)
            .collect();
        drop(core);
        for waker in senders.into_iter().chain(receivers) {
            waker.wake();
        }
    }
}

fn check_capacity(capacity: usize) {
    if capacity == 0 || capacity > MAX_MESSAGE_PIPE_CAPACITY {
        panic!("SimMessagePipe capacity must be in 1..=65536");
    }
}

pub struct MessagePipeSender<T> {
    shared: Arc<PipeShared<T>>,
}

pub struct MessagePipeReceiver<T> {
    shared: Arc<PipeShared<T>>,
}

pub struct SimMessagePipe<T> {
    pub sender: MessagePipeSender<T>,
    pub receiver: MessagePipeReceiver<T>,
}

impl<T> Drop for MessagePipeSender<T> {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl<T> Drop for MessagePipeReceiver<T> {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl<T: Send + 'static> MessagePipeSender<T> {
    pub fn bind_node(&self, node: NodeId, generation: u64) {
        bind_endpoint(&self.shared, node, generation);
    }

    pub fn try_send(&self, msg: T) -> Result<(), MessagePipeTrySendError<T>> {
        let mut core = self.shared.core.lock().expect("pipe");
        if core.closed {
            return Err(MessagePipeTrySendError::Closed(msg));
        }
        if core.queue.len() >= core.capacity {
            return Err(MessagePipeTrySendError::Full(msg));
        }
        core.queue.push_back(msg);
        if let Some((_, waker)) = core.recv_waiters.pop_front() {
            waker.wake();
        }
        Ok(())
    }

    pub fn send(&self, msg: T) -> SendFuture<'_, T> {
        SendFuture {
            sender: self,
            msg: Some(msg),
            id: None,
        }
    }
}

impl<T: Send + 'static> MessagePipeReceiver<T> {
    pub fn bind_node(&self, node: NodeId, generation: u64) {
        bind_endpoint(&self.shared, node, generation);
    }

    pub fn recv(&self) -> RecvFuture<'_, T> {
        RecvFuture {
            receiver: self,
            id: None,
        }
    }
}

fn bind_endpoint<T: Send + 'static>(shared: &Arc<PipeShared<T>>, node: NodeId, generation: u64) {
    let Ok(handle) = SimHandle::try_current() else {
        return;
    };
    let live = handle.node_generation(&node);
    let state = handle.node_state(&node);
    let dead = matches!(state, Some(NodeState::Killed | NodeState::Exited) | None)
        || live.is_some_and(|live_generation| live_generation != generation);
    if dead {
        shared.close();
        return;
    }
    let close_shared = Arc::clone(shared);
    handle.register_pipe(node, Arc::new(move || close_shared.close()));
}

pub struct SendFuture<'a, T> {
    sender: &'a MessagePipeSender<T>,
    msg: Option<T>,
    id: Option<u64>,
}

impl<T> Unpin for SendFuture<'_, T> {}

impl<T> Future for SendFuture<'_, T> {
    type Output = Result<(), MessagePipeError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut core = this.sender.shared.core.lock().expect("pipe");
        if core.closed {
            this.msg.take();
            return Poll::Ready(Err(MessagePipeError));
        }
        if core.queue.len() < core.capacity {
            if let Some(id) = this.id.take() {
                core.send_waiters.retain(|(waiter, _)| *waiter != id);
            }
            if let Some(msg) = this.msg.take() {
                core.queue.push_back(msg);
            }
            if let Some((_, waker)) = core.recv_waiters.pop_front() {
                waker.wake();
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(id) = this.id {
            if let Some((_, waker)) = core
                .send_waiters
                .iter_mut()
                .find(|(waiter, _)| *waiter == id)
            {
                *waker = cx.waker().clone();
            }
        } else {
            let id = core.next_id;
            core.next_id = core.next_id.wrapping_add(1);
            core.send_waiters.push_back((id, cx.waker().clone()));
            this.id = Some(id);
        }
        Poll::Pending
    }
}

impl<T> Drop for SendFuture<'_, T> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut core = self.sender.shared.core.lock().expect("pipe");
            core.send_waiters.retain(|(waiter, _)| *waiter != id);
            if !core.closed
                && core.queue.len() < core.capacity
                && let Some((_, waker)) = core.send_waiters.pop_front()
            {
                waker.wake();
            }
        }
    }
}

pub struct RecvFuture<'a, T> {
    receiver: &'a MessagePipeReceiver<T>,
    id: Option<u64>,
}

impl<T> Future for RecvFuture<'_, T> {
    type Output = Result<T, MessagePipeError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut core = this.receiver.shared.core.lock().expect("pipe");
        if let Some(msg) = core.queue.pop_front() {
            if let Some(id) = this.id.take() {
                core.recv_waiters.retain(|(waiter, _)| *waiter != id);
            }
            if let Some((_, waker)) = core.send_waiters.pop_front() {
                waker.wake();
            }
            return Poll::Ready(Ok(msg));
        }
        if core.closed {
            return Poll::Ready(Err(MessagePipeError));
        }
        if let Some(id) = this.id {
            if let Some((_, waker)) = core
                .recv_waiters
                .iter_mut()
                .find(|(waiter, _)| *waiter == id)
            {
                *waker = cx.waker().clone();
            }
        } else {
            let id = core.next_id;
            core.next_id = core.next_id.wrapping_add(1);
            core.recv_waiters.push_back((id, cx.waker().clone()));
            this.id = Some(id);
        }
        Poll::Pending
    }
}

impl<T> Drop for RecvFuture<'_, T> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut core = self.receiver.shared.core.lock().expect("pipe");
            core.recv_waiters.retain(|(waiter, _)| *waiter != id);
            if !core.queue.is_empty()
                && let Some((_, waker)) = core.recv_waiters.pop_front()
            {
                waker.wake();
            }
        }
    }
}

pub fn message_pipe<T: Send + 'static>(
    capacity: usize,
) -> (MessagePipeSender<T>, MessagePipeReceiver<T>) {
    check_capacity(capacity);
    let shared = Arc::new(PipeShared {
        core: Mutex::new(PipeCore {
            queue: VecDeque::new(),
            capacity,
            closed: false,
            send_waiters: VecDeque::new(),
            recv_waiters: VecDeque::new(),
            next_id: 1,
        }),
    });
    let pipe = SimMessagePipe {
        sender: MessagePipeSender {
            shared: Arc::clone(&shared),
        },
        receiver: MessagePipeReceiver { shared },
    };
    if let Some((node, generation)) = bind_hint() {
        pipe.sender.bind_node(node.clone(), generation);
        pipe.receiver.bind_node(node, generation);
    }
    (pipe.sender, pipe.receiver)
}

pub struct BidiEnds<Req, Resp> {
    pub req_tx: MessagePipeSender<Req>,
    pub req_rx: MessagePipeReceiver<Req>,
    pub resp_tx: MessagePipeSender<Resp>,
    pub resp_rx: MessagePipeReceiver<Resp>,
}

pub fn bidi_message_pipe<Req: Send + 'static, Resp: Send + 'static>(
    capacity: usize,
) -> BidiEnds<Req, Resp> {
    let (req_tx, req_rx) = message_pipe(capacity);
    let (resp_tx, resp_rx) = message_pipe(capacity);
    BidiEnds {
        req_tx,
        req_rx,
        resp_tx,
        resp_rx,
    }
}
