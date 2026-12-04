use std::{
    any::Any,
    collections::BTreeMap,
    future::Future,
    marker::PhantomData,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

pub use crate::executor::{
    AbortHandle, JoinError, JoinHandle, consume_budget, spawn_blocking, yield_now,
};
use crate::{
    executor::{SimHandle, with_active_task_locals},
    node::NodeId,
};

static NEXT_LOCAL: AtomicU64 = AtomicU64::new(1);

pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    spawn_local(future)
}

pub fn spawn_local<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    SimHandle::current().spawn_local(future)
}

pub fn spawn_on<F>(
    node: NodeId,
    future: F,
) -> Result<JoinHandle<F::Output>, crate::sched::ScheduleNodeError>
where
    F: Future + 'static,
    F::Output: 'static,
{
    SimHandle::current().spawn_on_node(node, future)
}

#[derive(Debug)]
pub struct AccessError;

impl std::fmt::Display for AccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("task local is not set in the active task")
    }
}

impl std::error::Error for AccessError {}

pub struct LocalKey<T: 'static> {
    id: u64,
    _marker: PhantomData<fn() -> T>,
}

impl<T: 'static> LocalKey<T> {
    pub fn new() -> Self {
        Self {
            id: NEXT_LOCAL.fetch_add(1, Ordering::Relaxed),
            _marker: PhantomData,
        }
    }

    pub fn scope<R>(&self, value: T, f: impl FnOnce() -> R) -> R {
        let prev = swap_local(self.id, Some(Box::new(Arc::new(value))))
            .expect("task local scope outside an active task");
        let result = catch_unwind(AssertUnwindSafe(f));
        let _ = swap_local(self.id, prev);
        match result {
            Ok(value) => value,
            Err(payload) => resume_unwind(payload),
        }
    }

    pub fn try_with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, AccessError> {
        let arc = with_active_task_locals(|map| {
            map.get(&self.id)
                .and_then(|any| any.downcast_ref::<Arc<T>>())
                .map(Arc::clone)
        });
        match arc {
            None => Err(AccessError),
            Some(None) => Err(AccessError),
            Some(Some(value)) => Ok(f(value.as_ref())),
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        self.try_with(f).unwrap_or_else(|err| panic!("{err}"))
    }
}

impl<T: 'static> Default for LocalKey<T> {
    fn default() -> Self {
        Self::new()
    }
}

fn swap_local(id: u64, next: Option<Box<dyn Any>>) -> Option<Option<Box<dyn Any>>> {
    with_active_task_locals(|map| match next {
        Some(value) => map.insert(id, value),
        None => map.remove(&id),
    })
}

pub struct JoinSet<T: 'static> {
    tasks: BTreeMap<u64, JoinHandle<T>>,
    next: u64,
}

impl<T: 'static> JoinSet<T> {
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            next: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub fn spawn<F>(&mut self, future: F) -> AbortHandle
    where
        F: Future<Output = T> + Send + 'static,
        T: Send,
    {
        let handle = spawn(future);
        let abort = handle.abort_handle();
        self.tasks.insert(self.next, handle);
        self.next = self.next.saturating_add(1);
        abort
    }

    pub fn abort_all(&mut self) {
        for handle in self.tasks.values() {
            handle.abort();
        }
    }

    pub fn poll_join_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<T, JoinError>>> {
        if self.tasks.is_empty() {
            return Poll::Ready(None);
        }
        let mut ready = None;
        for (id, handle) in &mut self.tasks {
            if let Poll::Ready(result) = Pin::new(handle).poll(cx) {
                ready = Some((*id, result));
                break;
            }
        }
        if let Some((id, result)) = ready {
            self.tasks.remove(&id);
            Poll::Ready(Some(result))
        } else {
            Poll::Pending
        }
    }

    pub fn join_next(&mut self) -> JoinNext<'_, T> {
        JoinNext { set: self }
    }
}

impl<T: 'static> Default for JoinSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: 'static> Drop for JoinSet<T> {
    fn drop(&mut self) {
        self.abort_all();
    }
}

pub struct JoinNext<'a, T: 'static> {
    set: &'a mut JoinSet<T>,
}

impl<T: 'static> Future for JoinNext<'_, T> {
    type Output = Option<Result<T, JoinError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().set.poll_join_next(cx)
    }
}
