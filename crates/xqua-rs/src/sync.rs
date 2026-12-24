//! Deterministic, cancel-safe sync primitives. `std` only. No kernel RNG.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak},
    task::{Context, Poll, Waker},
};

fn lock_std<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

fn wake_all(wakers: impl IntoIterator<Item = Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

fn wake_opt(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WaiterId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TryLockError;

impl fmt::Display for TryLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("try_lock failed because the operation would block")
    }
}

impl std::error::Error for TryLockError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcquireError;

impl fmt::Display for AcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("semaphore closed")
    }
}

impl std::error::Error for AcquireError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryAcquireError {
    Closed,
    NoPermits,
}

impl fmt::Display for TryAcquireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "semaphore closed",
            Self::NoPermits => "no permits available",
        })
    }
}

impl std::error::Error for TryAcquireError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanceledError;

impl fmt::Display for CanceledError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("task was cancelled")
    }
}

impl std::error::Error for CanceledError {}

// --- Mutex -----------------------------------------------------------------

struct MutexWaiter {
    id: WaiterId,
    waker: Waker,
    granted: bool,
}

struct MutexState<T> {
    locked: bool,
    next_waiter: u64,
    waiters: VecDeque<MutexWaiter>,
    data: Option<T>,
}

pub struct Mutex<T> {
    inner: StdMutex<MutexState<T>>,
}

pub type SimMutex<T> = Mutex<T>;

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
    data: Option<T>,
}

pub struct OwnedMutexGuard<T> {
    mutex: Arc<Mutex<T>>,
    data: Option<T>,
}

pub struct LockFuture<'a, T> {
    mutex: &'a Mutex<T>,
    waiter: Option<WaiterId>,
}

pub struct OwnedLockFuture<T> {
    mutex: Arc<Mutex<T>>,
    waiter: Option<WaiterId>,
}

fn grant_mutex_front<T>(state: &mut MutexState<T>) -> Option<Waker> {
    let front = state.waiters.front_mut()?;
    state.locked = true;
    if front.granted {
        return None;
    }
    front.granted = true;
    Some(front.waker.clone())
}

fn unlock_mutex<T>(mutex: &Mutex<T>, data: T) {
    let mut state = lock_std(&mutex.inner);
    state.data = Some(data);
    state.locked = false;
    let waker = grant_mutex_front(&mut state);
    drop(state);
    wake_opt(waker);
}

fn abandon_mutex<T>(mutex: &Mutex<T>, waiter: &mut Option<WaiterId>) {
    let Some(id) = waiter.take() else {
        return;
    };
    let mut state = lock_std(&mutex.inner);
    let Some(pos) = state.waiters.iter().position(|waiter| waiter.id == id) else {
        return;
    };
    let granted = state.waiters[pos].granted;
    state.waiters.remove(pos);
    let waker = if granted {
        state.locked = false;
        grant_mutex_front(&mut state)
    } else {
        None
    };
    drop(state);
    wake_opt(waker);
}

fn poll_mutex<T>(mutex: &Mutex<T>, waiter: &mut Option<WaiterId>, cx: &mut Context<'_>) -> Poll<T> {
    let mut state = lock_std(&mutex.inner);
    if let Some(id) = *waiter {
        let granted = state
            .waiters
            .iter()
            .any(|slot| slot.id == id && slot.granted);
        if granted {
            state.waiters.retain(|slot| slot.id != id);
            *waiter = None;
            return Poll::Ready(state.data.take().expect("granted mutex empty"));
        }
        if let Some(slot) = state.waiters.iter_mut().find(|slot| slot.id == id) {
            slot.waker = cx.waker().clone();
            return Poll::Pending;
        }
    }
    if !state.locked && state.waiters.is_empty() {
        state.locked = true;
        return Poll::Ready(state.data.take().expect("mutex empty"));
    }
    let id = WaiterId(state.next_waiter);
    state.next_waiter = state.next_waiter.wrapping_add(1);
    state.waiters.push_back(MutexWaiter {
        id,
        waker: cx.waker().clone(),
        granted: false,
    });
    *waiter = Some(id);
    let extra = if !state.locked {
        grant_mutex_front(&mut state)
    } else {
        None
    };
    let granted = state
        .waiters
        .iter()
        .any(|slot| slot.id == id && slot.granted);
    if granted {
        state.waiters.retain(|slot| slot.id != id);
        *waiter = None;
        let data = state.data.take().expect("granted mutex empty");
        drop(state);
        return Poll::Ready(data);
    }
    drop(state);
    wake_opt(extra);
    Poll::Pending
}

impl<T> Mutex<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: StdMutex::new(MutexState {
                locked: false,
                next_waiter: 0,
                waiters: VecDeque::new(),
                data: Some(value),
            }),
        }
    }

    pub fn lock(&self) -> LockFuture<'_, T> {
        LockFuture {
            mutex: self,
            waiter: None,
        }
    }

    pub fn try_lock(&self) -> Result<MutexGuard<'_, T>, TryLockError> {
        let mut state = lock_std(&self.inner);
        if state.locked || !state.waiters.is_empty() {
            return Err(TryLockError);
        }
        state.locked = true;
        let data = state.data.take().expect("mutex empty");
        drop(state);
        Ok(MutexGuard {
            mutex: self,
            data: Some(data),
        })
    }

    pub fn lock_owned(self: Arc<Self>) -> OwnedLockFuture<T> {
        OwnedLockFuture {
            mutex: self,
            waiter: None,
        }
    }

    pub fn try_lock_owned(self: Arc<Self>) -> Result<OwnedMutexGuard<T>, TryLockError> {
        let mut state = lock_std(&self.inner);
        if state.locked || !state.waiters.is_empty() {
            return Err(TryLockError);
        }
        state.locked = true;
        let data = state.data.take().expect("mutex empty");
        drop(state);
        Ok(OwnedMutexGuard {
            mutex: self,
            data: Some(data),
        })
    }

    pub fn into_inner(self) -> T {
        let state = self
            .inner
            .into_inner()
            .unwrap_or_else(|err| err.into_inner());
        state
            .data
            .expect("Mutex::into_inner while a guard is leaked")
    }

    pub fn get_mut(&mut self) -> &mut T {
        let state = self.inner.get_mut().unwrap_or_else(|err| err.into_inner());
        state
            .data
            .as_mut()
            .expect("Mutex::get_mut while a guard is leaked")
    }
}

impl<T> std::ops::Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.data.as_ref().expect("mutex guard empty")
    }
}

impl<T> std::ops::DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.data.as_mut().expect("mutex guard empty")
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            unlock_mutex(self.mutex, data);
        }
    }
}

impl<T> std::ops::Deref for OwnedMutexGuard<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.data.as_ref().expect("mutex guard empty")
    }
}

impl<T> std::ops::DerefMut for OwnedMutexGuard<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.data.as_mut().expect("mutex guard empty")
    }
}

impl<T> Drop for OwnedMutexGuard<T> {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            unlock_mutex(&self.mutex, data);
        }
    }
}

impl<'a, T> Future for LockFuture<'a, T> {
    type Output = MutexGuard<'a, T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match poll_mutex(this.mutex, &mut this.waiter, cx) {
            Poll::Ready(data) => Poll::Ready(MutexGuard {
                mutex: this.mutex,
                data: Some(data),
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for LockFuture<'_, T> {
    fn drop(&mut self) {
        abandon_mutex(self.mutex, &mut self.waiter);
    }
}

impl<T> Future for OwnedLockFuture<T> {
    type Output = OwnedMutexGuard<T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match poll_mutex(&this.mutex, &mut this.waiter, cx) {
            Poll::Ready(data) => Poll::Ready(OwnedMutexGuard {
                mutex: Arc::clone(&this.mutex),
                data: Some(data),
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for OwnedLockFuture<T> {
    fn drop(&mut self) {
        abandon_mutex(&self.mutex, &mut self.waiter);
    }
}

// --- RwLock ----------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum RwKind {
    Read,
    Write,
}

struct RwWaiter {
    id: WaiterId,
    waker: Waker,
    kind: RwKind,
    granted: bool,
}

struct RwState {
    active_readers: usize,
    writer_active: bool,
    next_id: u64,
    waiters: VecDeque<RwWaiter>,
}

struct RwInner {
    state: StdMutex<RwState>,
}

pub struct RwLock<T> {
    inner: Arc<RwInner>,
    data: StdRwLock<T>,
}

pub type SimRwLock<T> = RwLock<T>;

pub struct RwLockReadGuard<'a, T> {
    inner: Arc<RwInner>,
    guard: Option<std::sync::RwLockReadGuard<'a, T>>,
}

pub struct RwLockWriteGuard<'a, T> {
    inner: Arc<RwInner>,
    guard: Option<std::sync::RwLockWriteGuard<'a, T>>,
}

pub struct ReadFuture<'a, T> {
    lock: &'a RwLock<T>,
    id: Option<WaiterId>,
}

pub struct WriteFuture<'a, T> {
    lock: &'a RwLock<T>,
    id: Option<WaiterId>,
}

fn read_std<T>(lock: &StdRwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    match lock.try_read() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            panic!("xqua-rs rwlock read grant violated FIFO accounting")
        }
    }
}

fn write_std<T>(lock: &StdRwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    match lock.try_write() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            panic!("xqua-rs rwlock write grant violated FIFO accounting")
        }
    }
}

fn writer_blocks(state: &RwState) -> bool {
    state.writer_active
        || state
            .waiters
            .iter()
            .any(|waiter| waiter.kind == RwKind::Write)
}

fn can_read_now(state: &RwState) -> bool {
    if writer_blocks(state) {
        return false;
    }
    !state
        .waiters
        .iter()
        .any(|waiter| waiter.kind == RwKind::Read && !waiter.granted)
}

fn can_write_now(state: &RwState) -> bool {
    !state.writer_active && state.active_readers == 0 && state.waiters.is_empty()
}

fn grant_rw(state: &mut RwState) -> Vec<Waker> {
    let mut wakers = Vec::new();
    if state.writer_active || state.active_readers > 0 {
        return wakers;
    }
    let Some(kind) = state.waiters.front().map(|waiter| waiter.kind) else {
        return wakers;
    };
    if kind == RwKind::Write {
        let waiter = state.waiters.front_mut().unwrap();
        if !waiter.granted {
            waiter.granted = true;
            state.writer_active = true;
            wakers.push(waiter.waker.clone());
        }
        return wakers;
    }
    for waiter in state.waiters.iter_mut() {
        if waiter.kind != RwKind::Read {
            break;
        }
        if waiter.granted {
            continue;
        }
        waiter.granted = true;
        state.active_readers += 1;
        wakers.push(waiter.waker.clone());
    }
    wakers
}

fn take_rw(state: &mut RwState, id: WaiterId) -> Option<RwWaiter> {
    let pos = state.waiters.iter().position(|waiter| waiter.id == id)?;
    state.waiters.remove(pos)
}

fn finish_readers(state: &mut RwState) -> Vec<Waker> {
    state.active_readers = state
        .active_readers
        .checked_sub(1)
        .expect("rwlock reader underflow");
    if state.active_readers == 0 {
        grant_rw(state)
    } else {
        Vec::new()
    }
}

fn read_guard<'a, T>(lock: &'a RwLock<T>) -> RwLockReadGuard<'a, T> {
    let inner = Arc::clone(&lock.inner);
    RwLockReadGuard {
        inner,
        guard: Some(read_std(&lock.data)),
    }
}

fn write_guard<'a, T>(lock: &'a RwLock<T>) -> RwLockWriteGuard<'a, T> {
    let inner = Arc::clone(&lock.inner);
    RwLockWriteGuard {
        inner,
        guard: Some(write_std(&lock.data)),
    }
}

impl<T> RwLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Arc::new(RwInner {
                state: StdMutex::new(RwState {
                    active_readers: 0,
                    writer_active: false,
                    next_id: 0,
                    waiters: VecDeque::new(),
                }),
            }),
            data: StdRwLock::new(value),
        }
    }

    pub fn read(&self) -> ReadFuture<'_, T> {
        ReadFuture {
            lock: self,
            id: None,
        }
    }

    pub fn try_read(&self) -> Result<RwLockReadGuard<'_, T>, TryLockError> {
        let mut state = lock_std(&self.inner.state);
        if !can_read_now(&state) {
            return Err(TryLockError);
        }
        state.active_readers += 1;
        drop(state);
        Ok(read_guard(self))
    }

    pub fn write(&self) -> WriteFuture<'_, T> {
        WriteFuture {
            lock: self,
            id: None,
        }
    }

    pub fn try_write(&self) -> Result<RwLockWriteGuard<'_, T>, TryLockError> {
        let mut state = lock_std(&self.inner.state);
        if !can_write_now(&state) {
            return Err(TryLockError);
        }
        state.writer_active = true;
        drop(state);
        Ok(write_guard(self))
    }

    pub fn into_inner(self) -> T {
        let _inner = Arc::try_unwrap(self.inner).unwrap_or_else(|_| {
            panic!("RwLock::into_inner with outstanding guards");
        });
        self.data
            .into_inner()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut().unwrap_or_else(|err| err.into_inner())
    }
}

impl<T> std::ops::Deref for RwLockReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("rwlock guard empty")
    }
}

impl<T> Drop for RwLockReadGuard<'_, T> {
    fn drop(&mut self) {
        self.guard.take();
        let mut state = lock_std(&self.inner.state);
        let wakers = finish_readers(&mut state);
        drop(state);
        wake_all(wakers);
    }
}

impl<T> std::ops::Deref for RwLockWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("rwlock guard empty")
    }
}

impl<T> std::ops::DerefMut for RwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("rwlock guard empty")
    }
}

impl<T> Drop for RwLockWriteGuard<'_, T> {
    fn drop(&mut self) {
        self.guard.take();
        let mut state = lock_std(&self.inner.state);
        state.writer_active = false;
        let wakers = grant_rw(&mut state);
        drop(state);
        wake_all(wakers);
    }
}

fn enqueue_rw(state: &mut RwState, kind: RwKind, cx: &mut Context<'_>) -> WaiterId {
    let id = WaiterId(state.next_id);
    state.next_id = state.next_id.wrapping_add(1);
    state.waiters.push_back(RwWaiter {
        id,
        waker: cx.waker().clone(),
        kind,
        granted: false,
    });
    id
}

impl<'a, T> Future for ReadFuture<'a, T> {
    type Output = RwLockReadGuard<'a, T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = lock_std(&this.lock.inner.state);
        if let Some(id) = this.id {
            let granted = state
                .waiters
                .iter()
                .any(|waiter| waiter.id == id && waiter.granted);
            if granted {
                let _ = take_rw(&mut state, id);
                this.id = None;
                drop(state);
                return Poll::Ready(read_guard(this.lock));
            }
            if let Some(waiter) = state.waiters.iter_mut().find(|waiter| waiter.id == id) {
                waiter.waker = cx.waker().clone();
                return Poll::Pending;
            }
        }
        if can_read_now(&state) {
            state.active_readers += 1;
            drop(state);
            return Poll::Ready(read_guard(this.lock));
        }
        let id = enqueue_rw(&mut state, RwKind::Read, cx);
        this.id = Some(id);
        if !state.writer_active && state.active_readers == 0 {
            let wakers = grant_rw(&mut state);
            let granted = state
                .waiters
                .iter()
                .any(|waiter| waiter.id == id && waiter.granted);
            if granted {
                let _ = take_rw(&mut state, id);
                this.id = None;
                drop(state);
                wake_all(wakers);
                return Poll::Ready(read_guard(this.lock));
            }
            drop(state);
            wake_all(wakers);
            return Poll::Pending;
        }
        Poll::Pending
    }
}

impl<T> Drop for ReadFuture<'_, T> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut state = lock_std(&self.lock.inner.state);
        let Some(waiter) = take_rw(&mut state, id) else {
            return;
        };
        let wakers = if waiter.granted {
            finish_readers(&mut state)
        } else {
            Vec::new()
        };
        drop(state);
        wake_all(wakers);
    }
}

impl<'a, T> Future for WriteFuture<'a, T> {
    type Output = RwLockWriteGuard<'a, T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = lock_std(&this.lock.inner.state);
        if let Some(id) = this.id {
            let granted = state
                .waiters
                .iter()
                .any(|waiter| waiter.id == id && waiter.granted);
            if granted {
                let _ = take_rw(&mut state, id);
                this.id = None;
                drop(state);
                return Poll::Ready(write_guard(this.lock));
            }
            if let Some(waiter) = state.waiters.iter_mut().find(|waiter| waiter.id == id) {
                waiter.waker = cx.waker().clone();
                return Poll::Pending;
            }
        }
        if can_write_now(&state) {
            state.writer_active = true;
            drop(state);
            return Poll::Ready(write_guard(this.lock));
        }
        let id = enqueue_rw(&mut state, RwKind::Write, cx);
        this.id = Some(id);
        if !state.writer_active && state.active_readers == 0 {
            let wakers = grant_rw(&mut state);
            let granted = state
                .waiters
                .iter()
                .any(|waiter| waiter.id == id && waiter.granted);
            if granted {
                let _ = take_rw(&mut state, id);
                this.id = None;
                drop(state);
                wake_all(wakers);
                return Poll::Ready(write_guard(this.lock));
            }
            drop(state);
            wake_all(wakers);
            return Poll::Pending;
        }
        Poll::Pending
    }
}

impl<T> Drop for WriteFuture<'_, T> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut state = lock_std(&self.lock.inner.state);
        let Some(waiter) = take_rw(&mut state, id) else {
            return;
        };
        let wakers = if waiter.granted {
            state.writer_active = false;
            grant_rw(&mut state)
        } else {
            Vec::new()
        };
        drop(state);
        wake_all(wakers);
    }
}

// --- Semaphore -------------------------------------------------------------

struct SemWaiter {
    id: WaiterId,
    waker: Waker,
    needed: usize,
    assigned: usize,
    granted: bool,
    failed: bool,
}

struct SemState {
    available: usize,
    held: usize,
    closed: bool,
    next_id: u64,
    waiters: VecDeque<SemWaiter>,
}

pub struct Semaphore {
    inner: StdMutex<SemState>,
}

pub struct SemaphorePermit<'a> {
    sem: &'a Semaphore,
    n: usize,
    forgotten: bool,
}

pub struct OwnedSemaphorePermit {
    sem: Option<Arc<Semaphore>>,
    n: usize,
}

pub struct AcquireFuture<'a> {
    sem: &'a Semaphore,
    needed: usize,
    id: Option<WaiterId>,
}

pub struct OwnedAcquireFuture {
    sem: Arc<Semaphore>,
    needed: usize,
    id: Option<WaiterId>,
}

fn check_permits(n: usize) {
    if n > Semaphore::MAX_PERMITS {
        panic!("semaphore permits exceed MAX_PERMITS");
    }
}

fn feed_sem(state: &mut SemState) -> Vec<Waker> {
    let mut wakers = Vec::new();
    if state.closed {
        return wakers;
    }
    for waiter in state.waiters.iter_mut() {
        if waiter.failed {
            break;
        }
        if waiter.granted {
            continue;
        }
        let need = waiter.needed - waiter.assigned;
        if need == 0 {
            waiter.granted = true;
            wakers.push(waiter.waker.clone());
            continue;
        }
        if state.available == 0 {
            break;
        }
        let give = need.min(state.available);
        waiter.assigned += give;
        state.available -= give;
        if waiter.assigned == waiter.needed {
            waiter.granted = true;
            wakers.push(waiter.waker.clone());
        } else {
            break;
        }
    }
    wakers
}

fn release_held(sem: &Semaphore, n: usize, forgotten: bool) {
    if n == 0 {
        return;
    }
    let mut state = lock_std(&sem.inner);
    state.held = state.held.checked_sub(n).expect("semaphore held underflow");
    let wakers = if forgotten {
        Vec::new()
    } else {
        state.available += n;
        feed_sem(&mut state)
    };
    drop(state);
    wake_all(wakers);
}

fn abort_acquire(sem: &Semaphore, id: Option<WaiterId>) {
    let Some(id) = id else {
        return;
    };
    let mut state = lock_std(&sem.inner);
    let Some(pos) = state.waiters.iter().position(|waiter| waiter.id == id) else {
        return;
    };
    let waiter = state.waiters.remove(pos).expect("waiter");
    state.available += waiter.assigned;
    let wakers = feed_sem(&mut state);
    drop(state);
    wake_all(wakers);
}

fn poll_acquire(
    sem: &Semaphore,
    id: &mut Option<WaiterId>,
    needed: usize,
    cx: &mut Context<'_>,
) -> Poll<Result<usize, AcquireError>> {
    let mut state = lock_std(&sem.inner);
    if let Some(wait_id) = *id {
        let pos = state.waiters.iter().position(|waiter| waiter.id == wait_id);
        if let Some(pos) = pos {
            if state.waiters[pos].failed {
                let waiter = state.waiters.remove(pos).expect("waiter");
                state.available += waiter.assigned;
                *id = None;
                return Poll::Ready(Err(AcquireError));
            }
            if state.waiters[pos].granted {
                let waiter = state.waiters.remove(pos).expect("waiter");
                state.held += waiter.needed;
                *id = None;
                return Poll::Ready(Ok(waiter.needed));
            }
            state.waiters[pos].waker = cx.waker().clone();
            return Poll::Pending;
        }
    }
    if needed == 0 {
        return Poll::Ready(Ok(0));
    }
    if state.closed {
        return Poll::Ready(Err(AcquireError));
    }
    let blocked = state
        .waiters
        .iter()
        .any(|waiter| !waiter.granted && !waiter.failed);
    if !blocked && state.available >= needed {
        state.available -= needed;
        state.held += needed;
        return Poll::Ready(Ok(needed));
    }
    let wait_id = WaiterId(state.next_id);
    state.next_id = state.next_id.wrapping_add(1);
    state.waiters.push_back(SemWaiter {
        id: wait_id,
        waker: cx.waker().clone(),
        needed,
        assigned: 0,
        granted: false,
        failed: false,
    });
    *id = Some(wait_id);
    let wakers = feed_sem(&mut state);
    let pos = state
        .waiters
        .iter()
        .position(|waiter| waiter.id == wait_id)
        .expect("enqueued");
    if state.waiters[pos].granted {
        let waiter = state.waiters.remove(pos).expect("waiter");
        state.held += waiter.needed;
        *id = None;
        drop(state);
        wake_all(wakers);
        return Poll::Ready(Ok(waiter.needed));
    }
    drop(state);
    wake_all(wakers);
    Poll::Pending
}

impl Semaphore {
    pub const MAX_PERMITS: usize = usize::MAX >> 3;

    pub fn new(permits: usize) -> Self {
        check_permits(permits);
        Self {
            inner: StdMutex::new(SemState {
                available: permits,
                held: 0,
                closed: false,
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub fn available_permits(&self) -> usize {
        lock_std(&self.inner).available
    }

    pub fn is_closed(&self) -> bool {
        lock_std(&self.inner).closed
    }

    pub fn add_permits(&self, n: usize) {
        if n == 0 {
            return;
        }
        check_permits(n);
        let mut state = lock_std(&self.inner);
        let assigned: usize = state.waiters.iter().map(|waiter| waiter.assigned).sum();
        let total = state.available + assigned + state.held;
        if total > Self::MAX_PERMITS - n {
            panic!("semaphore permits exceed MAX_PERMITS");
        }
        state.available += n;
        let wakers = feed_sem(&mut state);
        drop(state);
        wake_all(wakers);
    }

    pub fn close(&self) {
        let mut state = lock_std(&self.inner);
        state.closed = true;
        let wakers: Vec<Waker> = state
            .waiters
            .iter_mut()
            .filter_map(|waiter| {
                if waiter.failed {
                    None
                } else {
                    waiter.failed = true;
                    Some(waiter.waker.clone())
                }
            })
            .collect();
        drop(state);
        wake_all(wakers);
    }

    pub fn try_acquire(&self) -> Result<SemaphorePermit<'_>, TryAcquireError> {
        self.try_acquire_many(1)
    }

    pub fn try_acquire_many(&self, n: usize) -> Result<SemaphorePermit<'_>, TryAcquireError> {
        self.try_take(n).map(|taken| SemaphorePermit {
            sem: self,
            n: taken,
            forgotten: false,
        })
    }

    pub fn try_acquire_owned(self: Arc<Self>) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        self.try_acquire_many_owned(1)
    }

    pub fn try_acquire_many_owned(
        self: Arc<Self>,
        n: usize,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        self.try_take(n)?;
        Ok(OwnedSemaphorePermit { sem: Some(self), n })
    }

    fn try_take(&self, n: usize) -> Result<usize, TryAcquireError> {
        check_permits(n);
        let mut state = lock_std(&self.inner);
        if n == 0 {
            return Ok(0);
        }
        if state.closed {
            return Err(TryAcquireError::Closed);
        }
        if state
            .waiters
            .iter()
            .any(|waiter| !waiter.granted && !waiter.failed)
            || state.available < n
        {
            return Err(TryAcquireError::NoPermits);
        }
        state.available -= n;
        state.held += n;
        Ok(n)
    }

    pub fn acquire(&self) -> AcquireFuture<'_> {
        self.acquire_many(1)
    }

    pub fn acquire_many(&self, n: usize) -> AcquireFuture<'_> {
        check_permits(n);
        AcquireFuture {
            sem: self,
            needed: n,
            id: None,
        }
    }

    pub fn acquire_owned(self: Arc<Self>) -> OwnedAcquireFuture {
        self.acquire_many_owned(1)
    }

    pub fn acquire_many_owned(self: Arc<Self>, n: usize) -> OwnedAcquireFuture {
        check_permits(n);
        OwnedAcquireFuture {
            sem: self,
            needed: n,
            id: None,
        }
    }
}

impl SemaphorePermit<'_> {
    pub fn num_permits(&self) -> usize {
        self.n
    }

    pub fn forget(mut self) {
        self.forgotten = true;
    }
}

impl Drop for SemaphorePermit<'_> {
    fn drop(&mut self) {
        release_held(self.sem, self.n, self.forgotten);
    }
}

impl OwnedSemaphorePermit {
    pub fn num_permits(&self) -> usize {
        self.n
    }

    pub fn forget(mut self) {
        if let Some(sem) = self.sem.take() {
            release_held(&sem, self.n, true);
        }
    }
}

impl Drop for OwnedSemaphorePermit {
    fn drop(&mut self) {
        if let Some(sem) = self.sem.take() {
            release_held(&sem, self.n, false);
        }
    }
}

impl<'a> Future for AcquireFuture<'a> {
    type Output = Result<SemaphorePermit<'a>, AcquireError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match poll_acquire(this.sem, &mut this.id, this.needed, cx) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(SemaphorePermit {
                sem: this.sem,
                n,
                forgotten: false,
            })),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AcquireFuture<'_> {
    fn drop(&mut self) {
        abort_acquire(self.sem, self.id.take());
    }
}

impl Future for OwnedAcquireFuture {
    type Output = Result<OwnedSemaphorePermit, AcquireError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match poll_acquire(&this.sem, &mut this.id, this.needed, cx) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(OwnedSemaphorePermit {
                sem: Some(Arc::clone(&this.sem)),
                n,
            })),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for OwnedAcquireFuture {
    fn drop(&mut self) {
        abort_acquire(&self.sem, self.id.take());
    }
}

// --- Notify ----------------------------------------------------------------

struct NotifyWaiter {
    id: WaiterId,
    waker: Waker,
    epoch: u64,
    granted: bool,
}

struct NotifyState {
    permit: bool,
    epoch: u64,
    next_id: u64,
    waiters: VecDeque<NotifyWaiter>,
}

pub struct Notify {
    inner: StdMutex<NotifyState>,
}

pub struct Notified<'a> {
    notify: &'a Notify,
    id: Option<WaiterId>,
}

fn notify_one_locked(state: &mut NotifyState) -> Option<Waker> {
    if let Some(waiter) = state
        .waiters
        .iter_mut()
        .find(|waiter| !waiter.granted && waiter.epoch == state.epoch)
    {
        waiter.granted = true;
        return Some(waiter.waker.clone());
    }
    state.permit = true;
    None
}

impl Notify {
    pub fn new() -> Self {
        Self {
            inner: StdMutex::new(NotifyState {
                permit: false,
                epoch: 0,
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub fn notify_one(&self) {
        let mut state = lock_std(&self.inner);
        let waker = notify_one_locked(&mut state);
        drop(state);
        wake_opt(waker);
    }

    pub fn notify_waiters(&self) {
        let mut state = lock_std(&self.inner);
        state.epoch = state.epoch.wrapping_add(1);
        let wakers: Vec<Waker> = state
            .waiters
            .iter()
            .map(|waiter| waiter.waker.clone())
            .collect();
        drop(state);
        wake_all(wakers);
    }

    pub fn notified(&self) -> Notified<'_> {
        Notified {
            notify: self,
            id: None,
        }
    }
}

impl Default for Notify {
    fn default() -> Self {
        Self::new()
    }
}

impl Future for Notified<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut state = lock_std(&this.notify.inner);
        if let Some(id) = this.id {
            let pos = state.waiters.iter().position(|waiter| waiter.id == id);
            if let Some(pos) = pos {
                let ready = state.waiters[pos].granted || state.waiters[pos].epoch != state.epoch;
                if ready {
                    state.waiters.remove(pos);
                    this.id = None;
                    return Poll::Ready(());
                }
                state.waiters[pos].waker = cx.waker().clone();
                return Poll::Pending;
            }
        }
        if state.permit {
            state.permit = false;
            this.id = None;
            return Poll::Ready(());
        }
        let id = WaiterId(state.next_id);
        state.next_id = state.next_id.wrapping_add(1);
        let epoch = state.epoch;
        let waker = cx.waker().clone();
        state.waiters.push_back(NotifyWaiter {
            id,
            waker,
            epoch,
            granted: false,
        });
        this.id = Some(id);
        Poll::Pending
    }
}

impl Drop for Notified<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut state = lock_std(&self.notify.inner);
        let Some(pos) = state.waiters.iter().position(|waiter| waiter.id == id) else {
            return;
        };
        let granted = state.waiters[pos].granted;
        state.waiters.remove(pos);
        let waker = if granted {
            notify_one_locked(&mut state)
        } else {
            None
        };
        drop(state);
        wake_opt(waker);
    }
}

// --- Barrier ---------------------------------------------------------------

struct BarrierWaiter {
    id: WaiterId,
    waker: Waker,
    generation: u64,
    ready: bool,
    leader: bool,
}

struct BarrierState {
    n: usize,
    arrived: usize,
    generation: u64,
    next_id: u64,
    waiters: VecDeque<BarrierWaiter>,
}

pub struct Barrier {
    inner: StdMutex<BarrierState>,
}

pub struct BarrierWaitResult {
    leader: bool,
}

pub struct BarrierWait<'a> {
    barrier: &'a Barrier,
    id: Option<WaiterId>,
}

impl BarrierWaitResult {
    pub fn is_leader(&self) -> bool {
        self.leader
    }
}

impl Barrier {
    pub fn new(n: usize) -> Self {
        Self {
            inner: StdMutex::new(BarrierState {
                n: n.max(1),
                arrived: 0,
                generation: 0,
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub fn wait(&self) -> BarrierWait<'_> {
        BarrierWait {
            barrier: self,
            id: None,
        }
    }
}

impl Future for BarrierWait<'_> {
    type Output = BarrierWaitResult;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = lock_std(&this.barrier.inner);
        if let Some(id) = this.id {
            let pos = state.waiters.iter().position(|waiter| waiter.id == id);
            if let Some(pos) = pos {
                let ready =
                    state.waiters[pos].ready || state.waiters[pos].generation != state.generation;
                if ready {
                    let leader = state.waiters[pos].leader;
                    state.waiters.remove(pos);
                    this.id = None;
                    return Poll::Ready(BarrierWaitResult { leader });
                }
                state.waiters[pos].waker = cx.waker().clone();
                return Poll::Pending;
            }
        }
        state.arrived += 1;
        if state.arrived == state.n {
            state.arrived = 0;
            state.generation = state.generation.wrapping_add(1);
            let generation = state.generation;
            let mut wakers = Vec::new();
            for waiter in state.waiters.iter_mut() {
                if !waiter.ready && waiter.generation != generation {
                    waiter.ready = true;
                    waiter.leader = false;
                    wakers.push(waiter.waker.clone());
                }
            }
            drop(state);
            wake_all(wakers);
            return Poll::Ready(BarrierWaitResult { leader: true });
        }
        let id = WaiterId(state.next_id);
        state.next_id = state.next_id.wrapping_add(1);
        let generation = state.generation;
        let waker = cx.waker().clone();
        state.waiters.push_back(BarrierWaiter {
            id,
            waker,
            generation,
            ready: false,
            leader: false,
        });
        this.id = Some(id);
        Poll::Pending
    }
}

impl Drop for BarrierWait<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let mut state = lock_std(&self.barrier.inner);
        let Some(pos) = state.waiters.iter().position(|waiter| waiter.id == id) else {
            return;
        };
        let waiter = state.waiters.remove(pos).expect("waiter");
        if !waiter.ready && waiter.generation == state.generation {
            state.arrived = state.arrived.saturating_sub(1);
        }
    }
}

// --- CancellationToken -----------------------------------------------------

struct ParentLink {
    parent: Weak<CancelNode>,
    id: u64,
}

struct CancelWaiter {
    id: WaiterId,
    waker: Waker,
}

struct CancelState {
    cancelled: bool,
    parent: Option<ParentLink>,
    children: BTreeMap<u64, Weak<CancelNode>>,
    next_child: u64,
    next_waiter: u64,
    waiters: VecDeque<CancelWaiter>,
}

struct CancelNode {
    state: StdMutex<CancelState>,
}

pub struct CancellationToken {
    inner: Arc<CancelNode>,
}

pub struct WaitForCancellationFuture<'a> {
    token: &'a CancellationToken,
    id: Option<WaiterId>,
}

fn fresh_node() -> CancelNode {
    CancelNode {
        state: StdMutex::new(CancelState {
            cancelled: false,
            parent: None,
            children: BTreeMap::new(),
            next_child: 0,
            next_waiter: 0,
            waiters: VecDeque::new(),
        }),
    }
}

fn cancel_node(node: &Arc<CancelNode>) {
    let (wakers, kids) = {
        let mut state = lock_std(&node.state);
        if state.cancelled {
            return;
        }
        state.cancelled = true;
        let wakers: Vec<Waker> = state.waiters.drain(..).map(|waiter| waiter.waker).collect();
        let kids: Vec<Weak<CancelNode>> = state.children.values().cloned().collect();
        (wakers, kids)
    };
    wake_all(wakers);
    for kid in kids {
        if let Some(child) = kid.upgrade() {
            cancel_node(&child);
        }
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(fresh_node()),
        }
    }

    pub fn child_token(&self) -> Self {
        let child = Arc::new(fresh_node());
        let id = {
            let mut parent = lock_std(&self.inner.state);
            let id = parent.next_child;
            parent.next_child = parent.next_child.wrapping_add(1);
            parent.children.insert(id, Arc::downgrade(&child));
            id
        };
        {
            let mut state = lock_std(&child.state);
            state.parent = Some(ParentLink {
                parent: Arc::downgrade(&self.inner),
                id,
            });
        }
        if self.is_cancelled() {
            cancel_node(&child);
        }
        Self { inner: child }
    }

    pub fn cancel(&self) {
        cancel_node(&self.inner);
    }

    pub fn is_cancelled(&self) -> bool {
        lock_std(&self.inner.state).cancelled
    }

    pub fn cancelled(&self) -> WaitForCancellationFuture<'_> {
        WaitForCancellationFuture {
            token: self,
            id: None,
        }
    }

    pub fn error(&self) -> Result<(), CanceledError> {
        if self.is_cancelled() {
            Err(CanceledError)
        } else {
            Ok(())
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for CancellationToken {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for CancelNode {
    fn drop(&mut self) {
        let parent = match self.state.get_mut() {
            Ok(state) => state.parent.take(),
            Err(err) => err.into_inner().parent.take(),
        };
        if let Some(link) = parent
            && let Some(parent) = link.parent.upgrade()
        {
            lock_std(&parent.state).children.remove(&link.id);
        }
    }
}

impl Future for WaitForCancellationFuture<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut state = lock_std(&this.token.inner.state);
        if state.cancelled {
            if let Some(id) = this.id.take() {
                state.waiters.retain(|waiter| waiter.id != id);
            }
            return Poll::Ready(());
        }
        if let Some(id) = this.id {
            if let Some(waiter) = state.waiters.iter_mut().find(|waiter| waiter.id == id) {
                waiter.waker = cx.waker().clone();
            }
            return Poll::Pending;
        }
        let id = WaiterId(state.next_waiter);
        state.next_waiter = state.next_waiter.wrapping_add(1);
        state.waiters.push_back(CancelWaiter {
            id,
            waker: cx.waker().clone(),
        });
        this.id = Some(id);
        Poll::Pending
    }
}

impl Drop for WaitForCancellationFuture<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        lock_std(&self.token.inner.state)
            .waiters
            .retain(|waiter| waiter.id != id);
    }
}

// --- mpsc ------------------------------------------------------------------

enum Cap {
    Bounded(usize),
    Unbounded,
}

struct SendWaiter {
    id: u64,
    waker: Waker,
    granted: bool,
}

struct ChanState<T> {
    cap: Cap,
    buf: VecDeque<T>,
    inflight: BTreeMap<u64, T>,
    reserved: usize,
    sender_count: usize,
    receiver_alive: bool,
    next_id: u64,
    send_waiters: VecDeque<SendWaiter>,
    recv_waker: Option<Waker>,
}

struct Shared<T> {
    state: StdMutex<ChanState<T>>,
}

fn new_chan<T>(cap: Cap) -> Arc<Shared<T>> {
    Arc::new(Shared {
        state: StdMutex::new(ChanState {
            cap,
            buf: VecDeque::new(),
            inflight: BTreeMap::new(),
            reserved: 0,
            sender_count: 1,
            receiver_alive: true,
            next_id: 0,
            send_waiters: VecDeque::new(),
            recv_waker: None,
        }),
    })
}

fn grant_senders<T>(state: &mut ChanState<T>) -> Vec<Waker> {
    let Cap::Bounded(cap) = state.cap else {
        return Vec::new();
    };
    if !state.receiver_alive {
        return Vec::new();
    }
    let mut wakers = Vec::new();
    for waiter in state.send_waiters.iter_mut() {
        if waiter.granted {
            continue;
        }
        if state.buf.len() + state.reserved >= cap {
            break;
        }
        waiter.granted = true;
        state.reserved += 1;
        wakers.push(waiter.waker.clone());
    }
    wakers
}

fn release_send_waiter<T>(state: &mut ChanState<T>, id: u64) {
    let Some(pos) = state.send_waiters.iter().position(|waiter| waiter.id == id) else {
        return;
    };
    let waiter = state.send_waiters.remove(pos).expect("waiter");
    if waiter.granted {
        state.reserved = state.reserved.checked_sub(1).expect("reserved underflow");
    }
}

fn commit_granted<T>(state: &mut ChanState<T>, id: u64) -> (Option<Waker>, Vec<Waker>) {
    release_send_waiter(state, id);
    // release_send_waiter already dropped the reservation. The slot is now a
    // buffered message, so occupancy stays flat for waiters behind us.
    let value = state.inflight.remove(&id).expect("inflight send");
    state.buf.push_back(value);
    let more = grant_senders(state);
    (state.recv_waker.clone(), more)
}

fn sender_clone<T>(shared: &Arc<Shared<T>>) -> Arc<Shared<T>> {
    lock_std(&shared.state).sender_count += 1;
    Arc::clone(shared)
}

fn sender_drop<T>(shared: &Arc<Shared<T>>) {
    let mut state = lock_std(&shared.state);
    state.sender_count = state.sender_count.saturating_sub(1);
    let waker = if state.sender_count == 0 {
        state.recv_waker.clone()
    } else {
        None
    };
    drop(state);
    wake_opt(waker);
}

fn poll_recv<T>(shared: &Shared<T>, parked: &mut bool, cx: &mut Context<'_>) -> Poll<Option<T>> {
    let mut state = lock_std(&shared.state);
    if let Some(value) = state.buf.pop_front() {
        *parked = false;
        state.recv_waker = None;
        let wakers = grant_senders(&mut state);
        drop(state);
        wake_all(wakers);
        return Poll::Ready(Some(value));
    }
    if state.sender_count == 0 || !state.receiver_alive {
        *parked = false;
        return Poll::Ready(None);
    }
    state.recv_waker = Some(cx.waker().clone());
    *parked = true;
    Poll::Pending
}

pub mod mpsc {
    use std::{
        future::Future,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };

    use super::{
        Cap, Shared, commit_granted, grant_senders, lock_std, new_chan, poll_recv,
        release_send_waiter, sender_clone, sender_drop, wake_all, wake_opt,
    };

    pub const MAX_UNBOUNDED_MPSC_MESSAGES: usize = 1_048_576;

    pub mod error {
        use std::fmt;

        pub struct SendError<T>(pub T);

        impl<T> SendError<T> {
            pub fn into_inner(self) -> T {
                self.0
            }
        }

        impl<T> fmt::Debug for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("SendError(..)")
            }
        }

        impl<T> fmt::Display for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("send failed because the channel is closed or at capacity")
            }
        }

        impl<T> std::error::Error for SendError<T> {}

        pub enum TrySendError<T> {
            Full(T),
            Closed(T),
        }

        impl<T> TrySendError<T> {
            pub fn into_inner(self) -> T {
                match self {
                    Self::Full(value) | Self::Closed(value) => value,
                }
            }
        }

        impl<T> fmt::Debug for TrySendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Full(_) => f.write_str("Full(..)"),
                    Self::Closed(_) => f.write_str("Closed(..)"),
                }
            }
        }

        impl<T> fmt::Display for TrySendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Full(_) => f.write_str("channel full"),
                    Self::Closed(_) => f.write_str("channel closed"),
                }
            }
        }

        impl<T> std::error::Error for TrySendError<T> {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TryRecvError {
            Empty,
            Disconnected,
        }

        impl fmt::Display for TryRecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    Self::Empty => "channel empty",
                    Self::Disconnected => "channel disconnected",
                })
            }
        }

        impl std::error::Error for TryRecvError {}
    }

    pub struct Sender<T> {
        shared: Arc<Shared<T>>,
    }

    pub struct UnboundedSender<T> {
        shared: Arc<Shared<T>>,
    }

    pub struct Receiver<T> {
        shared: Arc<Shared<T>>,
    }

    pub struct SendFuture<'a, T> {
        tx: &'a Sender<T>,
        id: Option<u64>,
        queued: bool,
    }

    pub struct RecvFuture<'a, T> {
        rx: &'a mut Receiver<T>,
        parked: bool,
    }

    pub fn channel<T>(buffer: usize) -> (Sender<T>, Receiver<T>) {
        if buffer == 0 {
            panic!("mpsc::channel buffer must be >= 1");
        }
        let shared = new_chan(Cap::Bounded(buffer));
        (
            Sender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared },
        )
    }

    pub fn unbounded_channel<T>() -> (UnboundedSender<T>, Receiver<T>) {
        let shared = new_chan(Cap::Unbounded);
        (
            UnboundedSender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared },
        )
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            Self {
                shared: sender_clone(&self.shared),
            }
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            sender_drop(&self.shared);
        }
    }

    impl<T> Sender<T> {
        pub fn send(&self, value: T) -> SendFuture<'_, T> {
            let mut state = lock_std(&self.shared.state);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            state.inflight.insert(id, value);
            drop(state);
            SendFuture {
                tx: self,
                id: Some(id),
                queued: false,
            }
        }

        pub fn try_send(&self, value: T) -> Result<(), error::TrySendError<T>> {
            let mut state = lock_std(&self.shared.state);
            if !state.receiver_alive {
                return Err(error::TrySendError::Closed(value));
            }
            let Cap::Bounded(cap) = state.cap else {
                panic!("bounded sender on unbounded channel");
            };
            if state.buf.len() + state.reserved >= cap
                || state.send_waiters.iter().any(|waiter| !waiter.granted)
            {
                return Err(error::TrySendError::Full(value));
            }
            state.buf.push_back(value);
            let waker = state.recv_waker.clone();
            drop(state);
            wake_opt(waker);
            Ok(())
        }

        pub fn is_closed(&self) -> bool {
            !lock_std(&self.shared.state).receiver_alive
        }
    }

    impl<T> Clone for UnboundedSender<T> {
        fn clone(&self) -> Self {
            Self {
                shared: sender_clone(&self.shared),
            }
        }
    }

    impl<T> Drop for UnboundedSender<T> {
        fn drop(&mut self) {
            sender_drop(&self.shared);
        }
    }

    impl<T> UnboundedSender<T> {
        pub fn send(&self, value: T) -> Result<(), error::SendError<T>> {
            let mut state = lock_std(&self.shared.state);
            if !state.receiver_alive || state.buf.len() >= MAX_UNBOUNDED_MPSC_MESSAGES {
                return Err(error::SendError(value));
            }
            state.buf.push_back(value);
            let waker = state.recv_waker.clone();
            drop(state);
            wake_opt(waker);
            Ok(())
        }
    }

    impl<T> Receiver<T> {
        pub fn recv(&mut self) -> RecvFuture<'_, T> {
            RecvFuture {
                rx: self,
                parked: false,
            }
        }

        pub fn try_recv(&mut self) -> Result<T, error::TryRecvError> {
            let mut state = lock_std(&self.shared.state);
            if let Some(value) = state.buf.pop_front() {
                let wakers = grant_senders(&mut state);
                drop(state);
                wake_all(wakers);
                return Ok(value);
            }
            if state.sender_count == 0 || !state.receiver_alive {
                Err(error::TryRecvError::Disconnected)
            } else {
                Err(error::TryRecvError::Empty)
            }
        }

        pub fn close(&mut self) {
            let mut state = lock_std(&self.shared.state);
            state.receiver_alive = false;
            let wakers: Vec<_> = state
                .send_waiters
                .iter()
                .map(|waiter| waiter.waker.clone())
                .collect();
            drop(state);
            wake_all(wakers);
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared.state);
            state.receiver_alive = false;
            state.buf.clear();
            state.recv_waker = None;
            state.reserved = 0;
            for waiter in state.send_waiters.iter_mut() {
                waiter.granted = false;
            }
            let wakers: Vec<_> = state
                .send_waiters
                .iter()
                .map(|waiter| waiter.waker.clone())
                .collect();
            drop(state);
            wake_all(wakers);
        }
    }

    impl<T> Future for SendFuture<'_, T> {
        type Output = Result<(), error::SendError<T>>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let Some(id) = this.id else {
                panic!("mpsc SendFuture polled after completion");
            };
            let mut state = lock_std(&this.tx.shared.state);
            if !state.receiver_alive {
                if this.queued {
                    release_send_waiter(&mut state, id);
                }
                let value = state.inflight.remove(&id).expect("inflight send");
                this.id = None;
                this.queued = false;
                return Poll::Ready(Err(error::SendError(value)));
            }
            if this.queued
                && state
                    .send_waiters
                    .iter()
                    .any(|waiter| waiter.id == id && waiter.granted)
            {
                let (recv_waker, more) = commit_granted(&mut state, id);
                this.id = None;
                this.queued = false;
                drop(state);
                wake_opt(recv_waker);
                wake_all(more);
                return Poll::Ready(Ok(()));
            }
            let cap = match state.cap {
                Cap::Bounded(cap) => cap,
                Cap::Unbounded => panic!("bounded send on unbounded channel"),
            };
            let has_space = state.buf.len() + state.reserved < cap;
            let no_ungranted = state.send_waiters.iter().all(|waiter| waiter.granted);
            if !this.queued && has_space && no_ungranted {
                let value = state.inflight.remove(&id).expect("inflight send");
                state.buf.push_back(value);
                this.id = None;
                let waker = state.recv_waker.clone();
                drop(state);
                wake_opt(waker);
                return Poll::Ready(Ok(()));
            }
            if !this.queued {
                state.send_waiters.push_back(super::SendWaiter {
                    id,
                    waker: cx.waker().clone(),
                    granted: false,
                });
                this.queued = true;
            } else if let Some(waiter) =
                state.send_waiters.iter_mut().find(|waiter| waiter.id == id)
            {
                waiter.waker = cx.waker().clone();
            }
            let wakers = grant_senders(&mut state);
            let granted = state
                .send_waiters
                .iter()
                .any(|waiter| waiter.id == id && waiter.granted);
            if granted {
                let (recv_waker, more) = commit_granted(&mut state, id);
                this.id = None;
                this.queued = false;
                drop(state);
                wake_opt(recv_waker);
                wake_all(wakers);
                wake_all(more);
                return Poll::Ready(Ok(()));
            }
            drop(state);
            wake_all(wakers);
            Poll::Pending
        }
    }

    impl<T> Drop for SendFuture<'_, T> {
        fn drop(&mut self) {
            let Some(id) = self.id.take() else {
                return;
            };
            let mut state = lock_std(&self.tx.shared.state);
            if self.queued {
                release_send_waiter(&mut state, id);
            }
            state.inflight.remove(&id);
            let wakers = grant_senders(&mut state);
            drop(state);
            wake_all(wakers);
        }
    }

    impl<T> Future for RecvFuture<'_, T> {
        type Output = Option<T>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
            let this = self.get_mut();
            poll_recv(&this.rx.shared, &mut this.parked, cx)
        }
    }

    impl<T> Drop for RecvFuture<'_, T> {
        fn drop(&mut self) {
            if self.parked {
                lock_std(&self.rx.shared.state).recv_waker = None;
            }
        }
    }
}

// --- oneshot ---------------------------------------------------------------

pub mod oneshot {
    use std::{
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex as StdMutex},
        task::{Context, Poll, Waker},
    };

    use super::{lock_std, wake_opt};

    struct State<T> {
        value: Option<T>,
        sender_alive: bool,
        receiver_alive: bool,
        waker: Option<Waker>,
    }

    pub struct Sender<T> {
        shared: Arc<StdMutex<State<T>>>,
    }

    pub struct Receiver<T> {
        shared: Arc<StdMutex<State<T>>>,
    }

    pub mod error {
        use std::fmt;

        pub struct SendError<T>(pub T);

        impl<T> SendError<T> {
            pub fn into_inner(self) -> T {
                self.0
            }
        }

        impl<T> fmt::Debug for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("SendError(..)")
            }
        }

        impl<T> fmt::Display for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("oneshot receiver dropped")
            }
        }

        impl<T> std::error::Error for SendError<T> {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct RecvError;

        impl fmt::Display for RecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("oneshot sender dropped")
            }
        }

        impl std::error::Error for RecvError {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TryRecvError {
            Empty,
            Closed,
        }

        impl fmt::Display for TryRecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    Self::Empty => "oneshot empty",
                    Self::Closed => "oneshot sender dropped",
                })
            }
        }

        impl std::error::Error for TryRecvError {}
    }

    pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
        let shared = Arc::new(StdMutex::new(State {
            value: None,
            sender_alive: true,
            receiver_alive: true,
            waker: None,
        }));
        (
            Sender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared },
        )
    }

    impl<T> Sender<T> {
        pub fn send(self, value: T) -> Result<(), error::SendError<T>> {
            let mut state = lock_std(&self.shared);
            if !state.receiver_alive {
                return Err(error::SendError(value));
            }
            state.value = Some(value);
            state.sender_alive = false;
            let waker = state.waker.take();
            drop(state);
            wake_opt(waker);
            Ok(())
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            if state.sender_alive {
                state.sender_alive = false;
                let waker = state.waker.take();
                drop(state);
                wake_opt(waker);
            }
        }
    }

    impl<T> Receiver<T> {
        pub fn try_recv(&self) -> Result<T, error::TryRecvError> {
            let mut state = lock_std(&self.shared);
            if let Some(value) = state.value.take() {
                return Ok(value);
            }
            if state.sender_alive {
                Err(error::TryRecvError::Empty)
            } else {
                Err(error::TryRecvError::Closed)
            }
        }

        pub async fn recv(self) -> Result<T, error::RecvError> {
            self.await
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            state.receiver_alive = false;
            state.value.take();
        }
    }

    impl<T> Future for Receiver<T> {
        type Output = Result<T, error::RecvError>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let mut state = lock_std(&self.shared);
            if let Some(value) = state.value.take() {
                return Poll::Ready(Ok(value));
            }
            if !state.sender_alive {
                return Poll::Ready(Err(error::RecvError));
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

// --- watch -----------------------------------------------------------------

pub mod watch {
    use std::{
        collections::BTreeMap,
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex as StdMutex},
        task::{Context, Poll, Waker},
    };

    use super::{lock_std, wake_all};

    struct State<T> {
        value: T,
        version: u64,
        sender_alive: bool,
        next_id: u64,
        seen: BTreeMap<u64, u64>,
        waiters: BTreeMap<u64, Waker>,
    }

    pub struct Sender<T> {
        shared: Arc<StdMutex<State<T>>>,
    }

    pub struct Receiver<T> {
        shared: Arc<StdMutex<State<T>>>,
        id: u64,
    }

    pub struct Ref<'a, T> {
        guard: std::sync::MutexGuard<'a, State<T>>,
    }

    pub struct Changed<'a, T> {
        rx: &'a mut Receiver<T>,
        parked: bool,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Version(pub u64);

    pub mod error {
        use std::fmt;

        pub struct SendError<T>(pub T);

        impl<T> SendError<T> {
            pub fn into_inner(self) -> T {
                self.0
            }
        }

        impl<T> fmt::Debug for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("SendError(..)")
            }
        }

        impl<T> fmt::Display for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("watch channel closed")
            }
        }

        impl<T> std::error::Error for SendError<T> {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct RecvError;

        impl fmt::Display for RecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("watch channel closed")
            }
        }

        impl std::error::Error for RecvError {}
    }

    pub fn channel<T>(init: T) -> (Sender<T>, Receiver<T>) {
        let shared = Arc::new(StdMutex::new(State {
            value: init,
            version: 0,
            sender_alive: true,
            next_id: 1,
            seen: BTreeMap::from([(0, 0)]),
            waiters: BTreeMap::new(),
        }));
        (
            Sender {
                shared: Arc::clone(&shared),
            },
            Receiver { shared, id: 0 },
        )
    }

    impl<T> std::ops::Deref for Ref<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.guard.value
        }
    }

    impl<T> Sender<T> {
        pub fn send(&self, value: T) -> Result<(), error::SendError<T>> {
            let mut state = lock_std(&self.shared);
            if state.seen.is_empty() {
                return Err(error::SendError(value));
            }
            state.value = value;
            state.version = state.version.wrapping_add(1);
            let wakers: Vec<Waker> = state.waiters.values().cloned().collect();
            drop(state);
            wake_all(wakers);
            Ok(())
        }

        pub fn borrow(&self) -> Ref<'_, T> {
            Ref {
                guard: lock_std(&self.shared),
            }
        }

        pub fn version(&self) -> Version {
            Version(lock_std(&self.shared).version)
        }

        pub fn subscribe(&self) -> Receiver<T> {
            let mut state = lock_std(&self.shared);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let seen = state.version;
            state.seen.insert(id, seen);
            Receiver {
                shared: Arc::clone(&self.shared),
                id,
            }
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            state.sender_alive = false;
            let wakers: Vec<Waker> = state.waiters.values().cloned().collect();
            drop(state);
            wake_all(wakers);
        }
    }

    impl<T> Clone for Receiver<T> {
        fn clone(&self) -> Self {
            let mut state = lock_std(&self.shared);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let seen = state.seen.get(&self.id).copied().unwrap_or(state.version);
            state.seen.insert(id, seen);
            Self {
                shared: Arc::clone(&self.shared),
                id,
            }
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            state.seen.remove(&self.id);
            state.waiters.remove(&self.id);
        }
    }

    impl<T> Receiver<T> {
        pub fn borrow(&self) -> Ref<'_, T> {
            Ref {
                guard: lock_std(&self.shared),
            }
        }

        pub fn borrow_and_update(&mut self) -> Ref<'_, T> {
            let mut guard = lock_std(&self.shared);
            let version = guard.version;
            if let Some(seen) = guard.seen.get_mut(&self.id) {
                *seen = version;
            }
            Ref { guard }
        }

        pub fn changed(&mut self) -> Changed<'_, T> {
            Changed {
                rx: self,
                parked: false,
            }
        }
    }

    impl<T> Future for Changed<'_, T> {
        type Output = Result<(), error::RecvError>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let mut state = lock_std(&this.rx.shared);
            let version = state.version;
            let seen = state.seen.get(&this.rx.id).copied().unwrap_or(version);
            if seen != version {
                if let Some(slot) = state.seen.get_mut(&this.rx.id) {
                    *slot = version;
                }
                state.waiters.remove(&this.rx.id);
                this.parked = false;
                return Poll::Ready(Ok(()));
            }
            if !state.sender_alive {
                state.waiters.remove(&this.rx.id);
                this.parked = false;
                return Poll::Ready(Err(error::RecvError));
            }
            state.waiters.insert(this.rx.id, cx.waker().clone());
            this.parked = true;
            Poll::Pending
        }
    }

    impl<T> Drop for Changed<'_, T> {
        fn drop(&mut self) {
            if self.parked {
                lock_std(&self.rx.shared).waiters.remove(&self.rx.id);
            }
        }
    }
}

// --- broadcast -------------------------------------------------------------

pub mod broadcast {
    use std::{
        collections::{BTreeMap, VecDeque},
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex as StdMutex},
        task::{Context, Poll, Waker},
    };

    use super::{lock_std, wake_all};

    pub const MAX_BROADCAST_CAPACITY: usize = 1_048_576;

    struct State<T> {
        capacity: usize,
        queue: VecDeque<(u64, T)>,
        head: u64,
        tail: u64,
        senders: usize,
        receivers: usize,
        next_id: u64,
        waiters: BTreeMap<u64, Waker>,
    }

    pub struct Sender<T> {
        shared: Arc<StdMutex<State<T>>>,
    }

    pub struct Receiver<T> {
        shared: Arc<StdMutex<State<T>>>,
        id: u64,
        next: u64,
    }

    pub struct Recv<'a, T> {
        rx: &'a mut Receiver<T>,
        parked: bool,
    }

    pub mod error {
        use std::fmt;

        pub struct SendError<T>(pub T);

        impl<T> SendError<T> {
            pub fn into_inner(self) -> T {
                self.0
            }
        }

        impl<T> fmt::Debug for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("SendError(..)")
            }
        }

        impl<T> fmt::Display for SendError<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("broadcast channel has no receivers")
            }
        }

        impl<T> std::error::Error for SendError<T> {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum RecvError {
            Closed,
            Lagged(u64),
        }

        impl fmt::Display for RecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Closed => f.write_str("broadcast channel closed"),
                    Self::Lagged(skipped) => write!(f, "broadcast lagged by {skipped}"),
                }
            }
        }

        impl std::error::Error for RecvError {}

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TryRecvError {
            Empty,
            Closed,
            Lagged(u64),
        }

        impl fmt::Display for TryRecvError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::Empty => f.write_str("broadcast empty"),
                    Self::Closed => f.write_str("broadcast channel closed"),
                    Self::Lagged(skipped) => write!(f, "broadcast lagged by {skipped}"),
                }
            }
        }

        impl std::error::Error for TryRecvError {}
    }

    pub fn channel<T: Clone>(capacity: usize) -> (Sender<T>, Receiver<T>) {
        if capacity == 0 || capacity > MAX_BROADCAST_CAPACITY {
            panic!("broadcast::channel capacity must be 1..=MAX_BROADCAST_CAPACITY");
        }
        let shared = Arc::new(StdMutex::new(State {
            capacity,
            queue: VecDeque::new(),
            head: 0,
            tail: 0,
            senders: 1,
            receivers: 0,
            next_id: 0,
            waiters: BTreeMap::new(),
        }));
        let tx = Sender {
            shared: Arc::clone(&shared),
        };
        let rx = tx.subscribe();
        (tx, rx)
    }

    fn subscribe_with<T>(shared: &Arc<StdMutex<State<T>>>) -> Receiver<T> {
        let mut state = lock_std(shared);
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.receivers += 1;
        let next = state.tail;
        Receiver {
            shared: Arc::clone(shared),
            id,
            next,
        }
    }

    impl<T> Sender<T> {
        pub fn send(&self, value: T) -> Result<usize, error::SendError<T>> {
            let mut state = lock_std(&self.shared);
            if state.receivers == 0 {
                return Err(error::SendError(value));
            }
            let seq = state.tail;
            state.tail = state.tail.wrapping_add(1);
            state.queue.push_back((seq, value));
            while state.queue.len() > state.capacity {
                state.queue.pop_front();
            }
            state.head = state
                .queue
                .front()
                .map(|(seq, _)| *seq)
                .unwrap_or(state.tail);
            let observers = state.receivers;
            let wakers: Vec<Waker> = state.waiters.values().cloned().collect();
            drop(state);
            wake_all(wakers);
            Ok(observers)
        }

        pub fn subscribe(&self) -> Receiver<T> {
            subscribe_with(&self.shared)
        }
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            lock_std(&self.shared).senders += 1;
            Self {
                shared: Arc::clone(&self.shared),
            }
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            state.senders = state.senders.saturating_sub(1);
            let wakers = if state.senders == 0 {
                state.waiters.values().cloned().collect()
            } else {
                Vec::new()
            };
            drop(state);
            wake_all(wakers);
        }
    }

    impl<T> Clone for Receiver<T> {
        fn clone(&self) -> Self {
            subscribe_with(&self.shared)
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut state = lock_std(&self.shared);
            state.receivers = state.receivers.saturating_sub(1);
            state.waiters.remove(&self.id);
        }
    }

    fn take_now<T: Clone>(next: &mut u64, state: &State<T>) -> Result<Option<T>, u64> {
        if *next < state.head {
            let skipped = state.head - *next;
            *next = state.head;
            return Err(skipped);
        }
        if *next < state.tail {
            let idx = (*next - state.head) as usize;
            let value = state.queue[idx].1.clone();
            *next += 1;
            return Ok(Some(value));
        }
        Ok(None)
    }

    impl<T: Clone> Receiver<T> {
        pub fn recv(&mut self) -> Recv<'_, T> {
            Recv {
                rx: self,
                parked: false,
            }
        }

        pub fn try_recv(&mut self) -> Result<T, error::TryRecvError> {
            let state = lock_std(&self.shared);
            match take_now(&mut self.next, &state) {
                Err(skipped) => Err(error::TryRecvError::Lagged(skipped)),
                Ok(Some(value)) => Ok(value),
                Ok(None) if state.senders == 0 => Err(error::TryRecvError::Closed),
                Ok(None) => Err(error::TryRecvError::Empty),
            }
        }
    }

    impl<T: Clone> Future for Recv<'_, T> {
        type Output = Result<T, error::RecvError>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let mut state = lock_std(&this.rx.shared);
            match take_now(&mut this.rx.next, &state) {
                Err(skipped) => {
                    state.waiters.remove(&this.rx.id);
                    this.parked = false;
                    Poll::Ready(Err(error::RecvError::Lagged(skipped)))
                }
                Ok(Some(value)) => {
                    state.waiters.remove(&this.rx.id);
                    this.parked = false;
                    Poll::Ready(Ok(value))
                }
                Ok(None) if state.senders == 0 => {
                    state.waiters.remove(&this.rx.id);
                    this.parked = false;
                    Poll::Ready(Err(error::RecvError::Closed))
                }
                Ok(None) => {
                    state.waiters.insert(this.rx.id, cx.waker().clone());
                    this.parked = true;
                    Poll::Pending
                }
            }
        }
    }

    impl<T> Drop for Recv<'_, T> {
        fn drop(&mut self) {
            if self.parked {
                lock_std(&self.rx.shared).waiters.remove(&self.rx.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::{Pin, pin},
        sync::{Arc, Mutex as StdMutex},
        task::{Context, Poll, Wake, Waker},
    };

    use super::{
        broadcast::error::{RecvError as BRecvError, TryRecvError as BTryRecvError},
        mpsc::error::{TryRecvError, TrySendError},
        oneshot::error::{RecvError as OneRecvError, TryRecvError as OneTryRecvError},
        watch::error::RecvError as WatchRecvError,
        *,
    };

    struct Flag {
        hit: StdMutex<bool>,
    }

    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            *self.hit.lock().unwrap() = true;
        }
    }

    fn flag() -> Arc<Flag> {
        Arc::new(Flag {
            hit: StdMutex::new(false),
        })
    }

    fn woken(flag: &Arc<Flag>) -> bool {
        *flag.hit.lock().unwrap()
    }

    fn poll<F: Future>(fut: Pin<&mut F>, flag: &Arc<Flag>) -> Poll<F::Output> {
        *flag.hit.lock().unwrap() = false;
        let waker = Waker::from(Arc::clone(flag));
        let mut cx = Context::from_waker(&waker);
        fut.poll(&mut cx)
    }

    #[test]
    fn mutex_fifo_five_waiters() {
        let mutex = Mutex::new(Vec::new());
        let hold = mutex.try_lock().unwrap();
        let slots: Vec<_> = (0..5).map(|_| flag()).collect();
        let mut futs: Vec<_> = (0..5).map(|_| Box::pin(mutex.lock())).collect();
        for (fut, slot) in futs.iter_mut().zip(&slots) {
            assert!(poll(fut.as_mut(), slot).is_pending());
        }
        drop(hold);
        for i in 0..5 {
            assert!(woken(&slots[i]), "waiter {i} was not granted");
            for (later, slot) in slots.iter().enumerate().skip(i + 1) {
                assert!(!woken(slot), "waiter {later} barged ahead of {i}");
            }
            let mut guard = match poll(futs[i].as_mut(), &slots[i]) {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("waiter {i} still pending"),
            };
            guard.push(i);
            drop(guard);
        }
        drop(futs);
        assert_eq!(mutex.into_inner(), vec![0, 1, 2, 3, 4]);

        let mut owned = Mutex::new(9u8);
        *owned.get_mut() = 4;
        assert_eq!(owned.into_inner(), 4);
        let shared = Arc::new(SimMutex::new(7u32));
        let guard = shared.try_lock_owned().unwrap();
        assert_eq!(*guard, 7);
    }

    #[test]
    fn mutex_baton_pass_on_dropped_granted_future() {
        let mutex = Mutex::new(1u32);
        let hold = mutex.try_lock().unwrap();
        let first = flag();
        let second = flag();
        let mut lead = Box::pin(mutex.lock());
        let mut follow = std::pin::pin!(mutex.lock());
        assert!(poll(lead.as_mut(), &first).is_pending());
        assert!(poll(follow.as_mut(), &second).is_pending());
        drop(hold);
        assert!(woken(&first));
        assert!(!woken(&second));
        drop(lead);
        assert!(woken(&second));
        match poll(follow.as_mut(), &second) {
            Poll::Ready(guard) => assert_eq!(*guard, 1),
            Poll::Pending => panic!("baton did not reach the next waiter"),
        }
        assert_eq!(*mutex.try_lock().unwrap(), 1);
    }

    #[test]
    fn mutex_drop_ungranted_waiter_preserves_fifo() {
        let mutex = Mutex::new(1u32);
        let hold = mutex.try_lock().unwrap();
        let first = flag();
        let second = flag();
        let mut lead = std::pin::pin!(mutex.lock());
        let mut trailing = Box::pin(mutex.lock());
        assert!(poll(lead.as_mut(), &first).is_pending());
        assert!(poll(trailing.as_mut(), &second).is_pending());
        drop(trailing);
        drop(hold);
        assert!(woken(&first));
        assert!(!woken(&second));
        match poll(lead.as_mut(), &first) {
            Poll::Ready(guard) => assert_eq!(*guard, 1),
            Poll::Pending => panic!("fifo head lost the lock"),
        };
    }

    #[test]
    fn rwlock_writer_preferring_and_contiguous_readers() {
        let lock = RwLock::new(5u32);
        let held = lock.try_read().unwrap();
        let writer_flag = flag();
        let reader_flag = flag();
        let mut writer = std::pin::pin!(lock.write());
        let mut reader = std::pin::pin!(lock.read());
        assert!(poll(writer.as_mut(), &writer_flag).is_pending());
        assert!(poll(reader.as_mut(), &reader_flag).is_pending());
        drop(held);
        assert!(woken(&writer_flag));
        assert!(!woken(&reader_flag));
        let write_guard = match poll(writer.as_mut(), &writer_flag) {
            Poll::Ready(guard) => guard,
            Poll::Pending => panic!("writer was not granted"),
        };
        assert!(poll(reader.as_mut(), &reader_flag).is_pending());
        drop(write_guard);
        assert!(woken(&reader_flag));
        match poll(reader.as_mut(), &reader_flag) {
            Poll::Ready(guard) => assert_eq!(*guard, 5),
            Poll::Pending => panic!("reader waited behind a finished writer"),
        }

        let lock = RwLock::new(1u32);
        let held = lock.try_write().unwrap();
        let slots: Vec<_> = (0..3).map(|_| flag()).collect();
        let mut readers: Vec<_> = (0..3).map(|_| Box::pin(lock.read())).collect();
        for (reader, slot) in readers.iter_mut().zip(&slots) {
            assert!(poll(reader.as_mut(), slot).is_pending());
        }
        let writer_flag = flag();
        let mut writer = Box::pin(lock.write());
        assert!(poll(writer.as_mut(), &writer_flag).is_pending());
        drop(held);
        for slot in &slots {
            assert!(woken(slot));
        }
        assert!(!woken(&writer_flag));
        let guards: Vec<_> = readers
            .iter_mut()
            .zip(&slots)
            .map(|(reader, slot)| match poll(reader.as_mut(), slot) {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("contiguous reader was not granted"),
            })
            .collect();
        assert!(poll(writer.as_mut(), &writer_flag).is_pending());
        drop(guards);
        assert!(woken(&writer_flag));
        match poll(writer.as_mut(), &writer_flag) {
            Poll::Ready(mut guard) => *guard = 9,
            Poll::Pending => panic!("writer was not granted after readers"),
        }
        drop(readers);
        drop(writer);
        assert_eq!(lock.into_inner(), 9);
    }

    #[test]
    fn rwlock_baton_pass_on_dropped_granted_read() {
        let lock = RwLock::new(5u32);
        let held = lock.try_write().unwrap();
        let reader_flag = flag();
        let writer_flag = flag();
        let mut reader = Box::pin(lock.read());
        let mut writer = std::pin::pin!(lock.write());
        assert!(poll(reader.as_mut(), &reader_flag).is_pending());
        assert!(poll(writer.as_mut(), &writer_flag).is_pending());
        drop(held);
        assert!(woken(&reader_flag));
        assert!(!woken(&writer_flag));
        drop(reader);
        assert!(woken(&writer_flag));
        match poll(writer.as_mut(), &writer_flag) {
            Poll::Ready(guard) => assert_eq!(*guard, 5),
            Poll::Pending => panic!("rwlock baton did not reach the writer"),
        };
    }

    #[test]
    fn semaphore_fifo_five_and_baton() {
        let sem = Semaphore::new(1);
        let permit = sem.try_acquire().unwrap();
        assert_eq!(sem.available_permits(), 0);
        permit.forget();
        assert_eq!(sem.available_permits(), 0);

        let sem = Semaphore::new(0);
        let slots: Vec<_> = (0..5).map(|_| flag()).collect();
        let mut futs: Vec<_> = (0..5).map(|_| Box::pin(sem.acquire())).collect();
        for (fut, slot) in futs.iter_mut().zip(&slots) {
            assert!(poll(fut.as_mut(), slot).is_pending());
        }
        sem.add_permits(1);
        assert!(woken(&slots[0]));
        for slot in &slots[1..] {
            assert!(!woken(slot));
        }
        drop(futs.remove(0));
        assert!(woken(&slots[1]));
        for i in 1..5 {
            assert!(woken(&slots[i]), "semaphore waiter {i}");
            let permit = match poll(futs[i - 1].as_mut(), &slots[i]) {
                Poll::Ready(Ok(permit)) => permit,
                Poll::Ready(Err(_)) => panic!("semaphore waiter {i} failed"),
                Poll::Pending => panic!("semaphore waiter {i} still pending"),
            };
            if i + 1 < 5 {
                assert!(!woken(&slots[i + 1]));
            }
            drop(permit);
        }
        assert_eq!(sem.available_permits(), 1);
    }

    #[test]
    fn semaphore_close_and_max_permits() {
        let sem = Semaphore::new(0);
        let slot = flag();
        let mut waiting = std::pin::pin!(sem.acquire());
        assert!(poll(waiting.as_mut(), &slot).is_pending());
        sem.close();
        assert!(woken(&slot));
        match poll(waiting.as_mut(), &slot) {
            Poll::Ready(Err(AcquireError)) => {}
            Poll::Ready(Ok(_)) => panic!("close granted a permit"),
            Poll::Pending => panic!("close left the waiter pending"),
        }
        assert!(matches!(sem.try_acquire(), Err(TryAcquireError::Closed)));
        assert!(sem.is_closed());
    }

    #[test]
    #[should_panic(expected = "semaphore permits exceed MAX_PERMITS")]
    fn semaphore_add_permits_panics_over_max() {
        let sem = Semaphore::new(Semaphore::MAX_PERMITS);
        sem.add_permits(1);
    }

    #[test]
    fn notify_permit_waiters_and_baton() {
        let notify = Notify::new();
        notify.notify_one();
        notify.notify_one();
        let slot = flag();
        let mut first = std::pin::pin!(notify.notified());
        assert!(poll(first.as_mut(), &slot).is_ready());
        let mut second = std::pin::pin!(notify.notified());
        assert!(poll(second.as_mut(), &slot).is_pending());

        let notify = Notify::new();
        let first_flag = flag();
        let second_flag = flag();
        let mut first = Box::pin(notify.notified());
        let mut second = std::pin::pin!(notify.notified());
        assert!(poll(first.as_mut(), &first_flag).is_pending());
        assert!(poll(second.as_mut(), &second_flag).is_pending());
        notify.notify_one();
        assert!(woken(&first_flag));
        assert!(!woken(&second_flag));
        drop(first);
        assert!(woken(&second_flag));
        assert!(poll(second.as_mut(), &second_flag).is_ready());

        let notify = Notify::new();
        let first_flag = flag();
        let second_flag = flag();
        let mut first = std::pin::pin!(notify.notified());
        let mut second = std::pin::pin!(notify.notified());
        assert!(poll(first.as_mut(), &first_flag).is_pending());
        assert!(poll(second.as_mut(), &second_flag).is_pending());
        notify.notify_waiters();
        assert!(poll(first.as_mut(), &first_flag).is_ready());
        assert!(poll(second.as_mut(), &second_flag).is_ready());
        let mut third = std::pin::pin!(notify.notified());
        assert!(poll(third.as_mut(), &flag()).is_pending());
    }

    #[test]
    fn barrier_leader_and_drop_decrements() {
        let barrier = Barrier::new(0);
        let mut solo = std::pin::pin!(barrier.wait());
        match poll(solo.as_mut(), &flag()) {
            Poll::Ready(result) => assert!(result.is_leader()),
            Poll::Pending => panic!("barrier of 1 did not release"),
        }

        let barrier = Barrier::new(3);
        let slots: Vec<_> = (0..3).map(|_| flag()).collect();
        let mut waits: Vec<_> = (0..3).map(|_| Box::pin(barrier.wait())).collect();
        assert!(poll(waits[0].as_mut(), &slots[0]).is_pending());
        assert!(poll(waits[1].as_mut(), &slots[1]).is_pending());
        match poll(waits[2].as_mut(), &slots[2]) {
            Poll::Ready(result) => assert!(result.is_leader()),
            Poll::Pending => panic!("third arrival was not the leader"),
        }
        for wait in &mut waits[..2] {
            match poll(wait.as_mut(), &flag()) {
                Poll::Ready(result) => assert!(!result.is_leader()),
                Poll::Pending => panic!("released waiter stayed pending"),
            }
        }

        let barrier = Barrier::new(2);
        let mut early = Box::pin(barrier.wait());
        assert!(poll(early.as_mut(), &flag()).is_pending());
        drop(early);
        let follower_flag = flag();
        let mut follower = std::pin::pin!(barrier.wait());
        let mut leader = std::pin::pin!(barrier.wait());
        assert!(poll(follower.as_mut(), &follower_flag).is_pending());
        match poll(leader.as_mut(), &flag()) {
            Poll::Ready(result) => assert!(result.is_leader()),
            Poll::Pending => panic!("replacement arrival did not lead"),
        }
        match poll(follower.as_mut(), &follower_flag) {
            Poll::Ready(result) => assert!(!result.is_leader()),
            Poll::Pending => panic!("survivor was not released"),
        }
    }

    #[test]
    fn mpsc_bounded_caps_and_send_baton() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(1u32).unwrap();
        assert!(matches!(tx.try_send(2), Err(TrySendError::Full(2))));
        let first = flag();
        let second = flag();
        let mut lead = Box::pin(tx.send(10));
        let mut follow = std::pin::pin!(tx.send(11));
        assert!(poll(lead.as_mut(), &first).is_pending());
        assert!(poll(follow.as_mut(), &second).is_pending());
        assert_eq!(rx.try_recv().unwrap(), 1);
        assert!(woken(&first));
        assert!(!woken(&second));
        drop(lead);
        assert!(woken(&second));
        match poll(follow.as_mut(), &second) {
            Poll::Ready(Ok(())) => {}
            other => panic!("send baton failed: {other:?}"),
        }
        assert_eq!(rx.try_recv().unwrap(), 11);
        rx.close();
        assert!(matches!(tx.try_send(3), Err(TrySendError::Closed(3))));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));

        let (tx, mut rx) = mpsc::channel(4);
        tx.try_send(1u8).unwrap();
        tx.try_send(2).unwrap();
        tx.try_send(3).unwrap();
        assert_eq!(rx.try_recv().unwrap(), 1);
        assert_eq!(rx.try_recv().unwrap(), 2);
        assert_eq!(rx.try_recv().unwrap(), 3);
        drop(tx);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    }

    #[test]
    #[should_panic(expected = "mpsc::channel buffer must be >= 1")]
    fn mpsc_buffer_zero_panics() {
        let _ = mpsc::channel::<u8>(0);
    }

    #[test]
    fn mpsc_unbounded_cap() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for _ in 0..mpsc::MAX_UNBOUNDED_MPSC_MESSAGES {
            tx.send(()).unwrap();
        }
        assert!(tx.send(()).is_err());
        assert_eq!(rx.try_recv().unwrap(), ());
        drop(rx);
        assert!(tx.send(()).is_err());
    }

    #[test]
    fn oneshot_send_recv_and_drop() {
        let (tx, rx) = oneshot::channel();
        assert!(matches!(rx.try_recv(), Err(OneTryRecvError::Empty)));
        tx.send(9u32).unwrap();
        assert_eq!(rx.try_recv().unwrap(), 9);

        let (tx, mut rx) = oneshot::channel::<u32>();
        drop(tx);
        match poll(Pin::new(&mut rx), &flag()) {
            Poll::Ready(Err(OneRecvError)) => {}
            other => panic!("dropped sender was not observed: {other:?}"),
        }

        let (tx, rx) = oneshot::channel::<u32>();
        drop(rx);
        assert!(tx.send(1).is_err());
    }

    #[test]
    fn watch_changed_borrow_and_closed() {
        let (tx, mut rx) = watch::channel(1u32);
        assert_eq!(tx.version(), watch::Version(0));
        assert_eq!(*rx.borrow(), 1);
        let slot = flag();
        let mut changed = Box::pin(rx.changed());
        assert!(poll(changed.as_mut(), &slot).is_pending());
        tx.send(2).unwrap();
        assert_eq!(tx.version(), watch::Version(1));
        assert!(woken(&slot));
        match poll(changed.as_mut(), &slot) {
            Poll::Ready(Ok(())) => {}
            other => panic!("watch change was missed: {other:?}"),
        };
        drop(changed);
        assert_eq!(*rx.borrow_and_update(), 2);
        let mut subscribed = tx.subscribe();
        assert_eq!(*subscribed.borrow(), 2);
        let sub_flag = flag();
        let mut sub_changed = Box::pin(subscribed.changed());
        assert!(poll(sub_changed.as_mut(), &sub_flag).is_pending());
        drop(rx);
        drop(sub_changed);
        drop(subscribed);
        assert!(tx.send(3).is_err());

        let (tx, mut rx) = watch::channel(0u8);
        tx.send(5).unwrap();
        drop(tx);
        let mut changed = Box::pin(rx.changed());
        match poll(changed.as_mut(), &flag()) {
            Poll::Ready(Ok(())) => {}
            other => panic!("unseen watch value was dropped: {other:?}"),
        }
        drop(changed);
        assert_eq!(*rx.borrow(), 5);
        {
            let mut again = std::pin::pin!(rx.changed());
            match poll(again.as_mut(), &flag()) {
                Poll::Ready(Err(WatchRecvError)) => {}
                other => panic!("closed watch did not error: {other:?}"),
            };
        }
    }

    #[test]
    fn broadcast_lagged_and_zero_receivers() {
        let (tx, mut rx) = broadcast::channel(2);
        tx.send(1u32).unwrap();
        tx.send(2).unwrap();
        tx.send(3).unwrap();
        assert!(matches!(rx.try_recv(), Err(BTryRecvError::Lagged(1))));
        assert_eq!(rx.try_recv().unwrap(), 2);
        assert_eq!(rx.try_recv().unwrap(), 3);
        assert!(matches!(rx.try_recv(), Err(BTryRecvError::Empty)));
        let slot = flag();
        let mut waiting = Box::pin(rx.recv());
        assert!(poll(waiting.as_mut(), &slot).is_pending());
        tx.send(4).unwrap();
        match poll(waiting.as_mut(), &slot) {
            Poll::Ready(Ok(4)) => {}
            other => panic!("broadcast recv missed 4: {other:?}"),
        }
        drop(waiting);
        drop(rx);
        assert!(tx.send(5).is_err());

        let (tx, mut rx) = broadcast::channel::<u8>(1);
        drop(tx);
        assert!(matches!(rx.try_recv(), Err(BTryRecvError::Closed)));
        {
            let mut waiting = pin!(rx.recv());
            match poll(waiting.as_mut(), &flag()) {
                Poll::Ready(Err(BRecvError::Closed)) => {}
                other => panic!("broadcast was not closed: {other:?}"),
            };
        }
    }

    #[test]
    #[should_panic(expected = "broadcast::channel capacity must be 1..=MAX_BROADCAST_CAPACITY")]
    fn broadcast_capacity_zero_panics() {
        let _ = broadcast::channel::<u8>(0);
    }

    #[test]
    #[should_panic(expected = "broadcast::channel capacity must be 1..=MAX_BROADCAST_CAPACITY")]
    fn broadcast_capacity_too_big_panics() {
        let _ = broadcast::channel::<u8>(broadcast::MAX_BROADCAST_CAPACITY + 1);
    }

    #[test]
    fn cancellation_token_cascade_isolation_cleanup() {
        let parent = CancellationToken::new();
        assert!(parent.error().is_ok());
        let child = parent.child_token();
        let grand = child.child_token();
        let sibling = parent.child_token();
        child.cancel();
        assert!(child.is_cancelled());
        assert!(grand.is_cancelled());
        assert!(grand.error().is_err());
        assert!(!parent.is_cancelled());
        assert!(!sibling.is_cancelled());

        let parent = CancellationToken::new();
        let child = parent.child_token();
        let slot = flag();
        let mut waiting = std::pin::pin!(child.cancelled());
        assert!(poll(waiting.as_mut(), &slot).is_pending());
        parent.cancel();
        assert!(parent.is_cancelled());
        assert!(child.is_cancelled());
        assert!(woken(&slot));
        assert!(poll(waiting.as_mut(), &slot).is_ready());
        assert!(parent.child_token().is_cancelled());

        let parent = CancellationToken::new();
        {
            let child = parent.child_token();
            let mut waiting = Box::pin(child.cancelled());
            assert!(poll(waiting.as_mut(), &flag()).is_pending());
            drop(waiting);
            drop(child);
        }
        parent.cancel();
        assert!(parent.is_cancelled());
    }
}
