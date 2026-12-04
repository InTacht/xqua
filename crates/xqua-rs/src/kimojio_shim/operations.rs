use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use super::{
    errno::SimErrno,
    stream::{OwnedSimFd, ShardJoinHandle},
};
use crate::{
    executor::{
        SignalPoll, SimHandle, current_task_generation, current_task_identity, note_ring_io_poll,
        set_current_task_identity,
    },
    fs::{MAX_EPHEMERAL_FILE_BYTES, SimFileMeta, VirtualFs},
    net::{SimTcpListener, SimTcpStream, SimUdpSocket, SimUnixListener, SimUnixStream},
    node::{NodeState, ShardId, SimSignal},
    plugin::current_shard_id,
    shard_state::{FdBody, FdClass, FdEntry},
};

struct Active {
    handle: SimHandle,
    shard: ShardId,
    generation: u64,
}

fn active_ctx() -> Result<Active, SimErrno> {
    let handle = SimHandle::try_current().map_err(|_| SimErrno::ENOTCONN)?;
    let shard = current_shard_id().ok_or(SimErrno::ENOTCONN)?;
    let generation = current_task_generation().ok_or(SimErrno::ENOTCONN)?;
    Ok(Active {
        handle,
        shard,
        generation,
    })
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

pub type BoxedOpFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SimErrno>> + 'a>>;

pub struct RingOpFuture<'a, T> {
    phase: u8,
    shard: Option<(ShardId, u64)>,
    inner: Option<BoxedOpFuture<'a, T>>,
}

impl<'a, T> RingOpFuture<'a, T> {
    fn new(inner: impl Future<Output = Result<T, SimErrno>> + 'a) -> Self {
        Self {
            phase: 0,
            shard: None,
            inner: Some(Box::pin(inner)),
        }
    }
}

impl<T> Future for RingOpFuture<'_, T> {
    type Output = Result<T, SimErrno>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        note_ring_io_poll();
        let this = self.get_mut();
        if this.phase == 2 {
            return Poll::Pending;
        }
        let active = match active_ctx() {
            Ok(active) => active,
            Err(err) => {
                this.phase = 2;
                this.inner.take();
                return Poll::Ready(Err(err));
            }
        };
        if this.phase == 0 {
            this.phase = 1;
            this.shard = Some((active.shard.clone(), active.generation));
            let _ = active
                .handle
                .with_shard_mut(&active.shard, active.generation, |state| {
                    state.enter_inflight();
                });
        }
        let fault = active
            .handle
            .with_shard_mut(&active.shard, active.generation, |state| {
                state.consume_fault_poll()
            });
        if let Some(Some(errno)) = fault {
            this.phase = 2;
            this.inner.take();
            return Poll::Ready(Err(SimErrno(errno)));
        }
        let polled = this.inner.as_mut().expect("ring inner").as_mut().poll(cx);
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.phase = 2;
                let _ = active
                    .handle
                    .with_shard_mut(&active.shard, active.generation, |state| {
                        state.complete_io()
                    });
                Poll::Ready(result)
            }
        }
    }
}

impl<T> Drop for RingOpFuture<'_, T> {
    fn drop(&mut self) {
        if self.phase != 1 {
            return;
        }
        self.phase = 2;
        let Some((shard, generation)) = self.shard.clone() else {
            return;
        };
        let Ok(handle) = SimHandle::try_current() else {
            return;
        };
        let strict = handle
            .with_shard_mut(&shard, generation, |state| state.drop_inflight())
            .unwrap_or(false);
        if strict && !std::thread::panicking() {
            panic!("kimojio_shim: in-flight RingOpFuture dropped outside io_scope");
        }
    }
}

struct ScopeGuard {
    armed: bool,
}

impl ScopeGuard {
    fn enter() -> Self {
        let armed = active_ctx()
            .ok()
            .and_then(|active| {
                active
                    .handle
                    .with_shard_mut(&active.shard, active.generation, |state| {
                        state.enter_scope()
                    })
            })
            .is_some();
        Self { armed }
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(active) = active_ctx() {
            let _ = active
                .handle
                .with_shard_mut(&active.shard, active.generation, |state| {
                    state.leave_scope()
                });
        }
    }
}

pub struct IoScope<T> {
    inner: Option<Pin<Box<dyn Future<Output = T> + 'static>>>,
}

impl<T> Future for IoScope<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = self.get_mut();
        let _guard = ScopeGuard::enter();
        this.inner.as_mut().expect("io_scope").as_mut().poll(cx)
    }
}

impl<T> Drop for IoScope<T> {
    fn drop(&mut self) {
        let _guard = ScopeGuard::enter();
        self.inner.take();
    }
}

pub fn io_scope<F>(fut: F) -> IoScope<F::Output>
where
    F: Future + 'static,
{
    IoScope {
        inner: Some(Box::pin(fut)),
    }
}

struct Timer {
    due_ns: u64,
    id: Option<u64>,
}

impl Future for Timer {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Ok(handle) = SimHandle::try_current() else {
            return Poll::Ready(());
        };
        if let Some(id) = this.id {
            match handle.poll_sleep(id, cx.waker()) {
                crate::executor::SleepPoll::Pending => return Poll::Pending,
                crate::executor::SleepPoll::Fired => {
                    this.id = None;
                    return Poll::Ready(());
                }
                crate::executor::SleepPoll::Gone => return Poll::Pending,
            }
        }
        match handle.arm_sleep_until(this.due_ns, cx.waker().clone()) {
            Some(id) => {
                this.id = Some(id);
                Poll::Pending
            }
            None => Poll::Pending,
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Some(id) = self.id.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_sleep(id);
        }
    }
}

struct SignalWait {
    id: Option<u64>,
}

impl Drop for SignalWait {
    fn drop(&mut self) {
        if let Some(id) = self.id.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_signal(id);
        }
    }
}

fn fence(fd: &OwnedSimFd) -> Result<Active, SimErrno> {
    let active = active_ctx()?;
    if fd.shard() != &active.shard {
        return Err(SimErrno::EBADF);
    }
    let state = active.handle.node_state(&fd.shard().node);
    let live_gen = active.handle.node_generation(&fd.shard().node);
    let dead = matches!(state, Some(NodeState::Killed | NodeState::Exited) | None)
        || live_gen != Some(fd.generation());
    if dead {
        return Err(match fd.class() {
            FdClass::Socket => SimErrno::ECONNRESET,
            FdClass::File | FdClass::Dir => SimErrno::EIO,
        });
    }
    Ok(active)
}

fn alloc_body(active: &Active, body: FdBody) -> Result<OwnedSimFd, SimErrno> {
    let class = body.class();
    let generation = active.generation;
    let shard = active.shard.clone();
    let fd = active
        .handle
        .with_shard_mut(&shard, generation, |state| state.alloc_fd(generation, body))
        .ok_or(SimErrno::ENOTCONN)?
        .map_err(|_| SimErrno::EMFILE)?;
    Ok(OwnedSimFd::from_parts(shard, generation, fd, class))
}

fn with_entry<R>(
    active: &Active,
    fd: u32,
    f: impl FnOnce(&mut FdEntry) -> R,
) -> Result<R, SimErrno> {
    active
        .handle
        .with_shard_mut(&active.shard, active.generation, |state| {
            let entry = state.fd_mut(fd).ok_or(SimErrno::EBADF)?;
            Ok(f(entry))
        })
        .ok_or(SimErrno::ENOTCONN)?
}

pub fn open(
    path: impl Into<String>,
    create: bool,
    truncate: bool,
    readonly: bool,
) -> RingOpFuture<'static, OwnedSimFd> {
    let path = path.into();
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        let fs = active.handle.fs();
        let node = active.shard.node.clone();
        let file = if readonly && !create && !truncate {
            fs.open_read(&node, &path)
        } else {
            fs.open_rw(&node, &path, create, truncate)
        }
        .map_err(SimErrno::from)?;
        let class_body = if file.metadata().map(|meta| meta.is_dir).unwrap_or(false) {
            FdBody::Dir(file)
        } else {
            FdBody::File(file)
        };
        alloc_body(&active, class_body)
    })
}

pub fn read_at<'a>(fd: &'a OwnedSimFd, buf: &'a mut [u8], offset: u64) -> RingOpFuture<'a, usize> {
    RingOpFuture::new(async move {
        let active = fence(fd)?;
        with_entry(&active, fd.raw(), |entry| match &entry.body {
            FdBody::File(file) | FdBody::Dir(file) => {
                file.read_at(buf, offset).map_err(SimErrno::from)
            }
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn write_at<'a>(fd: &'a OwnedSimFd, buf: &'a [u8], offset: u64) -> RingOpFuture<'a, ()> {
    RingOpFuture::new(async move {
        let active = fence(fd)?;
        with_entry(&active, fd.raw(), |entry| match &entry.body {
            FdBody::File(file) | FdBody::Dir(file) => {
                file.write_all_at(buf, offset).map_err(SimErrno::from)
            }
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn fsync(fd: &OwnedSimFd) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::File(file) | FdBody::Dir(file) => file.sync_all().map_err(SimErrno::from),
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn fdatasync(fd: &OwnedSimFd) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::File(file) | FdBody::Dir(file) => file.sync_data().map_err(SimErrno::from),
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn fallocate(fd: &OwnedSimFd, offset: u64, len: u64) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| {
            let file = match &entry.body {
                FdBody::File(file) | FdBody::Dir(file) => file,
                _ => return Err(SimErrno::EINVAL),
            };
            let meta = file.metadata().map_err(SimErrno::from)?;
            if meta.is_dir {
                return Err(SimErrno::EISDIR);
            }
            let end = offset.saturating_add(len);
            if end > MAX_EPHEMERAL_FILE_BYTES {
                return Err(SimErrno::ENOSPC);
            }
            if end > meta.len {
                file.set_len(end).map_err(SimErrno::from)?;
            }
            Ok(())
        })?
    })
}

pub fn fstat(fd: &OwnedSimFd) -> RingOpFuture<'static, SimFileMeta> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::File(file) | FdBody::Dir(file) => file.metadata().map_err(SimErrno::from),
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn stat(path: impl Into<String>) -> RingOpFuture<'static, SimFileMeta> {
    let path = path.into();
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        active
            .handle
            .fs()
            .metadata(&active.shard.node, &path)
            .map_err(SimErrno::from)
    })
}

pub fn mkdir(path: impl Into<String>) -> RingOpFuture<'static, ()> {
    let path = path.into();
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        active
            .handle
            .fs()
            .mkdir(&active.shard.node, &path)
            .map_err(SimErrno::from)
    })
}

pub fn unlink(path: impl Into<String>) -> RingOpFuture<'static, ()> {
    let path = path.into();
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        active
            .handle
            .fs()
            .remove_file(&active.shard.node, &path)
            .map_err(SimErrno::from)
    })
}

pub fn rename(from: impl Into<String>, to: impl Into<String>) -> RingOpFuture<'static, ()> {
    let from = from.into();
    let to = to.into();
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        active
            .handle
            .fs()
            .rename(&active.shard.node, &from, &to)
            .map_err(SimErrno::from)
    })
}

pub fn close(mut fd: OwnedSimFd) -> RingOpFuture<'static, ()> {
    RingOpFuture::new(async move {
        let active = fence(&fd)?;
        let raw = fd.disarm();
        active
            .handle
            .with_shard_mut(&active.shard, active.generation, |state| {
                state.remove_fd(raw).ok_or(SimErrno::EBADF)
            })
            .ok_or(SimErrno::ENOTCONN)??;
        Ok(())
    })
}

pub fn socket_tcp() -> RingOpFuture<'static, OwnedSimFd> {
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        alloc_body(&active, FdBody::TcpUnbound)
    })
}

pub fn socket_udp() -> RingOpFuture<'static, OwnedSimFd> {
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        alloc_body(&active, FdBody::UdpUnbound)
    })
}

pub fn socket_unix_stream() -> RingOpFuture<'static, OwnedSimFd> {
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        alloc_body(&active, FdBody::UnixUnbound)
    })
}

pub fn bind(fd: &OwnedSimFd, addr: SocketAddr) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        let net = active.handle.net();
        let kind = with_entry(&active, raw, |entry| match &entry.body {
            FdBody::TcpUnbound => Ok(0u8),
            FdBody::UdpUnbound => Ok(1u8),
            FdBody::TcpListener(_) | FdBody::Udp(_) => Err(SimErrno::EINVAL),
            _ => Err(SimErrno::EINVAL),
        })??;
        if kind == 0 {
            let listener = SimTcpListener::bind(&net, addr).map_err(SimErrno::from)?;
            with_entry(&active, raw, |entry| {
                entry.body = FdBody::TcpListener(listener);
            })?;
            return Ok(());
        }
        let socket = SimUdpSocket::bind(&net, addr).map_err(SimErrno::from)?;
        with_entry(&active, raw, |entry| {
            entry.body = FdBody::Udp(socket);
        })?;
        Ok(())
    })
}

pub fn bind_unix(fd: &OwnedSimFd, path: impl Into<String>) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    let path = path.into();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        let net = active.handle.net();
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::UnixUnbound => Ok(()),
            _ => Err(SimErrno::EINVAL),
        })??;
        let listener = SimUnixListener::bind(&net, &path).map_err(SimErrno::from)?;
        with_entry(&active, raw, |entry| {
            entry.body = FdBody::UnixListener(listener);
        })?;
        Ok(())
    })
}

pub fn listen(fd: &OwnedSimFd) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::TcpListener(_) | FdBody::UnixListener(_) => Ok(()),
            _ => Err(SimErrno::EINVAL),
        })?
    })
}

pub fn accept(fd: &OwnedSimFd) -> RingOpFuture<'static, OwnedSimFd> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        let accepted = std::future::poll_fn(|cx| {
            let polled = active
                .handle
                .with_shard_mut(&active.shard, active.generation, |state| {
                    let entry = state.fd_mut(raw).ok_or(SimErrno::EBADF)?;
                    match &entry.body {
                        FdBody::TcpListener(listener) => Ok(listener
                            .poll_accept(cx)
                            .map(|result| result.map(FdBody::TcpStream).map_err(SimErrno::from))),
                        FdBody::UnixListener(listener) => Ok(listener
                            .poll_accept(cx)
                            .map(|result| result.map(FdBody::UnixStream).map_err(SimErrno::from))),
                        _ => Err(SimErrno::EINVAL),
                    }
                });
            match polled {
                Some(Ok(Poll::Ready(Ok(body)))) => Poll::Ready(Ok(body)),
                Some(Ok(Poll::Ready(Err(err)))) => Poll::Ready(Err(err)),
                Some(Ok(Poll::Pending)) => Poll::Pending,
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => Poll::Ready(Err(SimErrno::ENOTCONN)),
            }
        })
        .await?;
        alloc_body(&active, accepted)
    })
}

pub fn connect(fd: &OwnedSimFd, addr: SocketAddr) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        let kind = with_entry(&active, raw, |entry| match &entry.body {
            FdBody::TcpUnbound => Ok(0u8),
            FdBody::Udp(_) => Ok(1u8),
            FdBody::TcpStream(_) | FdBody::UdpUnbound => Err(SimErrno::ENOTCONN),
            _ => Err(SimErrno::EINVAL),
        })??;
        let net = active.handle.net();
        if kind == 1 {
            return with_entry(&active, raw, |entry| match &entry.body {
                FdBody::Udp(socket) => socket.connect(addr).map_err(SimErrno::from),
                _ => Err(SimErrno::ENOTCONN),
            })?;
        }
        let stream = SimTcpStream::connect(&net, addr)
            .await
            .map_err(SimErrno::from)?;
        with_entry(&active, raw, |entry| {
            entry.body = FdBody::TcpStream(stream);
        })?;
        Ok(())
    })
}

pub fn connect_with_timeout(
    fd: &OwnedSimFd,
    addr: SocketAddr,
    timeout: Duration,
) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::TcpUnbound => Ok(()),
            FdBody::TcpStream(_) => Err(SimErrno::EISCONN),
            _ => Err(SimErrno::EINVAL),
        })??;
        let net = active.handle.net();
        let now = active.handle.now().0;
        let mut connect = Box::pin(SimTcpStream::connect(&net, addr));
        let mut timer = Timer {
            due_ns: now.saturating_add(nanos(timeout)),
            id: None,
        };
        let result = std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = connect.as_mut().poll(cx) {
                return Poll::Ready(result.map_err(SimErrno::from).map(Some));
            }
            if Pin::new(&mut timer).poll(cx).is_ready() {
                return Poll::Ready(Err(SimErrno::ETIMEDOUT));
            }
            Poll::Pending
        })
        .await?;
        if let Some(stream) = result {
            with_entry(&active, raw, |entry| {
                entry.body = FdBody::TcpStream(stream);
            })?;
        }
        Ok(())
    })
}

pub fn connect_unix(fd: &OwnedSimFd, path: impl Into<String>) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    let path = path.into();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        let net = active.handle.net();
        let stream = SimUnixStream::connect(&net, &path).map_err(SimErrno::from)?;
        with_entry(&active, raw, |entry| {
            entry.body = FdBody::UnixStream(stream);
        })?;
        Ok(())
    })
}

pub fn send<'a>(fd: &'a OwnedSimFd, buf: &'a [u8]) -> RingOpFuture<'a, usize> {
    RingOpFuture::new(async move {
        let active = fence(fd)?;
        let raw = fd.raw();
        std::future::poll_fn(|cx| {
            let Some(polled) =
                active
                    .handle
                    .with_shard_mut(&active.shard, active.generation, |state| {
                        let Some(entry) = state.fd_mut(raw) else {
                            return Poll::Ready(Err(SimErrno::EBADF));
                        };
                        match &entry.body {
                            FdBody::TcpStream(stream) => match stream.poll_write(cx, buf) {
                                Poll::Ready(result) => Poll::Ready(result.map_err(SimErrno::from)),
                                Poll::Pending => Poll::Pending,
                            },
                            FdBody::UnixStream(stream) => match stream.poll_write(cx, buf) {
                                Poll::Ready(result) => Poll::Ready(result.map_err(SimErrno::from)),
                                Poll::Pending => Poll::Pending,
                            },
                            FdBody::Udp(socket) => Poll::Ready(
                                socket.send(buf).map(|()| buf.len()).map_err(SimErrno::from),
                            ),
                            _ => Poll::Ready(Err(SimErrno::ENOTCONN)),
                        }
                    })
            else {
                return Poll::Ready(Err(SimErrno::ENOTCONN));
            };
            polled
        })
        .await
    })
}

pub fn recv<'a>(fd: &'a OwnedSimFd, buf: &'a mut [u8]) -> RingOpFuture<'a, usize> {
    RingOpFuture::new(async move {
        let active = fence(fd)?;
        let raw = fd.raw();
        std::future::poll_fn(|cx| {
            let Some(polled) =
                active
                    .handle
                    .with_shard_mut(&active.shard, active.generation, |state| {
                        let Some(entry) = state.fd_mut(raw) else {
                            return Poll::Ready(Err(SimErrno::EBADF));
                        };
                        match &entry.body {
                            FdBody::TcpStream(stream) => match stream.poll_read(cx, buf) {
                                Poll::Ready(result) => Poll::Ready(result.map_err(SimErrno::from)),
                                Poll::Pending => Poll::Pending,
                            },
                            FdBody::UnixStream(stream) => match stream.poll_read(cx, buf) {
                                Poll::Ready(result) => Poll::Ready(result.map_err(SimErrno::from)),
                                Poll::Pending => Poll::Pending,
                            },
                            FdBody::Udp(socket) => {
                                Poll::Ready(socket.try_recv(buf).map_err(SimErrno::from))
                            }
                            _ => Poll::Ready(Err(SimErrno::ENOTCONN)),
                        }
                    })
            else {
                return Poll::Ready(Err(SimErrno::ENOTCONN));
            };
            polled
        })
        .await
    })
}

pub fn shutdown(fd: &OwnedSimFd) -> RingOpFuture<'static, ()> {
    let raw = fd.raw();
    let owned = fd.clone_token();
    RingOpFuture::new(async move {
        let active = fence(&owned)?;
        with_entry(&active, raw, |entry| match &entry.body {
            FdBody::TcpStream(stream) => stream.shutdown_write().map_err(SimErrno::from),
            FdBody::UnixStream(stream) => stream.shutdown_write().map_err(SimErrno::from),
            FdBody::Udp(_) => Err(SimErrno::EINVAL),
            _ => Err(SimErrno::ENOTCONN),
        })?
    })
}

pub fn sleep(duration: Duration) -> RingOpFuture<'static, ()> {
    let delta = nanos(duration);
    RingOpFuture::new(async move {
        let now = SimHandle::try_current()
            .map_err(|_| SimErrno::ENOTCONN)?
            .now()
            .0;
        Timer {
            due_ns: now.saturating_add(delta),
            id: None,
        }
        .await;
        Ok(())
    })
}

pub fn sleep_until(deadline_ns: u64) -> RingOpFuture<'static, ()> {
    RingOpFuture::new(async move {
        Timer {
            due_ns: deadline_ns,
            id: None,
        }
        .await;
        Ok(())
    })
}

pub fn timeout_at<F>(deadline_ns: u64, fut: F) -> RingOpFuture<'static, F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    RingOpFuture::new(async move {
        let mut fut = Box::pin(fut);
        let mut timer = Timer {
            due_ns: deadline_ns,
            id: None,
        };
        std::future::poll_fn(|cx| {
            if let Poll::Ready(value) = fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(value));
            }
            if Pin::new(&mut timer).poll(cx).is_ready() {
                return Poll::Ready(Err(SimErrno::ETIMEDOUT));
            }
            Poll::Pending
        })
        .await
    })
}

pub async fn poll_once() -> Result<(), SimErrno> {
    active_ctx()?;
    let mut armed = false;
    std::future::poll_fn(|cx| {
        if armed {
            Poll::Ready(Ok(()))
        } else {
            armed = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

pub fn nop() -> RingOpFuture<'static, ()> {
    RingOpFuture::new(async move {
        active_ctx()?;
        let mut armed = false;
        std::future::poll_fn(|cx| {
            if armed {
                Poll::Ready(Ok(()))
            } else {
                armed = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await
    })
}

pub fn virtual_clock_enable(enabled: bool) -> RingOpFuture<'static, ()> {
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        active
            .handle
            .with_shard_mut(&active.shard, active.generation, |state| {
                state.virtual_clock_enabled = enabled;
            })
            .ok_or(SimErrno::ENOTCONN)?;
        Ok(())
    })
}

pub fn virtual_clock_advance(delta: Duration) -> RingOpFuture<'static, usize> {
    let delta_ns = nanos(delta);
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        let enabled = active
            .handle
            .with_shard_mut(&active.shard, active.generation, |state| {
                state.virtual_clock_enabled
            })
            .ok_or(SimErrno::ENOTCONN)?;
        if !enabled {
            return Err(SimErrno::EPERM);
        }
        let start = active.handle.now().0;
        let mut epoch: Option<u64> = None;
        std::future::poll_fn(|cx| {
            let handle = SimHandle::current();
            let now = handle.now().0;
            if epoch.is_none() {
                epoch = Some(handle.enqueue_advance(delta_ns, cx.waker()));
                return Poll::Pending;
            }
            let epoch_id = epoch.expect("epoch");
            let target = start.saturating_add(delta_ns);
            if handle.advance_ready(epoch_id, cx.waker()) && now >= target {
                let fired = handle.advance_fired(epoch_id);
                handle.take_advance(epoch_id);
                Poll::Ready(Ok(fired))
            } else {
                Poll::Pending
            }
        })
        .await
    })
}

pub fn get_activity_id() -> u128 {
    current_task_identity().0
}

pub fn get_tenant_id() -> u128 {
    current_task_identity().1
}

pub fn set_activity_and_tenant_id(activity_id: u128, tenant_id: u128) -> Result<(), SimErrno> {
    active_ctx()?;
    set_current_task_identity((activity_id, tenant_id));
    Ok(())
}

pub async fn task_identity<F>(activity_id: u128, tenant_id: u128, fut: F) -> F::Output
where
    F: Future,
{
    let previous = current_task_identity();
    set_current_task_identity((activity_id, tenant_id));
    struct Restore((u128, u128));
    impl Drop for Restore {
        fn drop(&mut self) {
            set_current_task_identity(self.0);
        }
    }
    let _restore = Restore(previous);
    fut.await
}

pub fn try_spawn_task<F>(fut: F) -> Result<ShardJoinHandle<F::Output>, SimErrno>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let active = active_ctx()?;
    let handle = active
        .handle
        .spawn_on_shard(active.shard, fut)
        .map_err(|_| SimErrno::ENOTCONN)?;
    Ok(ShardJoinHandle::from_join(handle))
}

pub fn spawn_task<F>(fut: F) -> ShardJoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    match try_spawn_task(fut) {
        Ok(handle) => handle,
        Err(_) => panic!("kimojio_shim::spawn_task called outside an active shard context"),
    }
}

pub fn shutdown_loop() -> Result<(), SimErrno> {
    let active = active_ctx()?;
    active
        .handle
        .with_shard_mut(&active.shard, active.generation, |state| {
            state.shutdown_requested = true;
        })
        .ok_or(SimErrno::ENOTCONN)?;
    Ok(())
}

pub fn inject_fault(op_count: usize, errno: SimErrno) -> Result<(), SimErrno> {
    let active = active_ctx()?;
    active
        .handle
        .with_shard_mut(&active.shard, active.generation, |state| {
            state.inject_fault(op_count, errno.0);
        })
        .ok_or(SimErrno::ENOTCONN)?;
    Ok(())
}

pub fn ctrl_c() -> RingOpFuture<'static, ()> {
    signal(SimSignal::CtrlC)
}

pub fn signal(kind: SimSignal) -> RingOpFuture<'static, ()> {
    RingOpFuture::new(async move {
        let active = active_ctx()?;
        let mut wait = SignalWait { id: None };
        let node = active.shard.node.clone();
        let generation = active.generation;
        std::future::poll_fn(|cx| {
            match SimHandle::current().poll_node_signal(
                &mut wait.id,
                &node,
                generation,
                kind,
                cx.waker(),
            ) {
                SignalPoll::Pending => Poll::Pending,
                SignalPoll::Fired => Poll::Ready(Ok(())),
                SignalPoll::Closed => Poll::Ready(Err(SimErrno::ECONNRESET)),
            }
        })
        .await
    })
}
