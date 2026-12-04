use std::{
    collections::VecDeque,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use super::{errno::SimErrno, operations};
use crate::{
    executor::SimHandle,
    net::{SimTcpStream, SimUnixStream},
    node::ShardId,
    shard_state::FdClass,
};

pub const MAX_BUFFER_PIPE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_BUFFER_PIPE_BYTES: usize = 65_536;

#[derive(Debug)]
pub struct OwnedSimFd {
    shard: ShardId,
    generation: u64,
    fd: Option<u32>,
    class: FdClass,
    armed: bool,
    _not_send: PhantomData<Rc<()>>,
}

impl OwnedSimFd {
    pub(crate) fn from_parts(shard: ShardId, generation: u64, fd: u32, class: FdClass) -> Self {
        Self {
            shard,
            generation,
            fd: Some(fd),
            class,
            armed: true,
            _not_send: PhantomData,
        }
    }

    pub fn raw(&self) -> u32 {
        self.fd.unwrap_or(0)
    }

    pub fn shard(&self) -> &ShardId {
        &self.shard
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn class(&self) -> FdClass {
        self.class
    }

    pub(crate) fn clone_token(&self) -> Self {
        Self {
            shard: self.shard.clone(),
            generation: self.generation,
            fd: self.fd,
            class: self.class,
            armed: false,
            _not_send: PhantomData,
        }
    }

    pub(crate) fn disarm(&mut self) -> u32 {
        self.armed = false;
        self.fd.take().unwrap_or(0)
    }
}

impl Drop for OwnedSimFd {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some(fd) = self.fd.take() else {
            return;
        };
        let Ok(handle) = SimHandle::try_current() else {
            return;
        };
        let _ = handle.with_shard_mut(&self.shard, self.generation, |state| {
            state.remove_fd(fd);
        });
    }
}

pub struct OwnedSimFdStream {
    fd: OwnedSimFd,
    cursor: u64,
}

impl OwnedSimFdStream {
    pub fn new(fd: OwnedSimFd) -> Self {
        Self { fd, cursor: 0 }
    }

    pub fn into_fd(self) -> OwnedSimFd {
        self.fd
    }
}

pub struct ShardJoinHandle<T> {
    inner: crate::executor::JoinHandle<T>,
    _not_send: PhantomData<Rc<()>>,
}

impl<T> ShardJoinHandle<T> {
    pub(crate) fn from_join(inner: crate::executor::JoinHandle<T>) -> Self {
        Self {
            inner,
            _not_send: PhantomData,
        }
    }

    pub fn abort(&self) {
        self.inner.abort();
    }
}

impl<T> Future for ShardJoinHandle<T> {
    type Output = Result<T, crate::executor::JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.get_mut().inner).poll(cx)
    }
}

pub trait AsyncStreamRead {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, SimErrno>> + 'a;

    fn read_exact<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<(), SimErrno>> + 'a;
}

pub trait AsyncStreamWrite {
    fn write<'a>(&'a mut self, buf: &'a [u8])
    -> impl Future<Output = Result<usize, SimErrno>> + 'a;

    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<(), SimErrno>> + 'a;

    fn shutdown<'a>(&'a mut self) -> impl Future<Output = Result<(), SimErrno>> + 'a;
}

impl AsyncStreamRead for OwnedSimFdStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, SimErrno> {
        let n = operations::read_at(&self.fd, buf, self.cursor).await?;
        self.cursor = self.cursor.saturating_add(n as u64);
        Ok(n)
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::ECONNRESET);
            }
            filled += n;
        }
        Ok(())
    }
}

impl AsyncStreamWrite for OwnedSimFdStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, SimErrno> {
        if matches!(self.fd.class(), FdClass::Socket) {
            operations::send(&self.fd, buf).await
        } else {
            operations::write_at(&self.fd, buf, self.cursor).await?;
            self.cursor = self.cursor.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.write(&buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::EPIPE);
            }
            filled += n;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), SimErrno> {
        operations::shutdown(&self.fd).await
    }
}

struct PipeEnd {
    incoming: VecDeque<u8>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    alive: bool,
    write_closed: bool,
}

struct PipeShared {
    cap: usize,
    ends: [PipeEnd; 2],
}

pub struct BufferPipe {
    shared: Arc<Mutex<PipeShared>>,
    index: usize,
}

impl BufferPipe {
    fn peer(index: usize) -> usize {
        1 - index
    }
}

pub fn bipipe(cap_bytes: usize) -> (BufferPipe, BufferPipe) {
    let cap = cap_bytes.clamp(1, MAX_BUFFER_PIPE_BYTES);
    let shared = Arc::new(Mutex::new(PipeShared {
        cap,
        ends: [fresh_end(), fresh_end()],
    }));
    (
        BufferPipe {
            shared: Arc::clone(&shared),
            index: 0,
        },
        BufferPipe { shared, index: 1 },
    )
}

fn fresh_end() -> PipeEnd {
    PipeEnd {
        incoming: VecDeque::new(),
        read_waker: None,
        write_waker: None,
        alive: true,
        write_closed: false,
    }
}

impl Drop for BufferPipe {
    fn drop(&mut self) {
        let mut shared = self.shared.lock().expect("pipe");
        shared.ends[self.index].alive = false;
        shared.ends[self.index].write_closed = true;
        let peer = Self::peer(self.index);
        if let Some(waker) = shared.ends[peer].read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = shared.ends[self.index].write_waker.take() {
            waker.wake();
        }
    }
}

impl AsyncStreamRead for BufferPipe {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| {
            let mut shared = self.shared.lock().expect("pipe");
            let incoming = &mut shared.ends[self.index].incoming;
            if !incoming.is_empty() {
                let n = buf.len().min(incoming.len());
                for slot in buf.iter_mut().take(n) {
                    *slot = incoming.pop_front().unwrap_or(0);
                }
                let peer = BufferPipe::peer(self.index);
                if let Some(waker) = shared.ends[peer].write_waker.take() {
                    waker.wake();
                }
                return Poll::Ready(Ok(n));
            }
            let peer = BufferPipe::peer(self.index);
            let eof = shared.ends[peer].write_closed || !shared.ends[peer].alive;
            if eof {
                return Poll::Ready(Ok(0));
            }
            shared.ends[self.index].read_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::ECONNRESET);
            }
            filled += n;
        }
        Ok(())
    }
}

impl AsyncStreamWrite for BufferPipe {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| {
            let mut shared = self.shared.lock().expect("pipe");
            if shared.ends[self.index].write_closed || !shared.ends[self.index].alive {
                return Poll::Ready(Err(SimErrno::EPIPE));
            }
            let peer = BufferPipe::peer(self.index);
            if !shared.ends[peer].alive {
                return Poll::Ready(Err(SimErrno::EPIPE));
            }
            let used = shared.ends[peer].incoming.len();
            let space = shared.cap.saturating_sub(used);
            if space == 0 {
                shared.ends[self.index].write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = space.min(buf.len());
            shared.ends[peer]
                .incoming
                .extend(buf.iter().take(n).copied());
            if let Some(waker) = shared.ends[peer].read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(n))
        })
        .await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.write(&buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::EPIPE);
            }
            filled += n;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), SimErrno> {
        let mut shared = self.shared.lock().expect("pipe");
        shared.ends[self.index].write_closed = true;
        let peer = BufferPipe::peer(self.index);
        if let Some(waker) = shared.ends[peer].read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = shared.ends[self.index].write_waker.take() {
            waker.wake();
        }
        Ok(())
    }
}

fn map_poll(poll: Poll<std::io::Result<usize>>) -> Poll<Result<usize, SimErrno>> {
    match poll {
        Poll::Pending => Poll::Pending,
        Poll::Ready(result) => Poll::Ready(result.map_err(SimErrno::from)),
    }
}

impl AsyncStreamRead for SimTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| map_poll(self.poll_read(cx, buf))).await
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = AsyncStreamRead::read(self, &mut buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::ECONNRESET);
            }
            filled += n;
        }
        Ok(())
    }
}

impl AsyncStreamWrite for SimTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| map_poll(self.poll_write(cx, buf))).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = AsyncStreamWrite::write(self, &buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::EPIPE);
            }
            filled += n;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), SimErrno> {
        self.shutdown_write().map_err(SimErrno::from)
    }
}

impl AsyncStreamRead for SimUnixStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| map_poll(self.poll_read(cx, buf))).await
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = AsyncStreamRead::read(self, &mut buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::ECONNRESET);
            }
            filled += n;
        }
        Ok(())
    }
}

impl AsyncStreamWrite for SimUnixStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, SimErrno> {
        std::future::poll_fn(|cx| map_poll(self.poll_write(cx, buf))).await
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), SimErrno> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = AsyncStreamWrite::write(self, &buf[filled..]).await?;
            if n == 0 {
                return Err(SimErrno::EPIPE);
            }
            filled += n;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), SimErrno> {
        self.shutdown_write().map_err(SimErrno::from)
    }
}
