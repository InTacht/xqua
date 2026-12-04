use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use super::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::{
    executor::SimHandle,
    net::{
        SimEndpoint, SimNetwork, SimTcpListener, SimTcpReadHalf, SimTcpStream, SimTcpWriteHalf,
        SimUdpSocket, SimUnixDatagram, SimUnixListener, SimUnixStream, Tag, TaggedMessage,
        ToSimSocketAddrs,
    },
    node::NodeId,
    plugin::current_node_id,
};

fn not_connected() -> io::Error {
    io::Error::new(
        ErrorKind::NotConnected,
        "no active xqua-rs simulation runtime context",
    )
}

fn runtime_net() -> io::Result<Arc<SimNetwork>> {
    let handle = SimHandle::try_current().map_err(|_| not_connected())?;
    Ok(handle.net())
}

fn current_node() -> io::Result<NodeId> {
    current_node_id().ok_or_else(not_connected)
}

fn fill_buf(
    buf: &mut ReadBuf<'_>,
    poll: impl FnOnce(&mut [u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let n = {
        let unfilled = buf.unfilled_mut();
        match poll(unfilled) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(n)) => n,
        }
    };
    buf.advance(n);
    Poll::Ready(Ok(()))
}

pub struct TcpListener(SimTcpListener);

impl TcpListener {
    pub async fn bind(addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimTcpListener::bind(&net, addr)?))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let stream = self.0.accept().await?;
        let peer = stream.peer_addr()?;
        Ok((TcpStream(stream), peer))
    }
}

pub struct TcpStream(SimTcpStream);

impl TcpStream {
    pub async fn connect(addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimTcpStream::connect(&net, addr).await?))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }

    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        let (read, write) = self.0.into_split();
        (OwnedReadHalf(read), OwnedWriteHalf(write))
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = &self.0;
        fill_buf(buf, |unfilled| stream.poll_read(cx, unfilled))
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown_write())
    }
}

pub struct OwnedReadHalf(SimTcpReadHalf);

impl AsyncRead for OwnedReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let half = &self.0;
        fill_buf(buf, |unfilled| half.poll_read(cx, unfilled))
    }
}

pub struct OwnedWriteHalf(SimTcpWriteHalf);

impl AsyncWrite for OwnedWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown_write())
    }
}

pub struct UdpSocket(SimUdpSocket);

impl UdpSocket {
    pub async fn bind(addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimUdpSocket::bind(&net, addr)?))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }

    pub async fn connect(&self, addr: SocketAddr) -> io::Result<()> {
        self.0.connect(addr)
    }

    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)?;
        Ok(buf.len())
    }

    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.0.send_to(addr, buf)?;
        Ok(buf.len())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf).await
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

pub struct UnixListener(SimUnixListener);

impl UnixListener {
    pub async fn bind(path: &str) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimUnixListener::bind(&net, path)?))
    }

    pub async fn accept(&self) -> io::Result<UnixStream> {
        Ok(UnixStream(self.0.accept().await?))
    }
}

pub struct UnixStream(SimUnixStream);

impl UnixStream {
    pub async fn connect(path: &str) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimUnixStream::connect(&net, path)?))
    }
}

impl AsyncRead for UnixStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = &self.0;
        fill_buf(buf, |unfilled| stream.poll_read(cx, unfilled))
    }
}

impl AsyncWrite for UnixStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown_write())
    }
}

pub struct UnixDatagram(SimUnixDatagram);

impl UnixDatagram {
    pub async fn bind(path: &str) -> io::Result<Self> {
        let net = runtime_net()?;
        let node = current_node()?;
        Ok(Self(SimUnixDatagram::bind(&net, &node, path)?))
    }

    pub async fn connect(&self, path: &str) -> io::Result<()> {
        self.0.connect(path)
    }

    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)?;
        Ok(buf.len())
    }

    pub async fn send_to(&self, buf: &[u8], path: &str) -> io::Result<usize> {
        self.0.send_to(path, buf)?;
        Ok(buf.len())
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Option<String>)> {
        self.0.recv_from(buf).await
    }
}

pub struct Endpoint(SimEndpoint);

impl Endpoint {
    pub async fn bind(addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let net = runtime_net()?;
        Ok(Self(SimEndpoint::bind(&net, addr)?))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub async fn send_to(&self, dst: SocketAddr, tag: Tag, payload: &[u8]) -> io::Result<()> {
        self.0.send_to(dst, tag, payload)
    }

    pub async fn recv_from(&self) -> io::Result<TaggedMessage> {
        self.0.recv_from().await
    }
}

pub async fn lookup_host(host: impl ToSimSocketAddrs) -> io::Result<Vec<SocketAddr>> {
    let net = runtime_net()?;
    net.lookup_host(host)
}
