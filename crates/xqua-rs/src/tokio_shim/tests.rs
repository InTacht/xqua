use std::{
    future::Future,
    io::ErrorKind,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use super::{
    TokioShimConfig,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::{Builder, Handle, Runtime, TokioShimDriver},
    signal::ctrl_c,
    task::{JoinError, JoinSet, LocalKey, yield_now},
    time::{Instant, advance, sleep, timeout},
};
use crate::{driver::RuntimeDriver, entropy::SimSeed, node::NodeId, plugin::set_current_node};

fn poll<F: Future + ?Sized>(fut: Pin<&mut F>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    fut.poll(&mut cx)
}

#[test]
fn config_records_seed_and_default_budget() {
    let config = TokioShimConfig::new(SimSeed(7));
    assert_eq!(config.seed, SimSeed(7));
    assert_eq!(config.max_poll_budget, TokioShimConfig::DEFAULT_POLL_BUDGET);
}

#[test]
fn driver_name_is_tokio_shim() {
    let driver = TokioShimDriver::from_seed(SimSeed(1));
    assert_eq!(driver.driver_name(), "tokio_shim");
}

#[test]
fn paused_clock_does_not_freeze_and_resume_fires_overdue_sleep() {
    let mut rt = Builder::new().nodes(2).build();
    let flag = Arc::new(AtomicBool::new(false));
    let flag_task = Arc::clone(&flag);
    rt.block_on(async move {
        let n1 = NodeId("n1".into());
        let start = Instant::now();
        Handle::current()
            .spawn_on(n1.clone(), async move {
                sleep(Duration::from_millis(50)).await;
                flag_task.store(true, Ordering::SeqCst);
            })
            .unwrap();
        sleep(Duration::from_millis(1)).await;
        assert!(Handle::current().pause(&n1));
        advance(Duration::from_millis(100)).await;
        assert!(Instant::now() >= start + Duration::from_millis(100));
        assert!(!flag.load(Ordering::SeqCst));
        assert!(Handle::current().resume(&n1));
        sleep(Duration::from_millis(1)).await;
        assert!(
            flag.load(Ordering::SeqCst),
            "overdue sleep did not fire on resume"
        );
    });
}

#[test]
fn purge_paused_timers_and_pause_after_kill_is_noop() {
    let mut rt = Builder::new().nodes(2).build();
    let n1 = NodeId("n1".into());
    rt.block_on(async {
        let n1 = NodeId("n1".into());
        let join = Handle::current()
            .spawn_on(n1.clone(), async {
                sleep(Duration::from_secs(30)).await;
            })
            .unwrap();
        sleep(Duration::from_millis(1)).await;
        assert!(Handle::current().pause(&n1));
        sleep(Duration::from_millis(1)).await;
        assert!(Handle::current().kill(&n1));
        sleep(Duration::from_millis(1)).await;
        assert!(!Handle::current().pause(&n1));
        match join.await {
            Err(JoinError::NodeKilled { .. }) => {}
            other => panic!("expected NodeKilled, got {other:?}"),
        }
    });
    assert_eq!(rt.paused_timer_count(&n1), 0);
    assert_eq!(rt.active_timer_count(&n1), 0);
}

#[test]
fn advance_is_not_ready_before_flush_ack() {
    let mut rt = Runtime::new();
    let mut fut = Box::pin(advance(Duration::from_millis(5)));
    let start = rt.enter(Instant::now);
    rt.enter(|| {
        assert!(poll(fut.as_mut()).is_pending());
        assert!(poll(fut.as_mut()).is_pending());
    });
    rt.block_on(async move {
        fut.await;
    });
    let now = rt.enter(Instant::now);
    assert!(now >= start + Duration::from_millis(5));
}

#[test]
fn pause_without_resume_deadlocks_block_on() {
    let mut rt = Runtime::new();
    let err = rt
        .try_block_on(async {
            let id = Handle::current().node_id().unwrap();
            assert!(Handle::current().pause(&id));
            sleep(Duration::from_secs(5)).await;
        })
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "block_on deadlocked: future pending with zero remaining wakeups"
    );
}

#[test]
fn join_set_drop_aborts_and_local_key_scopes() {
    let flag = Arc::new(AtomicBool::new(false));
    let flag_task = Arc::clone(&flag);
    let key = LocalKey::<u32>::new();
    assert!(key.try_with(|_| ()).is_err());
    let mut rt = Runtime::new();
    rt.block_on(async move {
        {
            let mut set = JoinSet::new();
            set.spawn(async move {
                sleep(Duration::from_secs(30)).await;
                flag_task.store(true, Ordering::SeqCst);
            });
        }
        yield_now().await;
        advance(Duration::from_secs(31)).await;
        assert!(!flag.load(Ordering::SeqCst));
        let mut set = JoinSet::new();
        set.spawn(async { 1u8 });
        assert_eq!(set.join_next().await.unwrap().unwrap(), 1);
        key.scope(7, || {
            assert_eq!(key.try_with(|value| *value).unwrap(), 7);
        });
        assert!(key.try_with(|_| ()).is_err());
    });
}

struct EmptyRead;

impl AsyncRead for EmptyRead {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut super::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct ZeroWrite;

impl AsyncWrite for ZeroWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn io_exact_and_write_all_report_eof_and_write_zero() {
    let mut reader = EmptyRead;
    let mut buf = [0u8; 2];
    let mut exact = Box::pin(reader.read_exact(&mut buf));
    let err = poll(exact.as_mut()).map(|result| result.expect_err("eof").kind());
    assert_eq!(err, Poll::Ready(ErrorKind::UnexpectedEof));
    let mut writer = ZeroWrite;
    let mut write = Box::pin(writer.write_all(&[1, 2]));
    let err = poll(write.as_mut()).map(|result| result.expect_err("write zero").kind());
    assert_eq!(err, Poll::Ready(ErrorKind::WriteZero));
}

#[test]
fn signal_fs_and_timeout_error_kinds() {
    let mut rt = Runtime::new();
    let n0 = NodeId("n0".into());
    rt.kill_node(&n0);
    let err = rt.enter(|| {
        set_current_node(Some(n0.clone()));
        let mut fut = Box::pin(ctrl_c());
        match poll(fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected broken pipe, got {other:?}"),
        }
    });
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    assert!(err.to_string().contains("node terminated"));

    let mut rt = Runtime::new();
    let err = rt.enter(|| {
        set_current_node(None);
        let mut fut = Box::pin(ctrl_c());
        match poll(fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected addr unavailable, got {other:?}"),
        }
    });
    assert_eq!(err.kind(), ErrorKind::AddrNotAvailable);

    let err = rt.enter(|| {
        set_current_node(None);
        let mut fut = Box::pin(super::fs::read("a.txt"));
        match poll(fut.as_mut()) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected not connected, got {other:?}"),
        }
    });
    assert_eq!(err.kind(), ErrorKind::NotConnected);

    rt.block_on(async {
        let missing = super::fs::read("missing.txt").await.unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
        super::fs::write("note.txt", b"hi").await.unwrap();
        let file = super::fs::File::open("note.txt").await.unwrap();
        let denied = file.write_at(b"x", 0).await.unwrap_err();
        assert_eq!(denied.kind(), ErrorKind::PermissionDenied);
        let elapsed = timeout(Duration::from_millis(1), std::future::pending::<()>())
            .await
            .unwrap_err();
        let timed_out = std::io::Error::from(elapsed);
        assert_eq!(timed_out.kind(), ErrorKind::TimedOut);
        match super::net::TcpStream::connect((std::net::Ipv4Addr::new(10, 0, 0, 1), 1)).await {
            Err(err) => assert_eq!(err.kind(), ErrorKind::ConnectionRefused),
            Ok(_) => panic!("closed port accepted a connection"),
        }
    });
}
