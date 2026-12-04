use std::{
    cell::{Cell, RefCell},
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};

use super::{
    BusyPoll, Configuration, ExitBehavior, KimojioShimConfig, SimErrno,
    operations::{self, io_scope},
    runtime::{run, run_on_node, run_with_configuration, shard_busy, shard_stats},
    sync::{AsyncLock, MessagePipeTrySendError, message_pipe},
};
use crate::{
    fs::VirtualFs,
    kernel::{SimConfig, SimKernel},
    node::{NodeId, ShardId},
    plugin::current_shard_id,
};

fn n0() -> NodeId {
    NodeId("n0".into())
}

fn shard0() -> ShardId {
    ShardId {
        node: n0(),
        thread_index: 0,
    }
}

fn fresh_kernel() -> SimKernel {
    SimKernel::with_seed_and_config(crate::SimSeed(1), SimConfig::default())
}

#[test]
fn errno_collapses_invalid_input_and_invalid_data() {
    let input = std::io::Error::new(std::io::ErrorKind::InvalidInput, "in");
    let data = std::io::Error::new(std::io::ErrorKind::InvalidData, "data");
    assert_eq!(SimErrno::from(input), SimErrno::EINVAL);
    assert_eq!(SimErrno::from(data), SimErrno::EINVAL);
    let back: std::io::Error = SimErrno::EINVAL.into();
    assert_eq!(back.kind(), std::io::ErrorKind::InvalidInput);
    let quota = std::io::Error::other("node quota exceeded");
    assert_eq!(SimErrno::from(quota), SimErrno::ENOSPC);
}

#[test]
fn message_pipe_capacity_panics_and_baton_passes() {
    let caught = catch_unwind(AssertUnwindSafe(|| {
        let _ = message_pipe::<u8>(0);
    }));
    assert!(caught.is_err());
    let (tx, rx) = message_pipe::<u8>(1);
    tx.try_send(1).unwrap();
    assert!(matches!(
        tx.try_send(9),
        Err(MessagePipeTrySendError::Full(9))
    ));
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pending = Box::pin(tx.send(2));
    assert!(Pin::new(&mut pending).poll(&mut cx).is_pending());
    drop(pending);
    assert_eq!(poll_recv(&rx), Some(1));
    tx.try_send(3).unwrap();
    assert_eq!(poll_recv(&rx), Some(3));
}

fn poll_recv(rx: &super::sync::MessagePipeReceiver<u8>) -> Option<u8> {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = Box::pin(rx.recv());
    match Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(Ok(value)) => Some(value),
        _ => None,
    }
}

#[test]
fn shard_inherits_identity_and_runs_not_send_state() {
    let value = run(crate::SimSeed(3), 0, async {
        operations::set_activity_and_tenant_id(9, 4).unwrap();
        let child = operations::spawn_task(async {
            let local = Rc::new(RefCell::new(7u32));
            *local.borrow_mut() += 1;
            let seen = *local.borrow();
            (
                operations::get_activity_id(),
                operations::get_tenant_id(),
                current_shard_id().map(|shard| shard.thread_index),
                seen,
            )
        });
        child.await.expect("child")
    })
    .expect("run")
    .expect("value");
    assert_eq!(value, (9, 4, Some(0), 8));
}

#[test]
fn exit_behavior_and_shutdown_loop() {
    let cell = Rc::new(Cell::new(0u8));
    let cell_task = Rc::clone(&cell);
    let finished = run_with_configuration(
        crate::SimSeed(4),
        0,
        Configuration::new().set_exit_behavior(ExitBehavior::WhenMainTaskCompletes),
        async move {
            let cell_task = Rc::clone(&cell_task);
            operations::spawn_task(async move {
                operations::sleep(Duration::from_secs(30)).await.unwrap();
                cell_task.set(1);
            });
            7u8
        },
    );
    assert_eq!(finished, Some(Ok(7)));
    assert_eq!(cell.get(), 0);

    let cell = Rc::new(Cell::new(0u8));
    let cell_task = Rc::clone(&cell);
    let finished = run_with_configuration(
        crate::SimSeed(5),
        0,
        Configuration::new().set_exit_behavior(ExitBehavior::WhenEmpty),
        async move {
            let cell_task = cell_task;
            operations::spawn_task(async move {
                cell_task.set(1);
            });
            operations::poll_once().await.unwrap();
            1u8
        },
    );
    assert_eq!(finished, Some(Ok(1)));
    assert_eq!(cell.get(), 1);

    let stopped = run(crate::SimSeed(6), 0, async {
        operations::shutdown_loop().unwrap();
        1u8
    });
    assert!(stopped.is_none());
}

#[test]
fn inject_fault_skips_the_third_poll_without_writing() {
    let mut kernel = fresh_kernel();
    let result = run_on_node(&mut kernel, n0(), 0, Configuration::new(), async {
        operations::inject_fault(2, SimErrno::EIO).unwrap();
        let fd = operations::open("note", true, true, false).await.unwrap();
        operations::write_at(&fd, b"aa", 0).await.unwrap();
        let failed = operations::write_at(&fd, b"bb", 2).await.unwrap_err();
        let mut buf = [0u8; 2];
        let n = operations::read_at(&fd, &mut buf, 0).await.unwrap();
        (failed, n, buf)
    })
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(result.0, SimErrno::EIO);
    assert_eq!(result.1, 2);
    assert_eq!(&result.2, b"aa");
}

#[test]
fn io_scope_suppresses_unscoped_drop_and_strict_panics() {
    let mut kernel = fresh_kernel();
    let config = Configuration::new().set_strict_io_scope(false);
    run_on_node(&mut kernel, n0(), 0, config, async {
        io_scope(async {
            let mut sleep_fut = Box::pin(operations::sleep(Duration::from_secs(30)));
            std::future::poll_fn(|cx| {
                let _ = sleep_fut.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
            drop(sleep_fut);
        })
        .await;
    })
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(shard_stats(&kernel, &shard0()).dropped_unscoped_io, 0);

    let mut kernel = fresh_kernel();
    run_on_node(
        &mut kernel,
        n0(),
        0,
        Configuration::new().set_strict_io_scope(false),
        async {
            let mut sleep_fut = Box::pin(operations::sleep(Duration::from_secs(30)));
            std::future::poll_fn(|cx| {
                let _ = sleep_fut.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
            drop(sleep_fut);
        },
    )
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(shard_stats(&kernel, &shard0()).dropped_unscoped_io, 1);

    let mut kernel = fresh_kernel();
    let panicked = run_on_node(
        &mut kernel,
        n0(),
        0,
        Configuration::new().set_strict_io_scope(true),
        async {
            let mut sleep_fut = Box::pin(operations::sleep(Duration::from_secs(30)));
            std::future::poll_fn(|cx| {
                let _ = sleep_fut.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
            drop(sleep_fut);
        },
    )
    .unwrap();
    let message = panicked
        .expect("task finished")
        .expect_err("strict drop panics the task");
    assert!(message.contains("kimojio_shim: in-flight RingOpFuture dropped outside io_scope"));
    assert_eq!(shard_stats(&kernel, &shard0()).dropped_unscoped_io, 1);
}

#[test]
fn strict_drop_during_unwind_does_not_abort() {
    let mut kernel = fresh_kernel();
    let outcome = run_on_node(
        &mut kernel,
        n0(),
        0,
        Configuration::new().set_strict_io_scope(true),
        async {
            let mut sleep_fut: Pin<Box<dyn Future<Output = Result<(), SimErrno>>>> =
                Box::pin(operations::sleep(Duration::from_secs(9)));
            std::future::poll_fn(|cx| {
                let _ = sleep_fut.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
            let slot = Rc::new(RefCell::new(Some(sleep_fut)));
            let slot2 = Rc::clone(&slot);
            type SlotFuture =
                Rc<RefCell<Option<Pin<Box<dyn Future<Output = Result<(), SimErrno>>>>>>>;
            let caught = catch_unwind(AssertUnwindSafe(|| {
                struct Guard(SlotFuture);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.borrow_mut().take();
                    }
                }
                let _guard = Guard(slot2);
                panic!("unwind-host");
            }));
            assert!(caught.is_err());
            let _ = slot;
        },
    );
    assert!(outcome.unwrap().expect("run").is_ok());
}

#[test]
fn virtual_clock_is_gated_and_counts_fired_timers() {
    let value = run(crate::SimSeed(8), 0, async {
        let denied = operations::virtual_clock_advance(Duration::from_millis(1)).await;
        operations::virtual_clock_enable(true).await.unwrap();
        operations::spawn_task(async {
            operations::sleep(Duration::from_millis(5)).await.unwrap();
        });
        operations::poll_once().await.unwrap();
        let start = crate::executor::SimHandle::current().now().0;
        let fired = operations::virtual_clock_advance(Duration::from_millis(10))
            .await
            .unwrap();
        let now = crate::executor::SimHandle::current().now().0;
        (denied, fired, now.saturating_sub(start))
    })
    .unwrap()
    .unwrap();
    assert_eq!(value.0, Err(SimErrno::EPERM));
    assert!(value.1 >= 1);
    assert!(value.2 >= 10_000_000);
}

#[test]
fn stale_fd_drop_does_not_close_the_next_generation() {
    let mut kernel = fresh_kernel();
    let held = Rc::new(RefCell::new(None));
    let held_task = Rc::clone(&held);
    run_on_node(&mut kernel, n0(), 0, Configuration::new(), async move {
        let fd = operations::open("f", true, true, false).await.unwrap();
        operations::write_at(&fd, b"old", 0).await.unwrap();
        *held_task.borrow_mut() = Some(fd);
    })
    .unwrap()
    .unwrap()
    .unwrap();
    kernel.restart_node(&n0());
    run_on_node(&mut kernel, n0(), 0, Configuration::new(), async {
        let fd = operations::open("f", true, true, false).await.unwrap();
        operations::write_at(&fd, b"new", 0).await.unwrap();
    })
    .unwrap()
    .unwrap()
    .unwrap();
    drop(held.borrow_mut().take());
    let bytes = run_on_node(&mut kernel, n0(), 0, Configuration::new(), async {
        let fd = operations::open("f", false, false, true).await.unwrap();
        let mut buf = [0u8; 3];
        let n = operations::read_at(&fd, &mut buf, 0).await.unwrap();
        (n, buf)
    })
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(bytes.0, 3);
    assert_eq!(&bytes.1, b"new");
}

#[test]
fn message_pipe_closes_when_the_node_is_killed() {
    let mut kernel = fresh_kernel();
    let tx_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let rx_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let tx_task = std::sync::Arc::clone(&tx_slot);
    let rx_task = std::sync::Arc::clone(&rx_slot);
    run_on_node(&mut kernel, n0(), 0, Configuration::new(), async move {
        let (tx, rx) = message_pipe::<u8>(2);
        let node = current_shard_id().unwrap().node;
        let generation = crate::executor::current_task_generation().unwrap();
        tx.bind_node(node.clone(), generation);
        rx.bind_node(node, generation);
        *tx_task.lock().expect("tx") = Some(tx);
        *rx_task.lock().expect("rx") = Some(rx);
    })
    .unwrap()
    .unwrap()
    .unwrap();
    let tx = tx_slot.lock().expect("tx").take().expect("sender");
    let _rx = rx_slot.lock().expect("rx").take().expect("receiver");
    tx.try_send(1).unwrap();
    kernel.kill_node(&n0());
    assert!(matches!(
        tx.try_send(2),
        Err(MessagePipeTrySendError::Closed(2))
    ));
}

#[test]
fn directory_ops_use_the_shared_flat_namespace() {
    let mut kernel = fresh_kernel();
    run_on_node(&mut kernel, n0(), 0, Configuration::new(), async {
        operations::mkdir("d").await.unwrap();
        assert_eq!(operations::mkdir("d").await.unwrap_err(), SimErrno::EEXIST);
        assert_eq!(
            operations::open("d", true, false, false).await.unwrap_err(),
            SimErrno::EISDIR
        );
        let dir = operations::open("d", false, false, true).await.unwrap();
        let meta = operations::fstat(&dir).await.unwrap();
        assert!(meta.is_dir);
        assert_eq!(operations::unlink("d").await.unwrap_err(), SimErrno::EISDIR);
        let _file = operations::open("leaf", true, true, false).await.unwrap();
        assert_eq!(
            operations::mkdir("leaf/child").await.unwrap_err(),
            SimErrno::ENOTDIR
        );
        operations::open("missing/parent/file", true, true, false)
            .await
            .unwrap();
        let lock = AsyncLock::new(1u8);
        let mut guard = lock.lock().await;
        *guard += 1;
        assert_eq!(*guard, 2);
    })
    .unwrap()
    .unwrap()
    .unwrap();
    let meta = VirtualFs::metadata(kernel.fs.as_ref(), &n0(), "d").unwrap();
    assert!(meta.is_dir);
    assert_eq!(shard_busy(&kernel, &shard0()), BusyPoll::Never);
    let _ = KimojioShimConfig::new(crate::SimSeed(1));
}

#[test]
fn tcp_ping_between_shards() {
    let mut kernel = SimKernel::with_seed_and_config(
        crate::SimSeed(1),
        SimConfig {
            nodes: 2,
            time_limit_ns: Some(5_000_000_000),
            ..SimConfig::default()
        },
    );
    kernel
        .spawn_on_shard(
            ShardId {
                node: NodeId("n1".into()),
                thread_index: 0,
            },
            async {
                let sock = operations::socket_tcp().await.unwrap();
                operations::connect(&sock, "10.0.0.1:9000".parse().unwrap())
                    .await
                    .unwrap();
                operations::send(&sock, b"ping").await.unwrap();
                operations::sleep(Duration::from_millis(1)).await.unwrap();
            },
        )
        .unwrap();
    let ping = run_on_node(&mut kernel, n0(), 0, Configuration::new(), async {
        let listener = operations::socket_tcp().await.unwrap();
        operations::bind(&listener, "10.0.0.1:9000".parse().unwrap())
            .await
            .unwrap();
        let stream = operations::accept(&listener).await.unwrap();
        let mut buf = [0u8; 4];
        let n = operations::recv(&stream, &mut buf).await.unwrap();
        (n, buf)
    })
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(ping.0, 4);
    assert_eq!(&ping.1, b"ping");
}

#[test]
fn outside_shard_ops_return_enotconn() {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = Box::pin(operations::nop());
    match Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(Err(SimErrno::ENOTCONN)) => {}
        other => panic!("expected ENOTCONN, got {other:?}"),
    }
}
