use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

pub use crate::clock::MissedTickPolicy as MissedTickBehavior;
use crate::executor::{SimHandle, SleepPoll};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(u64);

impl Instant {
    pub fn now() -> Self {
        Self(SimHandle::current().now().0)
    }

    pub fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    pub fn as_nanos(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, duration: Duration) -> Option<Instant> {
        let delta = u64::try_from(duration.as_nanos()).ok()?;
        self.0.checked_add(delta).map(Instant)
    }

    pub fn saturating_add(self, duration: Duration) -> Instant {
        let delta = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        Instant(self.0.saturating_add(delta))
    }

    pub fn checked_duration_since(self, earlier: Instant) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    pub fn saturating_duration_since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    pub fn duration_since(self, earlier: Instant) -> Duration {
        self.checked_duration_since(earlier)
            .expect("earlier instant is later than self")
    }

    pub fn elapsed(self) -> Duration {
        Self::now().saturating_duration_since(self)
    }
}

impl std::ops::Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        self.saturating_add(duration)
    }
}

pub struct Sleep {
    due_ns: u64,
    id: Option<u64>,
}

impl Sleep {
    fn poll_sleep(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let handle = SimHandle::current();
        if let Some(id) = self.id {
            match handle.poll_sleep(id, cx.waker()) {
                SleepPoll::Pending => return Poll::Pending,
                SleepPoll::Fired => {
                    self.id = None;
                    return Poll::Ready(());
                }
                SleepPoll::Gone => return Poll::Pending,
            }
        }
        match handle.arm_sleep_until(self.due_ns, cx.waker().clone()) {
            Some(id) => {
                self.id = Some(id);
                Poll::Pending
            }
            None => Poll::Pending,
        }
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.get_mut().poll_sleep(cx)
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_sleep(id);
        }
    }
}

pub fn sleep(duration: Duration) -> Sleep {
    sleep_until(Instant::now().saturating_add(duration))
}

pub fn sleep_until(deadline: Instant) -> Sleep {
    Sleep {
        due_ns: deadline.0,
        id: None,
    }
}

#[derive(Debug)]
pub struct Elapsed;

impl std::fmt::Display for Elapsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("deadline elapsed")
    }
}

impl std::error::Error for Elapsed {}

impl From<Elapsed> for std::io::Error {
    fn from(err: Elapsed) -> Self {
        std::io::Error::new(std::io::ErrorKind::TimedOut, err.to_string())
    }
}

pub struct Timeout<F> {
    sleep: Sleep,
    future: Pin<Box<F>>,
}

impl<F: Future> Future for Timeout<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(output) = this.future.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }
        match Pin::new(&mut this.sleep).poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(Elapsed)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub fn timeout<F: Future>(duration: Duration, future: F) -> Timeout<F> {
    Timeout {
        sleep: sleep(duration),
        future: Box::pin(future),
    }
}

pub fn timeout_at<F: Future>(deadline: Instant, future: F) -> Timeout<F> {
    Timeout {
        sleep: sleep_until(deadline),
        future: Box::pin(future),
    }
}

pub struct Interval {
    next_due_ns: u64,
    period_ns: u64,
    policy: MissedTickBehavior,
    timer: Option<u64>,
}

impl Interval {
    pub fn set_missed_tick_behavior(&mut self, behavior: MissedTickBehavior) {
        self.policy = behavior;
    }

    pub fn period(&self) -> Duration {
        Duration::from_nanos(self.period_ns)
    }

    pub fn tick(&mut self) -> Tick<'_> {
        Tick { interval: self }
    }

    fn on_fire(&mut self, now: u64) -> Instant {
        let fired = self.next_due_ns;
        self.next_due_ns = match self.policy {
            MissedTickBehavior::Burst => fired.saturating_add(self.period_ns),
            MissedTickBehavior::Delay => now.saturating_add(self.period_ns),
            MissedTickBehavior::Skip => {
                let missed = now.saturating_sub(fired) / self.period_ns + 1;
                fired.saturating_add(missed.saturating_mul(self.period_ns))
            }
        };
        self.timer = None;
        Instant(fired)
    }
}

impl Drop for Interval {
    fn drop(&mut self) {
        if let Some(id) = self.timer.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.cancel_sleep(id);
        }
    }
}

pub struct Tick<'a> {
    interval: &'a mut Interval,
}

impl Future for Tick<'_> {
    type Output = Instant;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Instant> {
        let interval = &mut self.get_mut().interval;
        let handle = SimHandle::current();
        if let Some(id) = interval.timer {
            match handle.poll_sleep(id, cx.waker()) {
                SleepPoll::Pending => return Poll::Pending,
                SleepPoll::Fired => {
                    return Poll::Ready(interval.on_fire(handle.now().0));
                }
                SleepPoll::Gone => return Poll::Pending,
            }
        }
        match handle.arm_sleep_until(interval.next_due_ns, cx.waker().clone()) {
            Some(id) => {
                interval.timer = Some(id);
                Poll::Pending
            }
            None => Poll::Pending,
        }
    }
}

pub fn interval(period: Duration) -> Interval {
    interval_at(Instant::now(), period)
}

pub fn interval_at(start: Instant, period: Duration) -> Interval {
    let period_ns = u64::try_from(period.as_nanos()).unwrap_or(u64::MAX);
    assert!(period_ns > 0, "period must be non-zero");
    Interval {
        next_due_ns: start.0,
        period_ns,
        policy: MissedTickBehavior::Burst,
        timer: None,
    }
}

pub struct Advance {
    delta_ns: u64,
    start_ns: Option<u64>,
    epoch: Option<u64>,
}

impl Future for Advance {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let handle = SimHandle::current();
        let now = handle.now().0;
        if this.epoch.is_none() {
            this.start_ns = Some(now);
            this.epoch = Some(handle.enqueue_advance(this.delta_ns, cx.waker()));
            return Poll::Pending;
        }
        let epoch = this.epoch.expect("advance epoch");
        let start = this.start_ns.expect("advance start");
        let target = start.saturating_add(this.delta_ns);
        if handle.advance_ready(epoch, cx.waker()) && now >= target {
            handle.take_advance(epoch);
            this.epoch = None;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for Advance {
    fn drop(&mut self) {
        if let Some(epoch) = self.epoch.take()
            && let Ok(handle) = SimHandle::try_current()
        {
            handle.take_advance(epoch);
        }
    }
}

pub fn advance(duration: Duration) -> Advance {
    let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
    Advance {
        delta_ns,
        start_ns: None,
        epoch: None,
    }
}
