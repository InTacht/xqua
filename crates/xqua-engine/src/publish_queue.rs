//! The finished units that wait to be published to the shared store.
//!
//! Where a publication has to wait for the drive (macOS), it would take a job
//! slot from the next compile. So it gets threads of its own there, and this
//! queue in front of them.

use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
};

/// Publications of runs come out before those of compiles, because the units
/// that read a run wait for it.
pub(crate) struct PublishQueue<T> {
    waiting: Mutex<Waiting<T>>,
    changed: Condvar,
}

struct Waiting<T> {
    runs: VecDeque<T>,
    compiles: VecDeque<T>,
    closed: bool,
}

impl<T> PublishQueue<T> {
    pub(crate) fn new() -> Self {
        PublishQueue {
            waiting: Mutex::new(Waiting {
                runs: VecDeque::new(),
                compiles: VecDeque::new(),
                closed: false,
            }),
            changed: Condvar::new(),
        }
    }

    pub(crate) fn push(&self, run: bool, job: T) {
        let mut waiting = self.lock();
        if run {
            waiting.runs.push_back(job);
        } else {
            waiting.compiles.push_back(job);
        }
        self.changed.notify_one();
    }

    /// The next job, or `None` once the queue is closed and empty.
    pub(crate) fn next(&self) -> Option<T> {
        let mut waiting = self.lock();
        loop {
            if let Some(job) = waiting.runs.pop_front() {
                return Some(job);
            }
            if let Some(job) = waiting.compiles.pop_front() {
                return Some(job);
            }
            if waiting.closed {
                return None;
            }
            waiting = self
                .changed
                .wait(waiting)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Closes the queue when dropped, also while a panic unwinds: threads
    /// that wait in [`Self::next`] would otherwise never end.
    pub(crate) fn close_on_drop(&self) -> CloseOnDrop<'_, T> {
        CloseOnDrop(self)
    }

    fn lock(&self) -> MutexGuard<'_, Waiting<T>> {
        // No code that can panic runs under the lock.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct CloseOnDrop<'q, T>(&'q PublishQueue<T>);

impl<T> Drop for CloseOnDrop<'_, T> {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runs_come_before_compiles() {
        let queue = PublishQueue::new();
        for (run, name) in [(false, "a"), (true, "b"), (false, "c"), (true, "d")] {
            queue.push(run, name);
        }
        drop(queue.close_on_drop());
        let order: Vec<&str> = std::iter::from_fn(|| queue.next()).collect();
        assert_eq!(order, ["b", "d", "a", "c"]);
    }

    #[test]
    fn test_close_ends_every_waiting_thread() {
        let queue = PublishQueue::<u8>::new();
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..2).map(|_| scope.spawn(|| queue.next())).collect();
            queue.push(false, 1);
            drop(queue.close_on_drop());
            let mut got: Vec<Option<u8>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            got.sort();
            assert_eq!(got, [None, Some(1)]);
        });
    }
}
