//! Compile capacity of one engine run (spec `xqua-phase2q.md`, Q1).
//!
//! A run may have `jobs` unit processes alive: its own implicit token (the
//! one every jobserver client holds by existing) plus the `jobs - 1` tokens
//! of its FIFO. A dispatched unit holds exactly one [`Grant`] until its
//! dispatch ends.

use std::{cell::RefCell, io, rc::Rc};

use xqua_os::Jobserver;

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Implicit,
    Fifo,
}

#[derive(Debug)]
struct State {
    implicit_free: bool,
    live: u32,
    /// A FIFO token a dropped grant could not write back.
    fault: Option<io::Error>,
}

#[derive(Debug)]
struct Inner {
    jobs: u32,
    fifo: Jobserver,
    state: RefCell<State>,
}

impl Inner {
    fn put_back(&self, kind: Kind) -> io::Result<()> {
        let mut state = self.state.borrow_mut();
        state.live -= 1;
        match kind {
            Kind::Implicit => {
                state.implicit_free = true;
                Ok(())
            }
            Kind::Fifo => self.fifo.release(),
        }
    }
}

/// One unit's right to run a process: the run's implicit token or one FIFO
/// token. Not `Clone`, not `Copy`: it ends by [`Capacity::give_back`] or by
/// being dropped, each of which returns it exactly once.
#[derive(Debug)]
pub(crate) struct Grant {
    kind: Option<Kind>,
    inner: Rc<Inner>,
}

impl Drop for Grant {
    fn drop(&mut self) {
        if let Some(kind) = self.kind.take()
            && let Err(error) = self.inner.put_back(kind)
        {
            self.inner.state.borrow_mut().fault.get_or_insert(error);
        }
    }
}

/// The run's grants. Owns the FIFO, which is removed once the capacity and
/// every grant are gone.
#[derive(Debug)]
pub(crate) struct Capacity {
    inner: Rc<Inner>,
}

impl Capacity {
    /// `fifo` was created with `jobs - 1` tokens.
    pub(crate) fn new(jobs: u32, fifo: Jobserver) -> Self {
        Capacity {
            inner: Rc::new(Inner {
                jobs,
                fifo,
                state: RefCell::new(State {
                    implicit_free: true,
                    live: 0,
                    fault: None,
                }),
            }),
        }
    }

    /// Grants not yet returned.
    pub(crate) fn live(&self) -> u32 {
        self.inner.state.borrow().live
    }

    /// The implicit token first, else one FIFO token, else `None`. Never
    /// more than `jobs` live, whatever the FIFO holds: a nested client can
    /// write back more tokens than it took.
    pub(crate) fn try_grant(&self) -> io::Result<Option<Grant>> {
        let mut state = self.inner.state.borrow_mut();
        if let Some(fault) = state.fault.take() {
            return Err(fault);
        }
        if state.live >= self.inner.jobs {
            return Ok(None);
        }
        let kind = if state.implicit_free {
            state.implicit_free = false;
            Kind::Implicit
        } else if self.inner.fifo.try_acquire()? {
            Kind::Fifo
        } else {
            return Ok(None);
        };
        state.live += 1;
        Ok(Some(Grant {
            kind: Some(kind),
            inner: Rc::clone(&self.inner),
        }))
    }

    /// End a grant, reporting a FIFO write failure.
    pub(crate) fn give_back(&self, mut grant: Grant) -> io::Result<()> {
        match grant.kind.take() {
            Some(kind) => self.inner.put_back(kind),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capacity(tag: &str, jobs: u32) -> Capacity {
        let dir = xqua_test_support::scratch(&format!("engine-capacity-{tag}"));
        let fifo = Jobserver::create(&dir.join("jobserver.fifo"), jobs - 1).expect("fifo");
        Capacity::new(jobs, fifo)
    }

    /// Tokens in the FIFO right now (taken and written back).
    fn fifo_tokens(capacity: &Capacity) -> u32 {
        let fifo = &capacity.inner.fifo;
        let mut count = 0;
        while fifo.try_acquire().expect("acquire") {
            count += 1;
        }
        for _ in 0..count {
            fifo.release().expect("release");
        }
        count
    }

    fn kind(grant: &Grant) -> &Kind {
        grant.kind.as_ref().expect("live grant")
    }

    #[test]
    fn capacity_grants() {
        let capacity = capacity("grants", 4);
        assert_eq!(fifo_tokens(&capacity), 3);
        let mut grants: Vec<Grant> = (0..4)
            .map(|_| capacity.try_grant().expect("grant").expect("capacity"))
            .collect();
        assert_eq!(*kind(&grants[0]), Kind::Implicit);
        assert!(grants[1..].iter().all(|g| *kind(g) == Kind::Fifo));
        assert_eq!(capacity.live(), 4);
        assert_eq!(fifo_tokens(&capacity), 0);
        assert!(capacity.try_grant().expect("grant").is_none(), "fifth");

        // The implicit token comes back as the implicit token.
        capacity.give_back(grants.remove(0)).expect("give back");
        assert_eq!(capacity.live(), 3);
        assert_eq!(fifo_tokens(&capacity), 0);
        let again = capacity.try_grant().expect("grant").expect("implicit");
        assert_eq!(*kind(&again), Kind::Implicit);
        assert!(capacity.try_grant().expect("grant").is_none());

        // A FIFO grant restores the FIFO, given back or dropped.
        capacity.give_back(grants.remove(0)).expect("give back");
        assert_eq!((capacity.live(), fifo_tokens(&capacity)), (3, 1));
        drop(grants.remove(0));
        assert_eq!((capacity.live(), fifo_tokens(&capacity)), (2, 2));
        drop(again);
        drop(grants);
        assert_eq!((capacity.live(), fifo_tokens(&capacity)), (0, 3));
    }

    /// Ruling V5: tokens a nested client over-released never raise the
    /// bound above `jobs`.
    #[test]
    fn capacity_bound_ignores_extra_fifo_tokens() {
        let capacity = capacity("extra", 2);
        capacity.inner.fifo.release().expect("extra token");
        capacity.inner.fifo.release().expect("extra token");
        let _a = capacity.try_grant().expect("grant").expect("implicit");
        let _b = capacity.try_grant().expect("grant").expect("fifo");
        assert!(capacity.try_grant().expect("grant").is_none(), "third");
        assert_eq!(capacity.live(), 2);
    }
}
