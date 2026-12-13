//! Compile capacity of one engine run.
//!
//! A run may have `jobs` unit processes alive: its own implicit token (the
//! one every jobserver client holds by existing) plus the `jobs - 1` tokens
//! of its jobserver (FIFO on Unix, named semaphore on Windows). A dispatched
//! unit holds exactly one [`Grant`] until its dispatch ends.

#[cfg(not(windows))]
use std::path::PathBuf;
use std::{cell::RefCell, io, path::Path, rc::Rc};

use xqua_os::Jobserver;

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Implicit,
    Jobserver,
}

#[derive(Debug)]
enum Spec {
    #[cfg(not(windows))]
    Fifo(PathBuf),
    #[cfg(windows)]
    Semaphore(String),
}

#[derive(Debug)]
struct State {
    implicit_free: bool,
    live: u32,
    /// A jobserver token a dropped grant could not write back.
    fault: Option<io::Error>,
}

#[derive(Debug)]
struct Inner {
    jobs: u32,
    spec: Option<Spec>,
    jobserver: RefCell<Option<Jobserver>>,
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
            Kind::Jobserver => self
                .jobserver
                .borrow()
                .as_ref()
                .expect("jobserver token")
                .release(),
        }
    }
}

/// One unit's right to run a process: the run's implicit token or one jobserver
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

/// The run's grants. Owns the jobserver, which is cleaned up once the capacity
/// and every grant are gone.
#[derive(Debug, Clone)]
pub(crate) struct Capacity {
    inner: Rc<Inner>,
}

impl Capacity {
    /// `jobserver` was created with `jobs - 1` tokens. Production runs use
    /// [`Capacity::pending`] and create the jobserver on the first job.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(jobs: u32, jobserver: Jobserver) -> Self {
        Capacity {
            inner: Rc::new(Inner {
                jobs,
                spec: None,
                jobserver: RefCell::new(Some(jobserver)),
                state: RefCell::new(State {
                    implicit_free: true,
                    live: 0,
                    fault: None,
                }),
            }),
        }
    }

    /// No OS jobserver until [`Capacity::ensure_jobserver`]. A warm no-op
    /// never calls it.
    pub(crate) fn pending(engine_dir: &Path, enginekey: &str, jobs: u32) -> Self {
        #[cfg(windows)]
        let spec = {
            let _ = engine_dir;
            let rand = xqua_os::random_16_hex()
                .map(|h| h[..8].to_string())
                .unwrap_or_else(|_| format!("{:08x}", std::process::id()));
            Spec::Semaphore(format!("xqua-js-{enginekey}-{rand}"))
        };
        #[cfg(not(windows))]
        let spec = {
            let _ = enginekey;
            Spec::Fifo(engine_dir.join("jobserver.fifo"))
        };
        Capacity {
            inner: Rc::new(Inner {
                jobs,
                spec: Some(spec),
                jobserver: RefCell::new(None),
                state: RefCell::new(State {
                    implicit_free: true,
                    live: 0,
                    fault: None,
                }),
            }),
        }
    }

    /// `CARGO_MAKEFLAGS` value naming this run's jobserver.
    pub(crate) fn auth_flags(&self) -> String {
        if let Some(js) = self.inner.jobserver.borrow().as_ref() {
            return format!("-j --jobserver-auth={}", js.auth());
        }
        match self.inner.spec.as_ref().expect("pending jobserver spec") {
            #[cfg(not(windows))]
            Spec::Fifo(path) => format!("-j --jobserver-auth=fifo:{}", path.display()),
            #[cfg(windows)]
            Spec::Semaphore(name) => format!("-j --jobserver-auth={name}"),
        }
    }

    /// `"fifo"` on Unix, `"semaphore"` on Windows.
    pub(crate) fn kind(&self) -> &'static str {
        if let Some(js) = self.inner.jobserver.borrow().as_ref() {
            return js.kind();
        }
        match self.inner.spec.as_ref().expect("pending jobserver spec") {
            #[cfg(not(windows))]
            Spec::Fifo(_) => "fifo",
            #[cfg(windows)]
            Spec::Semaphore(_) => "semaphore",
        }
    }

    /// Create the jobserver with `jobs - 1` tokens. A second call does nothing.
    pub(crate) fn ensure_jobserver(&self) -> io::Result<()> {
        if self.inner.jobserver.borrow().is_some() {
            return Ok(());
        }
        let tokens = self.inner.jobs.saturating_sub(1);
        let js = match self.inner.spec.as_ref().expect("pending jobserver spec") {
            #[cfg(not(windows))]
            Spec::Fifo(path) => {
                let _ = std::fs::remove_file(path);
                Jobserver::create(path, tokens)?
            }
            #[cfg(windows)]
            Spec::Semaphore(name) => Jobserver::create_named(name, tokens as usize)?,
        };
        *self.inner.jobserver.borrow_mut() = Some(js);
        Ok(())
    }

    /// Grants not yet returned.
    pub(crate) fn live(&self) -> u32 {
        self.inner.state.borrow().live
    }

    /// The implicit token first, else one jobserver token, else `None`. Never
    /// more than `jobs` live, whatever the jobserver holds: a nested client can
    /// write back more tokens than it took.
    pub(crate) fn try_grant(&self) -> io::Result<Option<Grant>> {
        {
            let mut state = self.inner.state.borrow_mut();
            if let Some(fault) = state.fault.take() {
                return Err(fault);
            }
            if state.live >= self.inner.jobs {
                return Ok(None);
            }
            if state.implicit_free {
                state.implicit_free = false;
                state.live += 1;
                return Ok(Some(Grant {
                    kind: Some(Kind::Implicit),
                    inner: Rc::clone(&self.inner),
                }));
            }
        }
        self.ensure_jobserver()?;
        let acquired = self
            .inner
            .jobserver
            .borrow()
            .as_ref()
            .expect("jobserver")
            .try_acquire()?;
        let mut state = self.inner.state.borrow_mut();
        if let Some(fault) = state.fault.take() {
            if acquired {
                self.inner
                    .jobserver
                    .borrow()
                    .as_ref()
                    .expect("jobserver")
                    .release()?;
            }
            return Err(fault);
        }
        if state.live >= self.inner.jobs || !acquired {
            if acquired {
                self.inner
                    .jobserver
                    .borrow()
                    .as_ref()
                    .expect("jobserver")
                    .release()?;
            }
            return Ok(None);
        }
        state.live += 1;
        Ok(Some(Grant {
            kind: Some(Kind::Jobserver),
            inner: Rc::clone(&self.inner),
        }))
    }

    /// End a grant, reporting a jobserver release failure.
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
        #[cfg(windows)]
        let js = {
            let rand = xqua_os::random_16_hex()
                .map(|h| h[..8].to_string())
                .unwrap_or_else(|_| format!("{:08x}", std::process::id()));
            Jobserver::create_named(&format!("xqua-js-test-{tag}-{rand}"), (jobs - 1) as usize)
                .expect("jobserver")
        };
        #[cfg(not(windows))]
        let js = {
            let dir = xqua_test_support::scratch(&format!("engine-capacity-{tag}"));
            Jobserver::create(&dir.join("jobserver.fifo"), jobs - 1).expect("fifo")
        };
        Capacity::new(jobs, js)
    }

    /// Tokens in the jobserver right now (taken and written back).
    fn jobserver_tokens(capacity: &Capacity) -> u32 {
        let js = capacity.inner.jobserver.borrow();
        let js = js.as_ref().expect("jobserver");
        let mut count = 0;
        while js.try_acquire().expect("acquire") {
            count += 1;
        }
        for _ in 0..count {
            js.release().expect("release");
        }
        count
    }

    fn kind(grant: &Grant) -> &Kind {
        grant.kind.as_ref().expect("live grant")
    }

    #[test]
    fn capacity_grants() {
        let capacity = capacity("grants", 4);
        assert_eq!(jobserver_tokens(&capacity), 3);
        let mut grants: Vec<Grant> = (0..4)
            .map(|_| capacity.try_grant().expect("grant").expect("capacity"))
            .collect();
        assert_eq!(*kind(&grants[0]), Kind::Implicit);
        assert!(grants[1..].iter().all(|g| *kind(g) == Kind::Jobserver));
        assert_eq!(capacity.live(), 4);
        assert_eq!(jobserver_tokens(&capacity), 0);
        assert!(capacity.try_grant().expect("grant").is_none(), "fifth");

        // The implicit token comes back as the implicit token.
        capacity.give_back(grants.remove(0)).expect("give back");
        assert_eq!(capacity.live(), 3);
        assert_eq!(jobserver_tokens(&capacity), 0);
        let again = capacity.try_grant().expect("grant").expect("implicit");
        assert_eq!(*kind(&again), Kind::Implicit);
        assert!(capacity.try_grant().expect("grant").is_none());

        // A jobserver grant restores the jobserver, given back or dropped.
        capacity.give_back(grants.remove(0)).expect("give back");
        assert_eq!((capacity.live(), jobserver_tokens(&capacity)), (3, 1));
        drop(grants.remove(0));
        assert_eq!((capacity.live(), jobserver_tokens(&capacity)), (2, 2));
        drop(again);
        drop(grants);
        assert_eq!((capacity.live(), jobserver_tokens(&capacity)), (0, 3));
    }

    /// Tokens a nested client over-released never raise the
    /// bound above `jobs`.
    #[test]
    fn capacity_bound_ignores_extra_jobserver_tokens() {
        let capacity = capacity("extra", 2);
        {
            let js = capacity.inner.jobserver.borrow();
            let js = js.as_ref().expect("jobserver");
            js.release().expect("extra token");
            js.release().expect("extra token");
        }
        let _a = capacity.try_grant().expect("grant").expect("implicit");
        let _b = capacity.try_grant().expect("grant").expect("jobserver");
        assert!(capacity.try_grant().expect("grant").is_none(), "third");
        assert_eq!(capacity.live(), 2);
    }

    #[test]
    fn capacity_pending_kind_and_auth() {
        let dir = xqua_test_support::scratch("engine-capacity-pending");
        let cap = Capacity::pending(&dir, "0123456789abcdef", 2);
        if cfg!(windows) {
            assert_eq!(cap.kind(), "semaphore");
            assert!(
                cap.auth_flags()
                    .starts_with("-j --jobserver-auth=xqua-js-0123456789abcdef-")
            );
        } else {
            assert_eq!(cap.kind(), "fifo");
            assert_eq!(
                cap.auth_flags(),
                format!(
                    "-j --jobserver-auth=fifo:{}",
                    dir.join("jobserver.fifo").display()
                )
            );
        }
    }
}
