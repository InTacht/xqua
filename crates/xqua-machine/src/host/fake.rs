//! A host without users, for tests. It is strict: what a real host would refuse or
//! what must never happen is an error or a panic here.

use std::sync::{Mutex, MutexGuard, PoisonError};

use xqua_os::Error;

use super::*;

pub(crate) struct FakeHost {
    state: Mutex<State>,
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) now: u64,
    pub(crate) users: BTreeMap<String, FakeUser>,
    /// All requests that change something, as `request name`.
    pub(crate) calls: Vec<String>,
    pub(crate) facts: HostFacts,
    pub(crate) version: String,
    /// Requests that fail.
    pub(crate) broken: Vec<&'static str>,
    /// Makes every clean-up fail at this step.
    pub(crate) stuck: Option<String>,
    /// More runners than this at once are a bug of the caller.
    pub(crate) jobs: usize,
}

pub(crate) struct FakeUser {
    pub(crate) identity: UserIdentity,
    pub(crate) user: JobUser,
    pub(crate) xcode: Option<String>,
}

impl FakeHost {
    /// A host on which setup made `users`.
    pub(crate) fn new(users: Vec<UserIdentity>, jobs: usize, now: u64) -> Self {
        let users = users.into_iter().map(|identity| {
            let user = FakeUser {
                identity,
                user: JobUser {
                    phase: Phase::Empty,
                    allowed: false,
                    problem: None,
                },
                xcode: None,
            };
            (user.identity.system_name(), user)
        });
        Self {
            state: Mutex::new(State {
                now,
                users: users.collect(),
                facts: HostFacts {
                    free_bytes: Some(100 << 30),
                    network_checked_at: Some(now),
                    tools_read_only: Some(true),
                },
                version: env!("CARGO_PKG_VERSION").to_string(),
                jobs,
                ..State::default()
            }),
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Note the request and give its user to `act`.
    fn call(
        &self,
        request: &'static str,
        name: &str,
        act: impl FnOnce(&mut FakeUser, u64),
    ) -> Result<()> {
        let mut state = self.state();
        state.calls.push(format!("{request} {name}"));
        if state.broken.contains(&request) {
            let message = format!("{request} is broken");
            return Err(Error::operational("machine.fake", message));
        }
        let now = state.now;
        match state.users.get_mut(name) {
            Some(user) => act(user, now),
            None => return Err(Error::invariant("machine.unknown_user", name)),
        }
        let alive = |user: &&FakeUser| user.user.phase == Phase::Alive;
        let running = state.users.values().filter(alive).count();
        assert!(running <= state.jobs, "more jobs than allowed");
        Ok(())
    }
}

impl JobHost for FakeHost {
    fn prepare(&self, user: &UserIdentity) -> Result<()> {
        self.call("prepare", &user.system_name(), |user, now| {
            let phase = &user.user.phase;
            assert!(matches!(phase, Phase::Empty | Phase::Ready(_)), "{phase:?}");
            user.user.phase = Phase::Ready(now);
            user.user.allowed = false;
        })
    }

    fn start(&self, name: &str, registration: &Secret, xcode: Option<&str>) -> Result<()> {
        assert!(!registration.expose().is_empty());
        self.call("start", name, |user, _| {
            let phase = &user.user.phase;
            assert!(
                matches!(phase, Phase::Ready(_)),
                "one job per home: {phase:?}"
            );
            user.user.phase = Phase::Alive;
            user.xcode = xcode.map(String::from);
        })
    }

    fn allow(&self, name: &str) -> Result<()> {
        self.call("allow", name, |user, _| user.user.allowed = true)
    }

    fn promote(&self, name: &str) -> Result<()> {
        self.call("promote", name, |user, _| {
            assert_eq!(user.user.phase, Phase::Ended, "the job must have ended");
            user.user.phase = Phase::Promoting;
        })
    }

    fn clean(&self, name: &str) -> Result<()> {
        let stuck = self.state().stuck.clone();
        self.call("clean", name, |user, _| {
            user.user.phase = stuck.map_or(Phase::Empty, Phase::Blocked);
        })
    }

    fn status(&self) -> Result<HostStatus> {
        let state = self.state();
        if state.broken.contains(&"status") {
            return Err(Error::operational("machine.fake", "status is broken"));
        }
        let users = state.users.iter();
        Ok(HostStatus {
            version: state.version.clone(),
            users: users.map(|(n, u)| (n.clone(), u.user.clone())).collect(),
            facts: state.facts.clone(),
        })
    }
}

#[test]
fn fake_host_acts_only_on_its_own_users() {
    let user = |slot| UserIdentity {
        source: crate::Source::Gh,
        trust: crate::Trust::Public,
        org: "o".to_string(),
        slot,
    };
    let host = FakeHost::new(vec![user(1)], 1, 7);
    let (own, foreign) = (user(1).system_name(), user(2).system_name());
    let secret = Secret::new("registration");
    let unknown = [
        host.prepare(&user(2)),
        host.start(&foreign, &secret, None),
        host.allow(&foreign),
        host.promote(&foreign),
        host.clean(&foreign),
    ];
    for result in unknown {
        assert_eq!(result.expect_err("unknown").code, "machine.unknown_user");
    }
    let phase = || host.status().expect("status").users[&own].phase.clone();
    host.prepare(&user(1)).expect("prepare");
    assert_eq!(phase(), Phase::Ready(7));
    host.start(&own, &secret, None).expect("start");
    assert_eq!(phase(), Phase::Alive);
    host.clean(&own).expect("clean");
    assert_eq!(phase(), Phase::Empty);
    assert!(!host.state().calls.concat().contains("registration"));
}
