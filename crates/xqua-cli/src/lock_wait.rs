//! How long an `xqua` below `xqua task run` waits for the build lock of a checkout.
//!
//! The tasks of a wave run side by side, and `xqua test` holds the lock for its whole
//! run. The 120 s of a command that a person started are too short there, so the task
//! runner hands a longer wait down in the environment. `main` takes it out of the
//! environment: a program that runs while this process holds a lock never gets it.
//! `xqua exec` holds none while its program runs, and passes it on.

use std::{collections::BTreeMap, ffi::OsString, sync::OnceLock};

use xqua_build::IN_ACTION_ENV;

/// Seconds to wait for the build lock of a checkout.
const LOCK_WAIT_ENV: &str = "XQUA_LOCK_WAIT";

/// `--lock-timeout` when it is not given.
pub(crate) const DEFAULT_SECS: u64 = 120;

/// A task has no time limit, so this bounds the wait if the holder never ends. A larger
/// value in the environment counts as this one.
const TASK_SECS: u64 = 60 * 60;

static INHERITED: OnceLock<u64> = OnceLock::new();
static EXPLICIT: OnceLock<u64> = OnceLock::new();

/// Take the wait of an outer `xqua task run` out of the environment. `main` calls this
/// before the process has a second thread or a child.
pub(crate) fn take() {
    let value = xqua_os::take_env(LOCK_WAIT_ENV);
    if let Some(secs) = value.as_ref().and_then(parse) {
        let _ = INHERITED.set(secs);
    }
}

fn parse(value: &OsString) -> Option<u64> {
    let secs: u64 = value.to_str()?.parse().ok()?;
    Some(secs.min(TASK_SECS))
}

/// Remember a `--lock-timeout` that the caller gave.
pub(crate) fn set_explicit(secs: Option<u64>) {
    if let Some(secs) = secs {
        let _ = EXPLICIT.set(secs);
    }
}

/// The `--lock-timeout` that the caller gave.
pub(crate) fn explicit() -> Option<u64> {
    EXPLICIT.get().copied()
}

/// The wait of this process for the build lock, if it is not `--lock-timeout`.
pub(crate) fn checkout_wait_ns() -> Option<u64> {
    let inherited = INHERITED.get().filter(|_| explicit().is_none())?;
    Some(inherited.saturating_mul(1_000_000_000))
}

/// Give the program of a task that is not cached the wait for its `xqua` commands,
/// unless the task sets one itself.
pub(crate) fn hand_to_task(env: &mut BTreeMap<String, String>) {
    if xqua_os::env_get(env, LOCK_WAIT_ENV).is_some() {
        return;
    }
    let below_holder = xqua_os::in_suite() || std::env::var_os(IN_ACTION_ENV).is_some();
    let secs = for_task(explicit(), INHERITED.get().copied(), below_holder);
    xqua_os::env_upsert(env, LOCK_WAIT_ENV, secs.to_string());
}

/// Give a program that runs without a lock of this process the wait that it got.
pub(crate) fn pass_on(env: &mut BTreeMap<String, String>) {
    if let Some(secs) = INHERITED.get() {
        xqua_os::env_upsert(env, LOCK_WAIT_ENV, secs.to_string());
    }
}

/// `below_holder`: a test suite or an action started this process, so an `xqua` that
/// waits for it may hold the lock. A long wait would only delay the error.
fn for_task(explicit: Option<u64>, inherited: Option<u64>, below_holder: bool) -> u64 {
    explicit.or(inherited).unwrap_or(if below_holder {
        DEFAULT_SECS
    } else {
        TASK_SECS
    })
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_SECS, TASK_SECS, for_task, parse};

    #[test]
    fn task_wait_prefers_the_caller() {
        assert_eq!(for_task(None, None, false), TASK_SECS);
        assert_eq!(for_task(None, None, true), DEFAULT_SECS);
        assert_eq!(for_task(None, Some(DEFAULT_SECS), false), DEFAULT_SECS);
        assert_eq!(for_task(Some(5), Some(TASK_SECS), true), 5);
        assert_eq!(parse(&"50".into()), Some(50));
        assert_eq!(parse(&"3601".into()), Some(TASK_SECS));
        assert_eq!(parse(&"-1".into()), None);
    }
}
