//! `XQUA_SIM_SEED` overrides the seed when the macro runner gets none.
//!
//! These live in an integration test (its own crate) because `std::env::set_var`
//! is unsafe in edition 2024 and the library forbids unsafe code. `env_lock`
//! serializes the environment access within this test binary.

use xqua_rs::{
    DEFAULT_SEED_ENV, SimHandle,
    macros::__macro_support::{MacroRunError, MacroSimOptions, env_lock, run_std_sim_inner},
};

struct ClearEnv;

impl Drop for ClearEnv {
    fn drop(&mut self) {
        // SAFETY: `env_lock` serializes this binary's environment access.
        unsafe { std::env::remove_var(DEFAULT_SEED_ENV) };
    }
}

#[test]
fn seed_env_overrides_the_default() {
    let _guard = env_lock();
    let _clear = ClearEnv;
    // SAFETY: `env_lock` serializes this binary's environment access.
    unsafe { std::env::set_var(DEFAULT_SEED_ENV, "0x2a") };
    let overridden = run_std_sim_inner(
        MacroSimOptions {
            suite: "override",
            seed: Some(1),
            ..MacroSimOptions::default()
        },
        || async { SimHandle::current().seed().0 },
    )
    .unwrap();
    assert_eq!(overridden, 0x2a);
    // SAFETY: `env_lock` serializes this binary's environment access.
    unsafe { std::env::set_var(DEFAULT_SEED_ENV, "nope") };
    let err = run_std_sim_inner(MacroSimOptions::default(), || async {}).unwrap_err();
    let text = err.to_string();
    assert!(
        text.starts_with("xqua_sim invalid XQUA_SIM_SEED:"),
        "{text}"
    );
    assert!(matches!(err, MacroRunError::InvalidSeed(_)));
}
