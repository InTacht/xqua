//! Daemon auto-start and CI environment policy.

const CI_PRESENCE_VARS: &[(&str, &str)] = &[
    ("GITHUB_ACTIONS", "ci:GITHUB_ACTIONS"),
    ("BUILDKITE", "ci:BUILDKITE"),
    ("GITLAB_CI", "ci:GITLAB_CI"),
    ("CIRCLECI", "ci:CIRCLECI"),
    ("JENKINS_URL", "ci:JENKINS_URL"),
    ("TF_BUILD", "ci:TF_BUILD"),
];

/// Whether and how commands may auto-start or connect to `xquad`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonPolicy {
    /// Neither connect nor auto-start (`XQUA_NO_DAEMON` or `XQUA_DAEMON=0`).
    DisabledByEnv {
        /// Diagnostic reason tag.
        reason: &'static str,
    },
    /// Connect only if already running; never auto-start (`CI` or `daemon.enabled = false`).
    ConnectOnly {
        /// Diagnostic reason tag.
        reason: &'static str,
    },
    /// Auto-start `xquad` when not running.
    AutoStart,
}

fn ci_reason_with(get_env: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    if let Some(raw) = get_env("CI") {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
        {
            return Some("ci:CI");
        }
    }
    for &(var, reason) in CI_PRESENCE_VARS {
        if let Some(raw) = get_env(var)
            && !raw.trim().is_empty()
        {
            return Some(reason);
        }
    }
    None
}

fn is_truthy(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

fn is_falsy(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "0" || trimmed.eq_ignore_ascii_case("false") || trimmed.eq_ignore_ascii_case("no")
}

/// Evaluate the auto-start policy from process environment and `config`.
pub fn auto_start_policy(config: &xqua_home::Config) -> DaemonPolicy {
    auto_start_policy_with(config, |name| std::env::var(name).ok())
}

/// Evaluate the auto-start policy using an explicit environment lookup.
pub fn auto_start_policy_with(
    config: &xqua_home::Config,
    get_env: impl Fn(&str) -> Option<String>,
) -> DaemonPolicy {
    if get_env("XQUA_NO_DAEMON").as_deref().is_some_and(is_truthy) {
        return DaemonPolicy::DisabledByEnv {
            reason: "env:XQUA_NO_DAEMON",
        };
    }
    if let Some(val) = get_env("XQUA_DAEMON") {
        if is_falsy(&val) {
            return DaemonPolicy::DisabledByEnv {
                reason: "env:XQUA_DAEMON",
            };
        }
        if is_truthy(&val) {
            return DaemonPolicy::AutoStart;
        }
    }
    if let Some(reason) = ci_reason_with(&get_env) {
        return DaemonPolicy::ConnectOnly { reason };
    }
    if !config.daemon_enabled {
        return DaemonPolicy::ConnectOnly {
            reason: "config:daemon.enabled=false",
        };
    }
    DaemonPolicy::AutoStart
}

/// True when the current process environment and `config` permit auto-starting `xquad`.
pub fn should_auto_start(config: &xqua_home::Config) -> bool {
    matches!(auto_start_policy(config), DaemonPolicy::AutoStart)
}

/// True when any standard CI environment variable is active.
pub fn is_ci() -> bool {
    is_ci_with(|name| std::env::var(name).ok())
}

/// True when any standard CI environment variable is active under `get_env`.
pub fn is_ci_with(get_env: impl Fn(&str) -> Option<String>) -> bool {
    ci_reason_with(get_env).is_some()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn cfg(enabled: bool) -> xqua_home::Config {
        xqua_home::Config {
            daemon_enabled: enabled,
            ..Default::default()
        }
    }

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn test_policy_default_autostart() {
        assert_eq!(
            auto_start_policy_with(&cfg(true), env_map(&[])),
            DaemonPolicy::AutoStart
        );
        assert_eq!(
            auto_start_policy_with(&cfg(false), env_map(&[])),
            DaemonPolicy::ConnectOnly {
                reason: "config:daemon.enabled=false"
            }
        );
    }

    #[test]
    fn test_policy_no_daemon_and_daemon_kill_switch() {
        for v in ["1", "true", "TRUE", "yes", " YES "] {
            assert_eq!(
                auto_start_policy_with(&cfg(true), env_map(&[("XQUA_NO_DAEMON", v)])),
                DaemonPolicy::DisabledByEnv {
                    reason: "env:XQUA_NO_DAEMON"
                }
            );
            // XQUA_NO_DAEMON takes precedence even over XQUA_DAEMON=1.
            assert_eq!(
                auto_start_policy_with(
                    &cfg(true),
                    env_map(&[("XQUA_NO_DAEMON", v), ("XQUA_DAEMON", "1")]),
                ),
                DaemonPolicy::DisabledByEnv {
                    reason: "env:XQUA_NO_DAEMON"
                }
            );
        }
        for v in ["0", "false", "FALSE", "no", " No "] {
            assert_eq!(
                auto_start_policy_with(&cfg(true), env_map(&[("XQUA_DAEMON", v)])),
                DaemonPolicy::DisabledByEnv {
                    reason: "env:XQUA_DAEMON"
                }
            );
        }
        // Unrecognized XQUA_NO_DAEMON values do not disable.
        assert_eq!(
            auto_start_policy_with(&cfg(true), env_map(&[("XQUA_NO_DAEMON", "0")])),
            DaemonPolicy::AutoStart
        );
    }

    #[test]
    fn test_policy_explicit_xqua_daemon_overrides_ci_and_config() {
        for v in ["1", "true", "yes", "Yes"] {
            assert_eq!(
                auto_start_policy_with(
                    &cfg(false),
                    env_map(&[
                        ("XQUA_DAEMON", v),
                        ("CI", "true"),
                        ("GITHUB_ACTIONS", "true"),
                    ]),
                ),
                DaemonPolicy::AutoStart
            );
        }
    }

    #[test]
    fn test_policy_ci_detection() {
        for v in ["1", "true", "yes"] {
            assert!(is_ci_with(env_map(&[("CI", v)])));
            assert_eq!(
                auto_start_policy_with(&cfg(true), env_map(&[("CI", v)])),
                DaemonPolicy::ConnectOnly { reason: "ci:CI" }
            );
        }
        for v in ["", " ", "0", "false", "FALSE"] {
            assert!(!is_ci_with(env_map(&[("CI", v)])));
            assert_eq!(
                auto_start_policy_with(&cfg(true), env_map(&[("CI", v)])),
                DaemonPolicy::AutoStart
            );
        }
        for &(var, expected_reason) in CI_PRESENCE_VARS {
            assert!(is_ci_with(env_map(&[(var, "1")])));
            assert_eq!(
                auto_start_policy_with(&cfg(true), env_map(&[(var, "true")])),
                DaemonPolicy::ConnectOnly {
                    reason: expected_reason
                }
            );
            assert!(!is_ci_with(env_map(&[(var, "   ")])));
        }
        // CI=false combined with GITHUB_ACTIONS=true still detects CI.
        assert_eq!(
            auto_start_policy_with(
                &cfg(true),
                env_map(&[("CI", "false"), ("GITHUB_ACTIONS", "true")]),
            ),
            DaemonPolicy::ConnectOnly {
                reason: "ci:GITHUB_ACTIONS"
            }
        );
    }
}
