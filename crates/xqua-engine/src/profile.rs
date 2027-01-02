//! Profile resolution, cargo 1.97.1's rules: built-in `dev` or `release`
//! (via `inherits` chain for `test`, `bench`, and custom profiles), the root
//! `[profile.<p>]` chain from ancestor down to child, then for a for_host unit
//! the reset (opt-level 0, codegen-units unset, debuginfo deferred, panic
//! unwind) and `build-override`, then `package."*"` for packages that are not
//! workspace members, then `package.<name>`. `strip` is decided from the
//! effective root profile's debuginfo before the reset.

use std::collections::BTreeSet;

use xqua_eco_rust::build_manifest::{Lto, ProfileToml, Profiles};

use crate::Mode;

const MAX_PROFILE_DEPTH: usize = 16;

/// `dev`, `release`, `test`, `bench`, or a custom profile name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum ProfileName {
    Dev,
    Release,
    Test,
    Bench,
    Custom(String),
}

impl ProfileName {
    /// Resolve the profile name from CLI flags.
    pub(crate) fn from_cli(mode: Mode, release: bool, profile: Option<&str>) -> Self {
        match profile {
            Some(name) => Self::from_name(name),
            None => match (mode, release) {
                (Mode::Bench, _) => ProfileName::Bench,
                (Mode::Test, false) => ProfileName::Test,
                (Mode::Test, true) => ProfileName::Bench,
                (_, false) => ProfileName::Dev,
                (_, true) => ProfileName::Release,
            },
        }
    }

    fn from_name(name: &str) -> Self {
        match name {
            "dev" => ProfileName::Dev,
            "release" => ProfileName::Release,
            "test" => ProfileName::Test,
            "bench" => ProfileName::Bench,
            custom => ProfileName::Custom(custom.to_owned()),
        }
    }

    /// The artifact directory below the engine dir and `target/[<triple>/]`.
    pub(crate) fn dir(&self) -> &str {
        match self {
            ProfileName::Dev | ProfileName::Test => "debug",
            ProfileName::Release | ProfileName::Bench => "release",
            ProfileName::Custom(name) => name.as_str(),
        }
    }

    /// The TOML `[profile.<name>]` spelling.
    pub(crate) fn as_str(&self) -> &str {
        match self {
            ProfileName::Dev => "dev",
            ProfileName::Release => "release",
            ProfileName::Test => "test",
            ProfileName::Bench => "bench",
            ProfileName::Custom(name) => name.as_str(),
        }
    }
}

/// One resolved profile. Equal values are one unit identity component.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Profile {
    pub(crate) name: ProfileName,
    /// True when the root built-in ancestor is `release`, false when `dev`.
    pub(crate) base_release: bool,
    pub(crate) opt_level: String,
    /// rustc's spelling: `0`, `1`, `2`, `line-tables-only`, ...
    pub(crate) debuginfo: String,
    /// True while a for_host unit's debuginfo awaits the sharing pass.
    pub(crate) debuginfo_deferred: bool,
    pub(crate) debug_assertions: bool,
    pub(crate) overflow_checks: bool,
    pub(crate) codegen_units: Option<u32>,
    pub(crate) lto: LtoSetting,
    pub(crate) panic: String,
    pub(crate) strip: String,
}

/// The profile's `lto` value as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum LtoSetting {
    False,
    Off,
    True,
    Fat,
    Thin,
}

impl From<Lto> for LtoSetting {
    fn from(value: Lto) -> Self {
        match value {
            Lto::False => LtoSetting::False,
            Lto::Off => LtoSetting::Off,
            Lto::True => LtoSetting::True,
            Lto::Fat => LtoSetting::Fat,
            Lto::Thin => LtoSetting::Thin,
        }
    }
}

impl Profile {
    fn builtin(name: ProfileName, base_release: bool) -> Self {
        let dev = !base_release;
        Profile {
            name,
            base_release,
            opt_level: if dev { "0" } else { "3" }.to_string(),
            debuginfo: if dev { "2" } else { "0" }.to_string(),
            debuginfo_deferred: false,
            debug_assertions: dev,
            overflow_checks: dev,
            codegen_units: None,
            lto: LtoSetting::False,
            panic: "unwind".to_string(),
            strip: "none".to_string(),
        }
    }

    fn apply(&mut self, toml: &ProfileToml) {
        if let Some(value) = &toml.opt_level {
            self.opt_level = value.clone();
        }
        if let Some(value) = &toml.debug {
            self.debuginfo = value.clone();
            self.debuginfo_deferred = false;
        }
        if let Some(value) = toml.debug_assertions {
            self.debug_assertions = value;
        }
        if let Some(value) = toml.overflow_checks {
            self.overflow_checks = value;
        }
        if let Some(value) = toml.codegen_units {
            self.codegen_units = Some(value);
        }
        if let Some(value) = toml.lto {
            self.lto = value.into();
        }
        if let Some(value) = &toml.panic {
            self.panic = value.clone();
        }
        if let Some(value) = &toml.strip {
            self.strip = value.clone();
        }
    }

    /// True when debuginfo is emitted.
    pub(crate) fn debuginfo_on(&self) -> bool {
        self.debuginfo != "0"
    }

    /// Cargo's `PROFILE` environment variable for `build.rs`: `"release"` when
    /// the root built-in ancestor is `release`, else `"debug"`.
    pub(crate) fn cargo_profile_env(&self) -> &'static str {
        if self.base_release {
            "release"
        } else {
            "debug"
        }
    }

    /// The profile as `-C metadata` hashes it. `test` and `bench` keep `dev`'s
    /// and `release`'s spelling, so a dependency whose settings match is one
    /// compile across `build` and `test`, as in cargo. A profile with LTO keeps
    /// its own name: the same unit gets other LTO flags below a test root.
    pub(crate) fn identity(&self) -> Profile {
        let mut out = self.clone();
        if self.lto == LtoSetting::False {
            out.name = match out.name {
                ProfileName::Test => ProfileName::Dev,
                ProfileName::Bench => ProfileName::Release,
                other => other,
            };
        }
        out
    }

    /// The part of a parent lib unit's profile a build-script run carries:
    /// its name, ancestor release flag, opt-level, debuginfo, and
    /// debug-assertions.
    pub(crate) fn run_subset(&self) -> Profile {
        let mut out = Profile::builtin(self.name.clone(), self.base_release);
        out.opt_level = self.opt_level.clone();
        out.debuginfo = self.debuginfo.clone();
        out.debuginfo_deferred = self.debuginfo_deferred;
        out.debug_assertions = self.debug_assertions;
        out.overflow_checks = false;
        out.strip = String::new();
        out
    }
}

/// The tables that apply to `name`, the most general first, and whether they come from
/// `release`.
pub(crate) fn chain<'a>(
    profiles: &'a Profiles,
    name: &ProfileName,
) -> (bool, Vec<&'a ProfileToml>) {
    let mut rev: Vec<&'a ProfileToml> = Vec::new();
    let mut visited: BTreeSet<ProfileName> = BTreeSet::new();
    let mut cur = name.clone();
    loop {
        if rev.len() >= MAX_PROFILE_DEPTH || !visited.insert(cur.clone()) {
            break;
        }
        let toml = match &cur {
            ProfileName::Dev => {
                rev.push(&profiles.dev);
                return (false, rev.into_iter().rev().collect());
            }
            ProfileName::Release => {
                rev.push(&profiles.release);
                return (true, rev.into_iter().rev().collect());
            }
            ProfileName::Test => &profiles.test,
            ProfileName::Bench => &profiles.bench,
            ProfileName::Custom(custom) => match profiles.custom.get(custom) {
                Some(t) => t,
                None => break,
            },
        };
        rev.push(toml);
        let parent = match (&cur, toml.inherits.as_deref()) {
            (ProfileName::Test, None) => ProfileName::Dev,
            (ProfileName::Bench, None) => ProfileName::Release,
            (_, Some(parent_name)) => ProfileName::from_name(parent_name),
            (ProfileName::Custom(_), None) => break,
            (ProfileName::Dev | ProfileName::Release, _) => unreachable!(),
        };
        cur = parent;
    }
    let fallback_release = matches!(name, ProfileName::Release | ProfileName::Bench);
    (fallback_release, rev.into_iter().rev().collect())
}

/// Resolve the profile of one unit.
pub(crate) fn resolve(
    profiles: &Profiles,
    name: &ProfileName,
    package: &str,
    member: bool,
    for_host: bool,
) -> Profile {
    let (base_release, chain) = chain(profiles, name);
    let mut profile = Profile::builtin(name.clone(), base_release);
    for toml in &chain {
        profile.apply(toml);
    }
    // `strip` is decided before the reset: unset strip with no debuginfo in
    // the effective root profile strips debuginfo on every unit, host units
    // included.
    let strip_explicit = chain.iter().any(|toml| toml.strip.is_some());
    if !strip_explicit && !profile.debuginfo_on() {
        profile.strip = "debuginfo".to_string();
    }
    if for_host {
        profile.opt_level = "0".to_string();
        profile.codegen_units = None;
        profile.debuginfo_deferred = true;
        profile.panic = "unwind".to_string();
        for toml in &chain {
            if let Some(over) = &toml.build_override {
                profile.apply(over);
            }
        }
    }
    if !member {
        for toml in &chain {
            if let Some(star) = toml.package.get("*") {
                profile.apply(star);
            }
        }
    }
    for toml in &chain {
        if let Some(own) = toml.package.get(package) {
            profile.apply(own);
        }
    }
    profile
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toml(opt: Option<&str>) -> ProfileToml {
        ProfileToml {
            opt_level: opt.map(str::to_string),
            ..ProfileToml::default()
        }
    }

    #[test]
    fn test_profile_flags() {
        let mut profiles = Profiles::default();
        profiles.release.codegen_units = Some(1);
        profiles.release.lto = Some(Lto::Fat);
        // Release target unit: opt 3, cgu 1, strip from debuginfo 0.
        let target = resolve(&profiles, &ProfileName::Release, "a", true, false);
        assert_eq!(target.opt_level, "3");
        assert_eq!(target.codegen_units, Some(1));
        assert_eq!(target.strip, "debuginfo");
        assert!(target.base_release);
        assert_eq!(target.cargo_profile_env(), "release");
        // Release host unit: reset opt-level and codegen-units, strip kept.
        let host = resolve(&profiles, &ProfileName::Release, "a", true, true);
        assert_eq!(host.opt_level, "0");
        assert_eq!(host.codegen_units, None);
        assert!(host.debuginfo_deferred);
        assert_eq!(host.strip, "debuginfo");
        assert!(!host.debug_assertions);
        // build-override applies to host units only; a package override beats it.
        profiles.dev.build_override = Some(Box::new(toml(Some("1"))));
        profiles
            .dev
            .package
            .insert("b".to_string(), toml(Some("3")));
        profiles
            .dev
            .package
            .insert("*".to_string(), toml(Some("2")));
        assert_eq!(
            resolve(&profiles, &ProfileName::Dev, "x", true, true).opt_level,
            "1"
        );
        assert_eq!(
            resolve(&profiles, &ProfileName::Dev, "b", true, true).opt_level,
            "3"
        );
        // package."*" applies to non-members only.
        assert_eq!(
            resolve(&profiles, &ProfileName::Dev, "x", true, false).opt_level,
            "0"
        );
        assert_eq!(
            resolve(&profiles, &ProfileName::Dev, "x", false, false).opt_level,
            "2"
        );
        // Dev keeps debuginfo, so nothing is stripped.
        let dev = resolve(&profiles, &ProfileName::Dev, "x", true, false);
        assert_eq!(dev.strip, "none");
        assert!(!dev.base_release);
        assert_eq!(dev.cargo_profile_env(), "debug");
    }

    #[test]
    fn test_profile_test_bench_inheritance() {
        assert_eq!(ProfileName::Dev.dir(), "debug");
        assert_eq!(ProfileName::Test.dir(), "debug");
        assert_eq!(ProfileName::Release.dir(), "release");
        assert_eq!(ProfileName::Bench.dir(), "release");
        assert_eq!(ProfileName::Custom("web".into()).dir(), "web");
        assert_eq!(ProfileName::Dev.as_str(), "dev");
        assert_eq!(ProfileName::Release.as_str(), "release");
        assert_eq!(ProfileName::Test.as_str(), "test");
        assert_eq!(ProfileName::Bench.as_str(), "bench");
        assert_eq!(ProfileName::Custom("web".into()).as_str(), "web");

        assert_eq!(
            ProfileName::from_cli(Mode::Build, false, None),
            ProfileName::Dev
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Build, true, None),
            ProfileName::Release
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Test, false, None),
            ProfileName::Test
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Test, true, None),
            ProfileName::Bench
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Test, false, Some("web")),
            ProfileName::Custom("web".into())
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Test, false, Some("release")),
            ProfileName::Release
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Rustc, false, None),
            ProfileName::Dev
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Rustc, true, None),
            ProfileName::Release
        );
        assert_eq!(
            ProfileName::from_cli(Mode::Rustc, false, Some("web")),
            ProfileName::Custom("web".into())
        );

        let mut thin_profiles = Profiles::default();
        thin_profiles.release.lto = Some(Lto::Thin);
        let thin = resolve(&thin_profiles, &ProfileName::Release, "a", true, false);
        assert_eq!(thin.lto, LtoSetting::Thin);

        let mut profiles = Profiles::default();
        profiles.dev.opt_level = Some("1".to_string());
        profiles.dev.build_override = Some(Box::new(toml(Some("2"))));
        profiles.test.debug = Some("1".to_string());
        let p = resolve(&profiles, &ProfileName::Test, "a", true, false);
        assert_eq!(p.name, ProfileName::Test);
        assert_eq!(p.opt_level, "1");
        assert_eq!(p.debuginfo, "1");
        assert_eq!(p.strip, "none");
        assert!(!p.base_release);
        assert_eq!(p.cargo_profile_env(), "debug");
        let h = resolve(&profiles, &ProfileName::Test, "a", true, true);
        assert_eq!(h.opt_level, "2");

        // Test inheriting from release gets release defaults and strip=debuginfo.
        profiles.test.inherits = Some("release".to_string());
        profiles.test.debug = None;
        profiles.release.codegen_units = Some(1);
        let tr = resolve(&profiles, &ProfileName::Test, "a", true, false);
        assert_eq!(tr.name, ProfileName::Test);
        assert_eq!(tr.opt_level, "3");
        assert_eq!(tr.codegen_units, Some(1));
        assert_eq!(tr.debuginfo, "0");
        assert_eq!(tr.strip, "debuginfo");
        assert!(!tr.debug_assertions);
        assert!(tr.base_release);
        assert_eq!(tr.cargo_profile_env(), "release");

        // Bench inheriting from test -> release chains all three.
        profiles.bench.inherits = Some("test".to_string());
        profiles.bench.opt_level = Some("s".to_string());
        let bt = resolve(&profiles, &ProfileName::Bench, "a", true, false);
        assert_eq!(bt.name, ProfileName::Bench);
        assert_eq!(bt.opt_level, "s");
        assert_eq!(bt.codegen_units, Some(1));
        assert!(bt.base_release);
    }

    #[test]
    fn test_custom_profile_inheritance_and_cycle_guard() {
        let mut profiles = Profiles::default();
        profiles.release.codegen_units = Some(1);
        profiles.custom.insert(
            "web".to_string(),
            ProfileToml {
                inherits: Some("release".to_string()),
                opt_level: Some("z".to_string()),
                lto: Some(Lto::True),
                panic: Some("abort".to_string()),
                ..ProfileToml::default()
            },
        );
        profiles.custom.insert(
            "web-small".to_string(),
            ProfileToml {
                inherits: Some("web".to_string()),
                strip: Some("symbols".to_string()),
                ..ProfileToml::default()
            },
        );

        let web = resolve(
            &profiles,
            &ProfileName::Custom("web".into()),
            "app",
            true,
            false,
        );
        assert_eq!(web.name, ProfileName::Custom("web".into()));
        assert!(web.base_release);
        assert_eq!(web.cargo_profile_env(), "release");
        assert_eq!(web.opt_level, "z");
        assert_eq!(web.codegen_units, Some(1));
        assert_eq!(web.lto, LtoSetting::True);
        assert_eq!(web.panic, "abort");
        assert_eq!(web.strip, "debuginfo");

        let host_web = resolve(
            &profiles,
            &ProfileName::Custom("web".into()),
            "app",
            true,
            true,
        );
        assert_eq!(host_web.opt_level, "0");
        assert_eq!(host_web.panic, "unwind");
        assert!(host_web.base_release);

        let run_sub = web.run_subset();
        assert_eq!(run_sub.name, ProfileName::Custom("web".into()));
        assert!(run_sub.base_release);
        assert_eq!(run_sub.cargo_profile_env(), "release");

        let small = resolve(
            &profiles,
            &ProfileName::Custom("web-small".into()),
            "app",
            true,
            false,
        );
        assert_eq!(small.opt_level, "z");
        assert_eq!(small.strip, "symbols");
        assert!(small.base_release);

        // Cycle terminates safely without hanging.
        let mut cyclic = Profiles::default();
        cyclic.custom.insert(
            "a".to_string(),
            ProfileToml {
                inherits: Some("b".to_string()),
                ..ProfileToml::default()
            },
        );
        cyclic.custom.insert(
            "b".to_string(),
            ProfileToml {
                inherits: Some("a".to_string()),
                ..ProfileToml::default()
            },
        );
        let p = resolve(
            &cyclic,
            &ProfileName::Custom("a".into()),
            "app",
            true,
            false,
        );
        assert_eq!(p.name, ProfileName::Custom("a".into()));
    }
}
