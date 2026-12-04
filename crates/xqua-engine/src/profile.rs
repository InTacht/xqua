//! Profile resolution, cargo 1.97.1's rules: built-in `dev` or `release`
//! (via `inherits` chain for `test` and `bench`), the root `[profile.<p>]`
//! chain from ancestor down to child, then for a for_host unit the reset
//! (opt-level 0, codegen-units unset, debuginfo deferred) and `build-override`,
//! then `package."*"` for packages that are not workspace members, then
//! `package.<name>`. `strip` is decided from the effective root profile's
//! debuginfo before the reset.

use xqua_eco_rust::build_manifest::{Lto, ProfileToml, Profiles};

/// `dev`, `release`, `test`, or `bench`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum ProfileName {
    Dev,
    Release,
    Test,
    Bench,
}

impl ProfileName {
    /// The directory below the engine dir and cargo's `PROFILE`.
    pub(crate) fn dir(self) -> &'static str {
        match self {
            ProfileName::Dev | ProfileName::Test => "debug",
            ProfileName::Release | ProfileName::Bench => "release",
        }
    }
}

/// One resolved profile. Equal values are one unit identity component.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Profile {
    pub(crate) name: ProfileName,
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
}

impl From<Lto> for LtoSetting {
    fn from(value: Lto) -> Self {
        match value {
            Lto::False => LtoSetting::False,
            Lto::Off => LtoSetting::Off,
            Lto::True => LtoSetting::True,
            Lto::Fat => LtoSetting::Fat,
        }
    }
}

impl Profile {
    fn builtin(name: ProfileName) -> Self {
        let dev = matches!(name, ProfileName::Dev | ProfileName::Test);
        Profile {
            name,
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

    /// The part of a parent lib unit's profile a build-script run carries:
    /// its name, opt-level, debuginfo, and debug-assertions.
    pub(crate) fn run_subset(&self) -> Profile {
        let mut out = Profile::builtin(self.name);
        out.opt_level = self.opt_level.clone();
        out.debuginfo = self.debuginfo.clone();
        out.debuginfo_deferred = self.debuginfo_deferred;
        out.debug_assertions = self.debug_assertions;
        out.overflow_checks = false;
        out.strip = String::new();
        out
    }
}

fn chain<'a>(profiles: &'a Profiles, name: ProfileName) -> (ProfileName, Vec<&'a ProfileToml>) {
    let mut rev: Vec<&'a ProfileToml> = Vec::new();
    let mut visited = [false; 4];
    let mut cur = name;
    loop {
        let idx = cur as usize;
        if visited[idx] {
            break;
        }
        visited[idx] = true;
        let toml = match cur {
            ProfileName::Dev => &profiles.dev,
            ProfileName::Release => &profiles.release,
            ProfileName::Test => &profiles.test,
            ProfileName::Bench => &profiles.bench,
        };
        rev.push(toml);
        let parent = match (cur, toml.inherits.as_deref()) {
            (ProfileName::Dev, _) => return (ProfileName::Dev, rev.into_iter().rev().collect()),
            (ProfileName::Release, _) => {
                return (ProfileName::Release, rev.into_iter().rev().collect());
            }
            (ProfileName::Test, None | Some("dev")) => ProfileName::Dev,
            (ProfileName::Test, Some("release")) => ProfileName::Release,
            (ProfileName::Test, Some("bench")) => ProfileName::Bench,
            (ProfileName::Bench, None | Some("release")) => ProfileName::Release,
            (ProfileName::Bench, Some("dev")) => ProfileName::Dev,
            (ProfileName::Bench, Some("test")) => ProfileName::Test,
            _ => {
                let fallback = match cur {
                    ProfileName::Test => ProfileName::Dev,
                    ProfileName::Bench => ProfileName::Release,
                    other => other,
                };
                return (fallback, rev.into_iter().rev().collect());
            }
        };
        cur = parent;
    }
    let fallback = match name {
        ProfileName::Dev | ProfileName::Test => ProfileName::Dev,
        ProfileName::Release | ProfileName::Bench => ProfileName::Release,
    };
    (fallback, rev.into_iter().rev().collect())
}

/// Resolve the profile of one unit.
pub(crate) fn resolve(
    profiles: &Profiles,
    name: ProfileName,
    package: &str,
    member: bool,
    for_host: bool,
) -> Profile {
    let (base, chain) = chain(profiles, name);
    let mut profile = Profile::builtin(base);
    profile.name = name;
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
        let target = resolve(&profiles, ProfileName::Release, "a", true, false);
        assert_eq!(target.opt_level, "3");
        assert_eq!(target.codegen_units, Some(1));
        assert_eq!(target.strip, "debuginfo");
        // Release host unit: reset opt-level and codegen-units, strip kept.
        let host = resolve(&profiles, ProfileName::Release, "a", true, true);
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
            resolve(&profiles, ProfileName::Dev, "x", true, true).opt_level,
            "1"
        );
        assert_eq!(
            resolve(&profiles, ProfileName::Dev, "b", true, true).opt_level,
            "3"
        );
        // package."*" applies to non-members only.
        assert_eq!(
            resolve(&profiles, ProfileName::Dev, "x", true, false).opt_level,
            "0"
        );
        assert_eq!(
            resolve(&profiles, ProfileName::Dev, "x", false, false).opt_level,
            "2"
        );
        // Dev keeps debuginfo, so nothing is stripped.
        assert_eq!(
            resolve(&profiles, ProfileName::Dev, "x", true, false).strip,
            "none"
        );
    }

    #[test]
    fn test_profile_test_bench_inheritance() {
        assert_eq!(ProfileName::Dev.dir(), "debug");
        assert_eq!(ProfileName::Test.dir(), "debug");
        assert_eq!(ProfileName::Release.dir(), "release");
        assert_eq!(ProfileName::Bench.dir(), "release");

        let mut profiles = Profiles::default();
        profiles.dev.opt_level = Some("1".to_string());
        profiles.dev.build_override = Some(Box::new(toml(Some("2"))));
        profiles.test.debug = Some("1".to_string());
        let p = resolve(&profiles, ProfileName::Test, "a", true, false);
        assert_eq!(p.name, ProfileName::Test);
        assert_eq!(p.opt_level, "1");
        assert_eq!(p.debuginfo, "1");
        assert_eq!(p.strip, "none");
        let h = resolve(&profiles, ProfileName::Test, "a", true, true);
        assert_eq!(h.opt_level, "2");

        // Test inheriting from release gets release defaults and strip=debuginfo.
        profiles.test.inherits = Some("release".to_string());
        profiles.test.debug = None;
        profiles.release.codegen_units = Some(1);
        let tr = resolve(&profiles, ProfileName::Test, "a", true, false);
        assert_eq!(tr.name, ProfileName::Test);
        assert_eq!(tr.opt_level, "3");
        assert_eq!(tr.codegen_units, Some(1));
        assert_eq!(tr.debuginfo, "0");
        assert_eq!(tr.strip, "debuginfo");
        assert!(!tr.debug_assertions);

        // Bench inheriting from test -> release chains all three.
        profiles.bench.inherits = Some("test".to_string());
        profiles.bench.opt_level = Some("s".to_string());
        let bt = resolve(&profiles, ProfileName::Bench, "a", true, false);
        assert_eq!(bt.name, ProfileName::Bench);
        assert_eq!(bt.opt_level, "s");
        assert_eq!(bt.codegen_units, Some(1));
    }
}
