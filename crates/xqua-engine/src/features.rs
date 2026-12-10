//! Feature activation, resolver 2 and 3: two maps, `Normal` and `Host`. A
//! dependency reached through a build-dependency edge, a proc-macro package,
//! and everything below either resolve in `Host`. Activation is a fixpoint
//! over the selected members' requested features; features unify across the
//! selected members. Dev-dependencies activate only for selected roots when
//! `include_dev` is true, and a dependency whose platform does not match the
//! host never activates anything.

use std::collections::{BTreeMap, BTreeSet};

use xqua_eco_rust::build_manifest::{BuildDepKind, FeatureValue};
use xqua_os::{Error, Result};

use crate::graph::Package;

/// The activated features and optional dependencies.
#[derive(Debug, Default)]
pub(crate) struct FeatureMap {
    feats: BTreeMap<(usize, bool), BTreeSet<String>>,
    /// `(package, host, dep entry index)` for every activated optional dep.
    optional_on: BTreeSet<(usize, bool, usize)>,
    /// Packages reached at all in a map, with or without features.
    reached: BTreeSet<(usize, bool)>,
    /// `(package, host)` pairs allowed to activate `[dev-dependencies]`.
    dev_roots: BTreeSet<(usize, bool)>,
}

impl FeatureMap {
    /// The sorted active features of a package in one map.
    pub(crate) fn features(&self, pkg: usize, host: bool) -> Vec<String> {
        self.feats
            .get(&(pkg, host))
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// True when dependency entry `dep` of `pkg` is an edge in this map.
    pub(crate) fn dep_active(&self, pkgs: &[Package], pkg: usize, host: bool, dep: usize) -> bool {
        let entry = &pkgs[pkg].manifest.deps[dep];
        let kind_ok = entry.kind != BuildDepKind::Dev || self.dev_roots.contains(&(pkg, host));
        pkgs[pkg].dep_pkgs[dep].is_some()
            && kind_ok
            && pkgs[pkg].dep_platform_ok(dep, host)
            && (!entry.optional || self.optional_on.contains(&(pkg, host, dep)))
    }
}

/// What the caller asked for on one selected member.
#[derive(Clone, Debug, Default)]
pub(crate) struct Request {
    pub(crate) features: Vec<FeatureValue>,
    pub(crate) default: bool,
    pub(crate) all: bool,
}

struct Resolver<'a> {
    pkgs: &'a [Package],
    map: FeatureMap,
    include_dev: bool,
    /// Tracks `(pkg, host)` pairs whose non-optional dev-deps have been activated.
    dev_activated: BTreeSet<(usize, bool)>,
    /// Weak `dep?/feat` waiting for the dependency to activate.
    pending_weak: BTreeMap<(usize, bool, String), BTreeSet<String>>,
}

/// Resolve every selected member's request in one state.
pub(crate) fn resolve(
    pkgs: &[Package],
    roots: &[(usize, Request)],
    include_dev: bool,
) -> Result<FeatureMap> {
    let mut dev_roots = BTreeSet::new();
    if include_dev {
        for (pkg, _) in roots {
            let host = pkgs[*pkg].is_proc_macro();
            dev_roots.insert((*pkg, host));
            if host {
                dev_roots.insert((*pkg, false));
            }
        }
    }
    let mut resolver = Resolver {
        pkgs,
        map: FeatureMap {
            dev_roots,
            ..FeatureMap::default()
        },
        include_dev,
        dev_activated: BTreeSet::new(),
        pending_weak: BTreeMap::new(),
    };
    for (pkg, request) in roots {
        let host = pkgs[*pkg].is_proc_macro();
        let mut values = request.features.clone();
        if request.all {
            for name in pkgs[*pkg].manifest.features.keys() {
                values.push(FeatureValue::Feature(name.clone()));
            }
            for entry in &pkgs[*pkg].manifest.deps {
                if entry.optional && (entry.kind != BuildDepKind::Dev || include_dev) {
                    values.push(FeatureValue::Dep(entry.name.clone()));
                }
            }
        }
        for value in &values {
            if let FeatureValue::Feature(name) = value
                && !pkgs[*pkg].manifest.features.contains_key(name)
                && !is_optional_dep_name(&pkgs[*pkg], name)
            {
                return Err(Error::operational(
                    "build.feature_unknown",
                    format!(
                        "package `{}` has no feature `{name}`",
                        pkgs[*pkg].manifest.name
                    ),
                ));
            }
        }
        resolver.activate_pkg(*pkg, host, &values, request.default)?;
        if include_dev && host {
            resolver.activate_pkg(*pkg, false, &values, request.default)?;
        }
    }
    Ok(resolver.map)
}

fn is_optional_dep_name(pkg: &Package, name: &str) -> bool {
    pkg.manifest
        .deps
        .iter()
        .any(|entry| entry.optional && entry.name == name)
}

impl Resolver<'_> {
    fn activate_pkg(
        &mut self,
        pkg: usize,
        host: bool,
        values: &[FeatureValue],
        default: bool,
    ) -> Result<()> {
        let first = self.map.reached.insert((pkg, host));
        let first_dev = self.include_dev
            && self.map.dev_roots.contains(&(pkg, host))
            && self.dev_activated.insert((pkg, host));
        if default && self.pkgs[pkg].manifest.features.contains_key("default") {
            self.activate_feature(pkg, host, "default")?;
        }
        for value in values {
            self.activate_value(pkg, host, value)?;
        }
        if first || first_dev {
            self.map.feats.entry((pkg, host)).or_default();
            for dep in 0..self.pkgs[pkg].manifest.deps.len() {
                let entry = &self.pkgs[pkg].manifest.deps[dep];
                if entry.optional {
                    continue;
                }
                let is_dev = entry.kind == BuildDepKind::Dev;
                if (first && !is_dev) || (first_dev && is_dev) {
                    self.activate_edge(pkg, host, dep)?;
                }
            }
        }
        Ok(())
    }

    /// Activate the edge `pkg -> dep entry` with the entry's own features.
    fn activate_edge(&mut self, pkg: usize, host: bool, dep: usize) -> Result<()> {
        let entry = &self.pkgs[pkg].manifest.deps[dep];
        let dev_allowed = self.include_dev && self.map.dev_roots.contains(&(pkg, host));
        let Some(target) = self.pkgs[pkg].dep_pkgs[dep] else {
            if (entry.kind != BuildDepKind::Dev || dev_allowed)
                && self.pkgs[pkg].dep_platform_ok(dep, host)
            {
                return Err(Error::operational(
                    "conformance.lock_mismatch",
                    format!(
                        "`{}` depends on `{}`, which Cargo.lock does not lock for it; use --via cargo",
                        self.pkgs[pkg].manifest.name, entry.package
                    ),
                ));
            }
            return Ok(());
        };
        if (entry.kind == BuildDepKind::Dev && !dev_allowed)
            || !self.pkgs[pkg].dep_platform_ok(dep, host)
        {
            return Ok(());
        }
        let dep_host =
            host || entry.kind == BuildDepKind::Build || self.pkgs[target].is_proc_macro();
        let values: Vec<FeatureValue> = entry
            .features
            .iter()
            .map(|name| parse_feature(name))
            .collect();
        let default = entry.default_features;
        self.activate_pkg(target, dep_host, &values, default)
    }

    fn activate_feature(&mut self, pkg: usize, host: bool, name: &str) -> Result<()> {
        let set = self.map.feats.entry((pkg, host)).or_default();
        if !set.insert(name.to_string()) {
            return Ok(());
        }
        let values = self.pkgs[pkg]
            .manifest
            .features
            .get(name)
            .cloned()
            .unwrap_or_default();
        for value in &values {
            self.activate_value(pkg, host, value)?;
        }
        Ok(())
    }

    fn activate_value(&mut self, pkg: usize, host: bool, value: &FeatureValue) -> Result<()> {
        match value {
            FeatureValue::Feature(name) => {
                if self.pkgs[pkg].manifest.features.contains_key(name) {
                    self.activate_feature(pkg, host, name)
                } else if is_optional_dep_name(&self.pkgs[pkg], name) {
                    self.activate_dep(pkg, host, name)
                } else {
                    Err(Error::operational(
                        "build.feature_unknown",
                        format!(
                            "package `{}` has no feature `{name}`",
                            self.pkgs[pkg].manifest.name
                        ),
                    ))
                }
            }
            FeatureValue::Dep(name) => self.activate_dep(pkg, host, name),
            FeatureValue::DepFeature { dep, feature, weak } => {
                let entries: Vec<usize> = self.entries_named(pkg, dep);
                for index in entries {
                    let entry = &self.pkgs[pkg].manifest.deps[index];
                    if entry.kind == BuildDepKind::Dev {
                        continue;
                    }
                    if entry.optional {
                        let on = self.map.optional_on.contains(&(pkg, host, index));
                        if *weak && !on {
                            self.pending_weak
                                .entry((pkg, host, dep.clone()))
                                .or_default()
                                .insert(feature.clone());
                            continue;
                        }
                        if !*weak {
                            if self.pkgs[pkg].manifest.features.contains_key(dep) {
                                self.activate_feature(pkg, host, dep)?;
                            }
                            self.activate_dep(pkg, host, dep)?;
                        }
                    }
                    self.activate_dep_feature(pkg, host, index, feature)?;
                }
                Ok(())
            }
        }
    }

    fn entries_named(&self, pkg: usize, name: &str) -> Vec<usize> {
        self.pkgs[pkg]
            .manifest
            .deps
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.name == name)
            .map(|(index, _)| index)
            .collect()
    }

    /// Activate the feature on the package behind dependency entry `index`.
    fn activate_dep_feature(
        &mut self,
        pkg: usize,
        host: bool,
        index: usize,
        feature: &str,
    ) -> Result<()> {
        let entry = &self.pkgs[pkg].manifest.deps[index];
        let (Some(target), true) = (
            self.pkgs[pkg].dep_pkgs[index],
            self.pkgs[pkg].dep_platform_ok(index, host),
        ) else {
            return Ok(());
        };
        let dep_host =
            host || entry.kind == BuildDepKind::Build || self.pkgs[target].is_proc_macro();
        self.activate_pkg(target, dep_host, &[parse_feature(feature)], false)
    }

    /// Activate every optional entry named `name`.
    fn activate_dep(&mut self, pkg: usize, host: bool, name: &str) -> Result<()> {
        for index in self.entries_named(pkg, name) {
            let entry = &self.pkgs[pkg].manifest.deps[index];
            if !entry.optional || entry.kind == BuildDepKind::Dev {
                continue;
            }
            if self.map.optional_on.insert((pkg, host, index)) {
                self.activate_edge(pkg, host, index)?;
            }
        }
        if let Some(features) = self.pending_weak.remove(&(pkg, host, name.to_string())) {
            for feature in features {
                for index in self.entries_named(pkg, name) {
                    self.activate_dep_feature(pkg, host, index, &feature)?;
                }
            }
        }
        Ok(())
    }
}

/// Parse one feature request token (`f`, `dep:d`, `d/f`, `d?/f`).
pub(crate) fn parse_feature(text: &str) -> FeatureValue {
    if let Some(dep) = text.strip_prefix("dep:") {
        return FeatureValue::Dep(dep.to_string());
    }
    if let Some((dep, feature)) = text.split_once('/') {
        let (dep, weak) = match dep.strip_suffix('?') {
            Some(dep) => (dep, true),
            None => (dep, false),
        };
        return FeatureValue::DepFeature {
            dep: dep.to_string(),
            feature: feature.to_string(),
            weak,
        };
    }
    FeatureValue::Feature(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Kit, find, roots};

    #[test]
    fn test_features_resolver2() {
        let mut kit = Kit::new("features");
        kit.pkg(
            "app",
            true,
            "[features]\n\
             default = [\"plain\"]\n\
             plain = []\n\
             viadep = [\"dep:opt\"]\n\
             viafeat = [\"base/x\"]\n\
             weak = [\"opt?/y\"]\n\
             renamed = [\"ren/x\"]\n\
             [dependencies]\n\
             base = { path = \"../base\" }\n\
             opt = { path = \"../opt\", optional = true }\n\
             nodef = { path = \"../nodef\", default-features = false }\n\
             ren = { path = \"../renamed-pkg\", package = \"renamed-pkg\" }\n\
             shared = { path = \"../shared\", features = [\"nf\"] }\n\
             pm = { path = \"../pm\" }\n\
             [build-dependencies]\n\
             shared = { path = \"../shared\", features = [\"hf\"] }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg(
            "other",
            true,
            "[dependencies]\nnodef = { path = \"../nodef\" }\n",
            &[],
        )
        .pkg("base", false, "[features]\nx = []\n", &[])
        .pkg("opt", false, "[features]\ny = []\n", &[])
        .pkg(
            "nodef",
            false,
            "[features]\ndefault = [\"z\"]\nz = []\n",
            &[],
        )
        .pkg("renamed-pkg", false, "[features]\nx = []\n", &[])
        .pkg("shared", false, "[features]\nnf = []\nhf = []\n", &[])
        .pkg(
            "pm",
            false,
            "[lib]\nproc-macro = true\n[dependencies]\nshared = { path = \"../shared\" }\n",
            &[],
        );
        let pkgs = kit.load();
        let (app, opt, base, nodef, ren, shared, pm) = (
            find(&pkgs, "app"),
            find(&pkgs, "opt"),
            find(&pkgs, "base"),
            find(&pkgs, "nodef"),
            find(&pkgs, "renamed-pkg"),
            find(&pkgs, "shared"),
            find(&pkgs, "pm"),
        );
        let opt_entry = pkgs[app]
            .manifest
            .deps
            .iter()
            .position(|d| d.name == "opt")
            .unwrap();
        let request = |features: &[&str], default: bool| {
            vec![(
                app,
                Request {
                    features: features.iter().map(|f| parse_feature(f)).collect(),
                    default,
                    all: false,
                },
            )]
        };

        // Defaults only: the optional dep is off, `default-features = false`
        // leaves `nodef` bare, Host and Normal are split.
        let map = resolve(&pkgs, &request(&[], true), false).unwrap();
        assert_eq!(map.features(app, false), ["default", "plain"]);
        assert!(!map.dep_active(&pkgs, app, false, opt_entry));
        assert!(!map.reached.contains(&(opt, false)));
        assert!(map.features(nodef, false).is_empty());
        assert_eq!(map.features(shared, false), ["nf"]);
        assert_eq!(
            map.features(shared, true),
            ["hf"],
            "the build-dependency resolves in Host"
        );
        assert!(
            map.reached.contains(&(pm, true)),
            "a proc macro resolves in Host"
        );
        assert!(!map.reached.contains(&(pm, false)));
        assert!(map.reached.contains(&(shared, true)));

        // `dep:` activates the optional edge with no implicit `opt` feature.
        let map = resolve(&pkgs, &request(&["viadep"], false), false).unwrap();
        assert!(map.dep_active(&pkgs, app, false, opt_entry));
        assert_eq!(map.features(app, false), ["viadep"]);
        assert!(map.features(opt, false).is_empty());

        // `dep/feat` on a required dep and through a rename.
        let map = resolve(&pkgs, &request(&["viafeat", "renamed"], false), false).unwrap();
        assert_eq!(map.features(base, false), ["x"]);
        assert_eq!(map.features(ren, false), ["x"]);

        // `?/` alone activates nothing; with the dep on it applies, in either order.
        let map = resolve(&pkgs, &request(&["weak"], false), false).unwrap();
        assert!(!map.dep_active(&pkgs, app, false, opt_entry));
        assert!(!map.reached.contains(&(opt, false)));
        for order in [["weak", "viadep"], ["viadep", "weak"]] {
            let map = resolve(&pkgs, &request(&order, false), false).unwrap();
            assert_eq!(map.features(opt, false), ["y"], "{order:?}");
        }

        // Unification across selected members: `other` asks for nodef's
        // defaults, so `app`'s `default-features = false` edge sees them too.
        let both = roots(&pkgs, &["app", "other"]);
        let map = resolve(&pkgs, &both, false).unwrap();
        assert_eq!(map.features(nodef, false), ["default", "z"]);

        // An unknown requested feature is refused.
        let error = resolve(&pkgs, &request(&["nope"], false), false).unwrap_err();
        assert_eq!(error.code, "build.feature_unknown");
    }

    #[test]
    fn test_dev_deps_root_only_and_cycles() {
        let mut kit = Kit::new("dev-cycles");
        kit.pkg(
            "a",
            true,
            "[features]\nf = []\n\
             [dependencies]\nb = { path = \"../b\", default-features = false }\n\
             [dev-dependencies]\nsim = { path = \"../sim\", features = [\"sfeat\"] }\n\
             a = { path = \"../a\" }\n",
            &[],
        )
        .pkg(
            "b",
            true,
            "[dependencies]\na = { path = \"../a\", features = [\"f\"] }\n\
             [dev-dependencies]\nonly_b_dev = { path = \"../only_b_dev\" }\n",
            &[],
        )
        .pkg(
            "sim",
            false,
            "[features]\nsfeat = []\n\
             [dependencies]\na = { path = \"../a\" }\n\
             [dev-dependencies]\nignored_dev = { path = \"../ignored_dev\" }\n",
            &[],
        )
        .pkg("only_b_dev", false, "", &[])
        .pkg("ignored_dev", false, "", &[])
        .pkg(
            "pm",
            true,
            "[lib]\nproc-macro = true\n\
             [features]\npm_feat = []\n\
             [dependencies]\nb = { path = \"../b\" }\n\
             [dev-dependencies]\nonly_b_dev = { path = \"../only_b_dev\" }\n",
            &[],
        );
        let pkgs = kit.load();
        let (a, _b, sim, only_b_dev, ignored_dev, pm) = (
            find(&pkgs, "a"),
            find(&pkgs, "b"),
            find(&pkgs, "sim"),
            find(&pkgs, "only_b_dev"),
            find(&pkgs, "ignored_dev"),
            find(&pkgs, "pm"),
        );

        // include_dev == false ignores dev-deps on roots too.
        let map = resolve(&pkgs, &roots(&pkgs, &["a"]), false).unwrap();
        assert!(!map.reached.contains(&(sim, false)));
        assert!(!map.reached.contains(&(only_b_dev, false)));

        // include_dev == true activates root `a`'s dev-deps (`sim`, self-cycle `a`)
        // without activating non-root `b`'s or `sim`'s dev-deps, and terminates
        // cleanly on `a ->(dev) sim ->(normal) a` and `a ->(dev) a`.
        let map = resolve(&pkgs, &roots(&pkgs, &["a"]), true).unwrap();
        assert!(map.reached.contains(&(sim, false)));
        assert_eq!(map.features(sim, false), ["sfeat"]);
        assert_eq!(map.features(a, false), ["f"]);
        assert!(!map.reached.contains(&(only_b_dev, false)));
        assert!(!map.reached.contains(&(ignored_dev, false)));

        // When `b` is reached via `a` first AND `b` is also a root, `b` still
        // activates its own dev-deps (`dev_activated` separate from `reached`).
        let map = resolve(&pkgs, &roots(&pkgs, &["a", "b"]), true).unwrap();
        assert!(map.reached.contains(&(only_b_dev, false)));
        assert!(!map.reached.contains(&(ignored_dev, false)));

        // A proc-macro root activates both `(pm, true)` and `(pm, false)`.
        let pm_reqs = vec![(
            pm,
            Request {
                features: vec![FeatureValue::Feature("pm_feat".into())],
                default: true,
                all: false,
            },
        )];
        let map = resolve(&pkgs, &pm_reqs, true).unwrap();
        assert_eq!(map.features(pm, true), ["pm_feat"]);
        assert_eq!(map.features(pm, false), ["pm_feat"]);
        assert!(map.reached.contains(&(only_b_dev, false)));
        let dev_idx = pkgs[pm]
            .manifest
            .deps
            .iter()
            .position(|d| d.kind == BuildDepKind::Dev)
            .unwrap();
        assert!(map.dep_active(&pkgs, pm, false, dev_idx));
    }

    #[test]
    fn test_dual_platform_masks_host_vs_target() {
        let mut kit = Kit::new("dual-platform");
        kit.pkg(
            "app",
            true,
            "[dependencies]\n\
             target_dep = { path = \"../target_dep\" }\n\
             host_only_dep = { path = \"../host_only_dep\" }\n\
             pm = { path = \"../pm\" }\n\
             [build-dependencies]\n\
             bd = { path = \"../bd\" }\n",
            &[("src/lib.rs", ""), ("build.rs", "fn main() {}\n")],
        )
        .pkg("target_dep", false, "", &[])
        .pkg("host_only_dep", false, "", &[])
        .pkg("bd", false, "", &[])
        .pkg(
            "pm",
            false,
            "[lib]\nproc-macro = true\n[dependencies]\nhost_only_dep = { path = \"../host_only_dep\" }\ntarget_dep = { path = \"../target_dep\" }\n",
            &[],
        );
        let mut pkgs = kit.load();
        let (app, target_dep, host_only_dep, bd, pm) = (
            find(&pkgs, "app"),
            find(&pkgs, "target_dep"),
            find(&pkgs, "host_only_dep"),
            find(&pkgs, "bd"),
            find(&pkgs, "pm"),
        );
        // Simulate target = wasm32, host = linux:
        // On `app`: `target_dep` and `bd` match target only; `host_only_dep` matches host only.
        {
            let p = &mut pkgs[app];
            for (i, dep) in p.manifest.deps.iter().enumerate() {
                match dep.name.as_str() {
                    "target_dep" | "bd" => {
                        p.dep_platform_ok_target[i] = true;
                        p.dep_platform_ok_host[i] = false;
                    }
                    "host_only_dep" => {
                        p.dep_platform_ok_target[i] = false;
                        p.dep_platform_ok_host[i] = true;
                    }
                    _ => {}
                }
            }
        }
        // On `pm` (proc-macro, runs in host map): `host_only_dep` matches host only, `target_dep` matches target only.
        {
            let p = &mut pkgs[pm];
            for (i, dep) in p.manifest.deps.iter().enumerate() {
                match dep.name.as_str() {
                    "host_only_dep" => {
                        p.dep_platform_ok_target[i] = false;
                        p.dep_platform_ok_host[i] = true;
                    }
                    "target_dep" => {
                        p.dep_platform_ok_target[i] = true;
                        p.dep_platform_ok_host[i] = false;
                    }
                    _ => {}
                }
            }
        }

        let map = resolve(&pkgs, &roots(&pkgs, &["app"]), false).unwrap();
        // `app` normal dep `target_dep` activates in target map; `host_only_dep` does not.
        assert!(map.reached.contains(&(target_dep, false)));
        assert!(!map.reached.contains(&(host_only_dep, false)));
        // `[target.<cfg>.build-dependencies]` (`bd`) evaluates against target mask and activates in host map.
        assert!(map.reached.contains(&(bd, true)));
        // `pm` evaluates its deps against host mask: `host_only_dep` activates in host, `target_dep` does not.
        assert!(map.reached.contains(&(host_only_dep, true)));
        assert!(!map.reached.contains(&(target_dep, true)));
    }
}
