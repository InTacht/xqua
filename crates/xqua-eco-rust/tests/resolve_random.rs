//! Random small registries, resolved by xqua and by a plain search that follows
//! the rules of Cargo's dependency resolver.

use std::collections::{BTreeMap, BTreeSet};

use semver::{Version, VersionReq};
use xqua_eco_rust::{
    build_manifest::{
        FeatureValue, parse_build_manifest_with_root, parse_feature_value, parse_root,
    },
    lock::{CargoLock, LockSource},
    manifest::{DepKind, load_workspace},
    resolve::{IndexCrateVersion, IndexDep, IndexSource, ResolveRequest, resolve},
};
use xqua_os::{Host, Result};

const CASES: u64 = 600;
const CRATES: usize = 6;

/// SplitMix64.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }

    fn pick<'t>(&mut self, from: &[&'t str]) -> &'t str {
        from[self.below(from.len())]
    }
}

type Index = BTreeMap<String, Vec<IndexCrateVersion>>;

struct FakeIndex(Index);

impl IndexSource for FakeIndex {
    fn lock_source(&self) -> LockSource {
        LockSource::registry("https://github.com/rust-lang/crates.io-index")
    }

    fn versions(&mut self, name: &str) -> Result<&[IndexCrateVersion]> {
        Ok(&self.0[name])
    }

    fn prefetch(&mut self, _: &[String]) -> Result<()> {
        Ok(())
    }
}

/// Dependencies on crates after `from`, so that there are no cycles.
fn random_deps(random: &mut Random, from: usize) -> Vec<IndexDep> {
    let mut deps: Vec<IndexDep> = Vec::new();
    for target in from..CRATES {
        if !random.percent(45) {
            continue;
        }
        let package = format!("c{target}");
        let features = ["f0", "f1"].into_iter().filter(|_| random.percent(20));
        let features = features.map(str::to_string).collect();
        let req = random.pick(&["^1", "^1.1", "*", "=1.0.0", "^2"]);
        let kinds = [
            DepKind::Normal,
            DepKind::Normal,
            DepKind::Build,
            DepKind::Dev,
        ];
        let kind = kinds[random.below(4)];
        deps.push(IndexDep {
            name: if random.percent(20) {
                format!("renamed{target}")
            } else {
                package.clone()
            },
            package,
            req: VersionReq::parse(req).expect("requirement"),
            features,
            optional: kind != DepKind::Dev && random.percent(60),
            default_features: random.percent(60),
            target: None,
            kind,
            registry: None,
        });
    }
    deps
}

/// `[features]`, with the implicit ones and a mention of every optional dependency.
fn random_features(random: &mut Random, deps: &[IndexDep]) -> BTreeMap<String, Vec<String>> {
    let mut features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for feature in ["default", "f0", "f1"] {
        if random.percent(85) {
            features.insert(feature.to_string(), Vec::new());
        }
    }
    for dep in deps.iter().filter(|d| d.optional) {
        if random.percent(30) {
            // An explicit feature of the name of the dependency.
            features.insert(dep.name.clone(), vec![format!("dep:{}", dep.name)]);
        }
    }
    let names: Vec<String> = features.keys().cloned().collect();
    for name in &names {
        for dep in deps {
            let sub = random.pick(&["f0", "f1"]);
            let value = match random.below(10) {
                0 | 1 if dep.optional => format!("dep:{}", dep.name),
                2 if dep.optional => format!("{}?/{sub}", dep.name),
                3 | 4 => format!("{}/{sub}", dep.name),
                5 => match random.pick(&["f0", "f1"]) {
                    other if other != name && names.iter().any(|n| n == other) => other.into(),
                    _ => continue,
                },
                _ => continue,
            };
            features.get_mut(name).expect("feature").push(value);
        }
    }
    let explicit: BTreeSet<String> = features.values().flatten().cloned().collect();
    for dep in deps.iter().filter(|d| d.optional) {
        let value = format!("dep:{}", dep.name);
        if !explicit.contains(&value) {
            features.entry(dep.name.clone()).or_default().push(value);
        }
    }
    features
}

fn random_index(random: &mut Random) -> Index {
    let mut index = Index::new();
    for krate in 0..CRATES {
        let mut versions = Vec::new();
        for vers in ["2.0.0", "1.1.0", "1.0.0"] {
            if vers != "1.0.0" && random.percent(25) {
                continue;
            }
            let deps = random_deps(random, krate + 1);
            let features = random_features(random, &deps).into_iter();
            let parse =
                |values: Vec<String>| values.iter().map(|v| parse_feature_value(v)).collect();
            versions.push(IndexCrateVersion {
                name: format!("c{krate}"),
                vers: Version::parse(vers).expect("version"),
                features: features.map(|(name, v)| (name, parse(v))).collect(),
                deps,
                cksum: "a".repeat(64),
                yanked: vers != "1.0.0" && random.percent(5),
                links: random.percent(3).then(|| "shared".to_string()),
                rust_version: None,
            });
        }
        index.insert(format!("c{krate}"), versions);
    }
    index
}

/// The project as an index entry `app`, and its manifest.
fn random_app(random: &mut Random) -> (IndexCrateVersion, String) {
    let deps = random_deps(random, 0);
    let features = random_features(random, &deps);
    let mut toml =
        "[package]\nname = \"app\"\nversion = \"1.0.0\"\nedition = \"2021\"\n".to_string();
    for dep in &deps {
        let table = match dep.kind {
            DepKind::Normal => "dependencies",
            DepKind::Build => "build-dependencies",
            DepKind::Dev => "dev-dependencies",
        };
        toml += &format!(
            "[{table}.{}]\npackage = \"{}\"\nversion = \"{}\"\noptional = {}\n\
             default-features = {}\nfeatures = {:?}\n",
            dep.name, dep.package, dep.req, dep.optional, dep.default_features, dep.features
        )
        .replace("optional = false\n", "");
    }
    toml += "[features]\n";
    for (name, values) in &features {
        toml += &format!("{name} = {values:?}\n");
    }
    let parse = |values: &Vec<String>| values.iter().map(|v| parse_feature_value(v)).collect();
    let app = IndexCrateVersion {
        name: "app".to_string(),
        vers: Version::new(1, 0, 0),
        deps,
        cksum: String::new(),
        features: features
            .iter()
            .map(|(name, v)| (name.clone(), parse(v)))
            .collect(),
        yanked: false,
        links: None,
        rust_version: None,
    };
    (app, toml)
}

type Id = (String, Version);

#[derive(Clone)]
enum Goal {
    /// A feature of a package, or `None` for its required dependencies.
    Feature(Id, Option<String>),
    /// One dependency, with a feature that is asked for in addition.
    Dep(Id, usize, Option<String>),
}

/// The plain search: go through the goals in order and try every version.
#[derive(Clone, Default)]
struct Search {
    goals: Vec<Goal>,
    chosen: BTreeMap<(String, u64), Version>,
    seen: BTreeSet<(Id, Option<String>)>,
    edges: BTreeMap<(Id, usize), Id>,
}

impl Search {
    /// `allowed` limits what a parent may use.
    fn run(mut self, index: &Index, allowed: &dyn Fn(&Id, &Id) -> bool) -> Option<Self> {
        while let Some(goal) = self.goals.pop() {
            match goal {
                Goal::Feature(id, feature) => {
                    if !self.seen.insert((id.clone(), feature.clone())) {
                        continue;
                    }
                    let entry = entry(index, &id);
                    let Some(feature) = feature else {
                        let required = (0..entry.deps.len()).filter(|i| !entry.deps[*i].optional);
                        let goals = required.map(|i| Goal::Dep(id.clone(), i, None));
                        self.goals.extend(goals);
                        continue;
                    };
                    for value in entry.features.get(&feature)? {
                        let (name, sub, weak) = match value {
                            FeatureValue::Feature(name) => {
                                self.goals
                                    .push(Goal::Feature(id.clone(), Some(name.clone())));
                                continue;
                            }
                            FeatureValue::Dep(name) => (name, None, true),
                            FeatureValue::DepFeature { dep, feature, weak } => {
                                (dep, Some(feature.clone()), *weak)
                            }
                        };
                        let same = |d: &IndexDep| d.name == *name;
                        let optional = entry.deps.iter().any(|d| same(d) && d.optional);
                        if !weak && optional && entry.features.contains_key(name) {
                            self.goals
                                .push(Goal::Feature(id.clone(), Some(name.clone())));
                        }
                        let named = (0..entry.deps.len()).filter(|i| same(&entry.deps[*i]));
                        let goals = named.map(|i| Goal::Dep(id.clone(), i, sub.clone()));
                        self.goals.extend(goals);
                    }
                }
                Goal::Dep(parent, idx, extra) => {
                    let dep = &entry(index, &parent).deps[idx];
                    if dep.kind == DepKind::Dev && parent.0 != "app" {
                        continue;
                    }
                    if let Some(child) = self.edges.get(&(parent.clone(), idx)).cloned() {
                        self.goals
                            .extend(extra.map(|f| Goal::Feature(child, Some(f))));
                        continue;
                    }
                    return index[&dep.package].iter().find_map(|candidate| {
                        let child = (candidate.name.clone(), candidate.vers.clone());
                        let slot = (child.0.clone(), child.1.major);
                        let taken = self.chosen.get(&slot).is_some_and(|v| *v != child.1);
                        let linked = candidate.links.is_some()
                            && self.chosen.iter().any(|((name, _), v)| {
                                let other = (name.clone(), v.clone());
                                other != child && entry(index, &other).links == candidate.links
                            });
                        if candidate.yanked
                            || taken
                            || linked
                            || !dep.req.matches(&child.1)
                            || !allowed(&parent, &child)
                        {
                            return None;
                        }
                        let mut next = self.clone();
                        next.chosen.insert(slot, child.1.clone());
                        next.edges.insert((parent.clone(), idx), child.clone());
                        let default =
                            dep.default_features && candidate.features.contains_key("default");
                        let wanted = dep.features.iter().cloned().chain(extra.clone());
                        let wanted = wanted.chain(default.then(|| "default".to_string()));
                        let wanted = wanted.map(Some).chain([None]);
                        next.goals
                            .extend(wanted.map(|f| Goal::Feature(child.clone(), f)));
                        next.run(index, allowed)
                    });
                }
            }
        }
        Some(self)
    }
}

fn entry<'i>(index: &'i Index, id: &Id) -> &'i IndexCrateVersion {
    let mut versions = index[&id.0].iter();
    versions.find(|v| v.vers == id.1).expect("index entry")
}

/// Every parent in the lock with its dependencies.
fn lock_edges(lock: &CargoLock) -> BTreeMap<Id, BTreeSet<Id>> {
    let child = |d: &xqua_eco_rust::lock::PackageId| {
        let version = d.version.as_deref().expect("version");
        (d.name.clone(), Version::parse(version).expect("version"))
    };
    let packages = lock.packages.iter();
    packages
        .map(|p| {
            (
                (p.name.clone(), p.version.clone()),
                p.dependencies.iter().map(child).collect(),
            )
        })
        .collect()
}

#[test]
fn test_random_projects_match_a_plain_search() {
    let host = Host::real();
    let dir = xqua_test_support::scratch("resolve-random");
    std::fs::create_dir_all(dir.join("src")).expect("project");
    std::fs::write(dir.join("src/lib.rs"), "").expect("lib.rs");
    let manifest_path = dir.join("Cargo.toml");
    let (mut solved, mut older) = (0, 0);
    for seed in 0..CASES {
        let random = &mut Random(seed);
        let mut index = random_index(random);
        let (app, toml) = random_app(random);
        std::fs::write(&manifest_path, &toml).expect("manifest");
        let workspace = load_workspace(&host, &manifest_path).expect("workspace");
        let root_info = parse_root(&host, &manifest_path).expect("root");
        let manifest = parse_build_manifest_with_root(&host, &manifest_path, Some(&dir));
        let request = ResolveRequest {
            workspace: &workspace,
            root_info: &root_info,
            path_packages: vec![manifest.expect("manifest")],
            existing_lock: None,
            generate_fresh: true,
            update_specs: Vec::new(),
            precise: None,
            msrv_cap: None,
        };
        let outcome = resolve(&request, &mut FakeIndex(index.clone()));

        let root: Id = ("app".to_string(), app.vers.clone());
        let features = app.features.keys().cloned().map(Some).chain([None]);
        let goals = features.map(|f| Goal::Feature(root.clone(), f)).collect();
        let search = Search {
            goals,
            ..Search::default()
        };
        index.insert("app".to_string(), vec![app]);
        let lock = match outcome {
            Ok(outcome) => outcome.lock,
            Err(error) => {
                assert_eq!(error.code, "lock.unresolvable", "seed {seed}");
                let found = search.run(&index, &|_, _| true);
                assert!(
                    found.is_none(),
                    "seed {seed} has a solution: {}",
                    error.message
                );
                continue;
            }
        };
        // The lock is a solution, and has neither more nor less than it needs.
        let locked = lock_edges(&lock);
        let used = search
            .run(&index, &|parent, child| {
                locked
                    .get(parent)
                    .is_some_and(|children| children.contains(child))
            })
            .unwrap_or_else(|| panic!("seed {seed}: the lock is no solution: {locked:?}"));
        let mut edges: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::from([(root, BTreeSet::new())]);
        for ((parent, _), child) in used.edges {
            edges.entry(child.clone()).or_default();
            edges.entry(parent).or_default().insert(child);
        }
        assert_eq!(locked, edges, "seed {seed}");
        solved += 1;
        older += u32::from(locked.keys().any(|(name, version)| {
            let versions = index[name].iter().filter(|v| !v.yanked);
            versions
                .max_by_key(|v| &v.vers)
                .is_some_and(|v| v.vers != *version)
        }));
    }
    assert!(solved > 200 && older > 100, "solved={solved} older={older}");
}
