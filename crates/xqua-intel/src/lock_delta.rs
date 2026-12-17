//! Check-side narrowing for a root `Cargo.lock` content delta (theorem L1).
//!
//! Test selection stays Workspace. Any unreadable, symlinked, or structurally
//! odd lock fails wide with an additive `lockfile_*` reason.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};

use xqua_eco_rust::lock::{CargoLock, LockSource, LockVersion, PackageId};
use xqua_git::{DiffEntry, DiffStatus, Git};
use xqua_os::Host;

use crate::{
    model::{BaseIndexPayload, IndexedPackage, MAX_INDEX_FILE_BYTES, join_rel_posix},
    overlay,
};

/// Member package names whose check targets are re-selected, or a fail-wide reason.
pub(crate) enum CargoLockDelta {
    /// L1 seeds `S`. Empty when the lock graphs match and no member is in `R`.
    Narrow { seeds: BTreeSet<String> },
    /// Row 2 stays the legacy Workspace check selection and records this reason.
    Unknown(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LockId {
    name: String,
    version: String,
    source: String,
}

struct LockNode {
    checksum: Option<String>,
    deps: BTreeSet<LockId>,
}

/// Map a root `Cargo.lock` diff entry to a delta. `None` when the entry is absent.
/// Files mode and a missing base commit never call this.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cargo_lock_from_diff(
    git: &Git<'_>,
    host: &Host<'_>,
    repo_root: &Path,
    workspace_root: &Path,
    workspace_rel: &str,
    base_commit: &str,
    diff_entries: &[DiffEntry],
    worktree_symlinks: &BTreeSet<String>,
    payload: &BaseIndexPayload,
) -> Option<CargoLockDelta> {
    let entry = diff_entries
        .iter()
        .find(|entry| entry.path == "Cargo.lock")?;
    Some(match entry.status {
        DiffStatus::Added | DiffStatus::Deleted | DiffStatus::Untracked => {
            CargoLockDelta::Unknown("lockfile_added_or_deleted")
        }
        DiffStatus::TypeChanged => CargoLockDelta::Unknown("lockfile_symlink"),
        DiffStatus::Modified => {
            let Some(repo_rel_lock) = join_rel_posix(workspace_rel, "Cargo.lock") else {
                return Some(CargoLockDelta::Unknown("lockfile_base_unavailable"));
            };
            read_cargo_lock_delta(
                git,
                host,
                repo_root,
                workspace_root,
                &repo_rel_lock,
                base_commit,
                worktree_symlinks,
                payload,
            )
        }
    })
}

/// Read both lock sides and compute `S`. Called only for `DiffStatus::Modified`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_cargo_lock_delta(
    git: &Git<'_>,
    host: &Host<'_>,
    repo_root: &Path,
    workspace_root: &Path,
    repo_rel_lock: &str,
    base_commit: &str,
    worktree_symlinks: &BTreeSet<String>,
    payload: &BaseIndexPayload,
) -> CargoLockDelta {
    let live = workspace_root.join("Cargo.lock");
    if worktree_symlinks.contains("Cargo.lock") || overlay::is_worktree_symlink(host, &live) {
        return CargoLockDelta::Unknown("lockfile_symlink");
    }
    let entry = match git.tree_file(repo_root, base_commit, repo_rel_lock) {
        Ok(Some(entry)) => entry,
        _ => return CargoLockDelta::Unknown("lockfile_base_unavailable"),
    };
    if entry.mode == "120000" {
        return CargoLockDelta::Unknown("lockfile_symlink");
    }
    let base = match git.blobs(repo_root, &[entry.oid]) {
        Ok(blobs) if blobs.len() == 1 => blobs.into_iter().next().expect("one blob"),
        _ => return CargoLockDelta::Unknown("lockfile_base_unavailable"),
    };
    let current = match host.fs.read(&live) {
        Ok(bytes) => bytes,
        Err(_) => return CargoLockDelta::Unknown("lockfile_base_unavailable"),
    };
    if base.len() > MAX_INDEX_FILE_BYTES || current.len() > MAX_INDEX_FILE_BYTES {
        return CargoLockDelta::Unknown("lockfile_too_large");
    }
    cargo_lock_delta(&base, &current, payload)
}

/// Parse both sides and compute the L1 seed set. No I/O.
pub(crate) fn cargo_lock_delta(
    base: &[u8],
    current: &[u8],
    payload: &BaseIndexPayload,
) -> CargoLockDelta {
    let base_lock = match CargoLock::parse(base) {
        Ok(lock) => lock,
        Err(_) => return CargoLockDelta::Unknown("lockfile_unparsed"),
    };
    let current_lock = match CargoLock::parse(current) {
        Ok(lock) => lock,
        Err(_) => return CargoLockDelta::Unknown("lockfile_unparsed"),
    };
    if base_lock.version != current_lock.version
        || patch_key(&base_lock) != patch_key(&current_lock)
        || meta_key(&base_lock) != meta_key(&current_lock)
        || base_lock.packages.iter().any(|pkg| pkg.replace.is_some())
        || current_lock
            .packages
            .iter()
            .any(|pkg| pkg.replace.is_some())
    {
        return CargoLockDelta::Unknown("lockfile_structure");
    }
    let base_graph = match build_graph(&base_lock) {
        Ok(graph) => graph,
        Err(()) => return CargoLockDelta::Unknown("lockfile_structure"),
    };
    let current_graph = match build_graph(&current_lock) {
        Ok(graph) => graph,
        Err(()) => return CargoLockDelta::Unknown("lockfile_structure"),
    };
    if payload.packages.iter().any(|member| {
        let id = member_id(member);
        !base_graph.contains_key(&id) || !current_graph.contains_key(&id)
    }) {
        return CargoLockDelta::Unknown("lockfile_member_missing");
    }

    let mut delta: BTreeSet<LockId> = BTreeSet::new();
    for id in base_graph.keys().chain(current_graph.keys()) {
        match (base_graph.get(id), current_graph.get(id)) {
            (Some(left), Some(right))
                if left.checksum == right.checksum && left.deps == right.deps => {}
            _ => {
                delta.insert(id.clone());
            }
        }
    }
    let hull = descendants(&base_graph, &delta)
        .union(&descendants(&current_graph, &delta))
        .cloned()
        .collect::<BTreeSet<_>>();
    let ancestors = ancestors(&base_graph, &hull)
        .union(&ancestors(&current_graph, &hull))
        .cloned()
        .collect::<BTreeSet<_>>();

    let mut seeds = BTreeSet::new();
    for member in &payload.packages {
        let reached = ancestors.contains(&member_id(member));
        if reached || member.build_script.is_some() || member.proc_macro {
            seeds.insert(member.name.clone());
        }
    }
    CargoLockDelta::Narrow { seeds }
}

fn member_id(member: &IndexedPackage) -> LockId {
    LockId {
        name: member.name.clone(),
        version: member.version.clone(),
        source: String::new(),
    }
}

fn source_key(source: &Option<LockSource>) -> String {
    match source {
        Some(source) => source.render(LockVersion::V4),
        None => String::new(),
    }
}

fn lock_id(name: &str, version: &str, source: &Option<LockSource>) -> LockId {
    LockId {
        name: name.to_string(),
        version: version.to_string(),
        source: source_key(source),
    }
}

fn build_graph(lock: &CargoLock) -> Result<BTreeMap<LockId, LockNode>, ()> {
    let mut ids = Vec::with_capacity(lock.packages.len());
    let mut graph: BTreeMap<LockId, LockNode> = BTreeMap::new();
    for pkg in &lock.packages {
        let id = lock_id(&pkg.name, &pkg.version.to_string(), &pkg.source);
        if graph.contains_key(&id) {
            return Err(());
        }
        graph.insert(
            id.clone(),
            LockNode {
                checksum: pkg.checksum.clone(),
                deps: BTreeSet::new(),
            },
        );
        ids.push(id);
    }
    for (pkg, id) in lock.packages.iter().zip(ids.iter()) {
        let mut deps = BTreeSet::new();
        for dep in &pkg.dependencies {
            deps.insert(resolve(&graph, dep)?);
        }
        graph.get_mut(id).expect("inserted").deps = deps;
    }
    Ok(graph)
}

fn resolve(graph: &BTreeMap<LockId, LockNode>, dep: &PackageId) -> Result<LockId, ()> {
    let mut hits: Vec<LockId> = graph
        .keys()
        .filter(|id| {
            if id.name != dep.name {
                return false;
            }
            if let Some(version) = &dep.version
                && id.version != *version
            {
                return false;
            }
            if let Some(source) = &dep.source
                && id.source != source.render(LockVersion::V4)
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();
    if hits.len() == 1 {
        Ok(hits.pop().expect("one hit"))
    } else {
        Err(())
    }
}

fn descendants(graph: &BTreeMap<LockId, LockNode>, starts: &BTreeSet<LockId>) -> BTreeSet<LockId> {
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    for start in starts {
        if graph.contains_key(start) && seen.insert(start.clone()) {
            queue.push_back(start.clone());
        }
    }
    while let Some(node) = queue.pop_front() {
        if let Some(entry) = graph.get(&node) {
            for dep in &entry.deps {
                if seen.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    seen
}

fn ancestors(graph: &BTreeMap<LockId, LockNode>, targets: &BTreeSet<LockId>) -> BTreeSet<LockId> {
    let mut reverse: BTreeMap<&LockId, Vec<&LockId>> = BTreeMap::new();
    for (id, node) in graph {
        for dep in &node.deps {
            reverse.entry(dep).or_default().push(id);
        }
    }
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    for target in targets {
        if graph.contains_key(target) && seen.insert(target.clone()) {
            queue.push_back(target.clone());
        }
    }
    while let Some(node) = queue.pop_front() {
        if let Some(parents) = reverse.get(&node) {
            for parent in parents {
                if seen.insert((*parent).clone()) {
                    queue.push_back((*parent).clone());
                }
            }
        }
    }
    seen
}

fn patch_key(lock: &CargoLock) -> Vec<(String, String, String)> {
    let mut rows: Vec<_> = lock
        .patch_unused
        .iter()
        .map(|patch| {
            (
                patch.name.clone(),
                patch.version.to_string(),
                source_key(&patch.source),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn meta_key(lock: &CargoLock) -> String {
    lock.metadata
        .as_ref()
        .map(|item| item.to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IndexedPackage;

    const REG: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn sum(tail: char) -> String {
        let mut text = "a".repeat(63);
        text.push(tail);
        text
    }

    fn member(name: &str, proc_macro: bool, build_script: bool) -> IndexedPackage {
        IndexedPackage {
            name: name.to_string(),
            version: "0.1.0".to_string(),
            dir: name.to_string(),
            manifest_path: format!("{name}/Cargo.toml"),
            proc_macro,
            build_script: build_script.then(|| format!("{name}/build.rs")),
            targets: Vec::new(),
            normal_deps: Vec::new(),
            dev_deps: Vec::new(),
            build_deps: Vec::new(),
            normal_dep_dirs: Vec::new(),
            dev_dep_dirs: Vec::new(),
            build_dep_dirs: Vec::new(),
        }
    }

    fn payload(members: &[IndexedPackage]) -> BaseIndexPayload {
        BaseIndexPayload {
            packages: members.to_vec(),
            ..BaseIndexPayload::default()
        }
    }

    fn pkg(
        name: &str,
        version: &str,
        source: Option<&str>,
        checksum: Option<&str>,
        deps: &[&str],
    ) -> String {
        let mut out = format!("[[package]]\nname = {name:?}\nversion = {version:?}\n");
        if let Some(source) = source {
            out.push_str(&format!("source = {source:?}\n"));
        }
        if let Some(checksum) = checksum {
            out.push_str(&format!("checksum = {checksum:?}\n"));
        }
        if !deps.is_empty() {
            out.push_str("dependencies = [\n");
            for dep in deps {
                out.push_str(&format!(" {dep:?},\n"));
            }
            out.push_str("]\n");
        }
        out.push('\n');
        out
    }

    fn lock(body: &str) -> String {
        format!(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 3\n\n{body}"
        )
    }

    fn seeds(base: &str, current: &str, payload: &BaseIndexPayload) -> BTreeSet<String> {
        match cargo_lock_delta(base.as_bytes(), current.as_bytes(), payload) {
            CargoLockDelta::Narrow { seeds } => seeds,
            CargoLockDelta::Unknown(why) => panic!("expected Narrow, got {why}"),
        }
    }

    fn unknown(base: &str, current: &str, payload: &BaseIndexPayload) -> &'static str {
        match cargo_lock_delta(base.as_bytes(), current.as_bytes(), payload) {
            CargoLockDelta::Unknown(why) => why,
            CargoLockDelta::Narrow { .. } => panic!("expected Unknown"),
        }
    }

    #[test]
    fn lock_delta_cosmetic_reorder_and_comments_is_empty() {
        let app = payload(&[member("app", false, false)]);
        let a = lock(&format!(
            "{}\n{}",
            pkg("app", "0.1.0", None, None, &["reg"]),
            pkg("reg", "1.0.0", Some(REG), Some(&sum('a')), &[])
        ));
        let b = format!(
            "# extra comment\n{}",
            lock(&format!(
                "{}\n{}",
                pkg("reg", "1.0.0", Some(REG), Some(&sum('a')), &[]),
                pkg("app", "0.1.0", None, None, &["reg"])
            ))
        );
        assert!(seeds(&a, &b, &app).is_empty());
    }

    #[test]
    fn lock_delta_checksum_only_change_is_delta() {
        let app = payload(&[member("app", false, false), member("far", false, false)]);
        let base = lock(&format!(
            "{}{}{}{}",
            pkg("app", "0.1.0", None, None, &["reg"]),
            pkg("far", "0.1.0", None, None, &["stable"]),
            pkg("reg", "1.0.0", Some(REG), Some(&sum('a')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('b')), &[])
        ));
        let current = lock(&format!(
            "{}{}{}{}",
            pkg("app", "0.1.0", None, None, &["reg"]),
            pkg("far", "0.1.0", None, None, &["stable"]),
            pkg("reg", "1.0.0", Some(REG), Some(&sum('c')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('b')), &[])
        ));
        assert_eq!(
            seeds(&base, &current, &app),
            BTreeSet::from(["app".to_string()])
        );
    }

    #[test]
    fn lock_delta_version_bump_hull_includes_descendants_both_sides() {
        let members = payload(&[
            member("app", false, false),
            member("other", false, false),
            member("far", false, false),
        ]);
        let base = lock(&format!(
            "{}{}{}{}{}{}",
            pkg("app", "0.1.0", None, None, &["mid 1.0.0"]),
            pkg("other", "0.1.0", None, None, &["leaf 1.0.0"]),
            pkg("far", "0.1.0", None, None, &["stable"]),
            pkg("mid", "1.0.0", Some(REG), Some(&sum('a')), &["leaf 1.0.0"]),
            pkg("leaf", "1.0.0", Some(REG), Some(&sum('b')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('c')), &[])
        ));
        let current = lock(&format!(
            "{}{}{}{}{}{}{}",
            pkg("app", "0.1.0", None, None, &["mid 2.0.0"]),
            pkg("other", "0.1.0", None, None, &["leaf 1.0.0"]),
            pkg("far", "0.1.0", None, None, &["stable"]),
            pkg("mid", "2.0.0", Some(REG), Some(&sum('d')), &["leaf 2.0.0"]),
            pkg("leaf", "1.0.0", Some(REG), Some(&sum('b')), &[]),
            pkg("leaf", "2.0.0", Some(REG), Some(&sum('e')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('c')), &[])
        ));
        assert_eq!(
            seeds(&base, &current, &members),
            BTreeSet::from(["app".to_string(), "other".to_string()])
        );
    }

    #[test]
    fn lock_delta_new_edge_selects_other_reachers_feature_unification() {
        let members = payload(&[
            member("m1", false, false),
            member("m2", false, false),
            member("m3", false, false),
        ]);
        let base = lock(&format!(
            "{}{}{}{}{}{}",
            pkg("m1", "0.1.0", None, None, &["p"]),
            pkg("m2", "0.1.0", None, None, &["q"]),
            pkg("m3", "0.1.0", None, None, &["stable"]),
            pkg("p", "1.0.0", Some(REG), Some(&sum('a')), &[]),
            pkg("q", "1.0.0", Some(REG), Some(&sum('b')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('c')), &[])
        ));
        let current = lock(&format!(
            "{}{}{}{}{}{}",
            pkg("m1", "0.1.0", None, None, &["p"]),
            pkg("m2", "0.1.0", None, None, &["q"]),
            pkg("m3", "0.1.0", None, None, &["stable"]),
            pkg("p", "1.0.0", Some(REG), Some(&sum('a')), &["q"]),
            pkg("q", "1.0.0", Some(REG), Some(&sum('b')), &[]),
            pkg("stable", "1.0.0", Some(REG), Some(&sum('c')), &[])
        ));
        assert_eq!(
            seeds(&base, &current, &members),
            BTreeSet::from(["m1".to_string(), "m2".to_string()])
        );
    }

    #[test]
    fn lock_delta_build_script_and_proc_macro_members_always_seeded() {
        let members = payload(&[
            member("plain", false, false),
            member("bs", false, true),
            member("pm", true, false),
        ]);
        let body = format!(
            "{}{}{}",
            pkg("plain", "0.1.0", None, None, &[]),
            pkg("bs", "0.1.0", None, None, &[]),
            pkg("pm", "0.1.0", None, None, &[])
        );
        let text = lock(&body);
        assert_eq!(
            seeds(&text, &text, &members),
            BTreeSet::from(["bs".to_string(), "pm".to_string()])
        );
    }

    #[test]
    fn lock_delta_replace_patch_unused_metadata_version_mismatch_fail_wide() {
        let app = payload(&[member("app", false, false)]);
        let plain = lock(&pkg("app", "0.1.0", None, None, &[]));
        let replaced =
            lock("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nreplace = \"app\"\n");
        assert_eq!(unknown(&plain, &replaced, &app), "lockfile_structure");
        let patched = format!("{plain}\n[[patch.unused]]\nname = \"p\"\nversion = \"1.0.0\"\n");
        assert_eq!(unknown(&plain, &patched, &app), "lockfile_structure");
        let meta = format!("{plain}\n[metadata]\nfoo = \"bar\"\n");
        assert_eq!(unknown(&plain, &meta, &app), "lockfile_structure");
        let v4 = plain.replacen("version = 3", "version = 4", 1);
        assert_eq!(unknown(&plain, &v4, &app), "lockfile_structure");
    }

    #[test]
    fn lock_delta_ambiguous_or_unresolved_dep_fail_wide() {
        let app = payload(&[member("app", false, false)]);
        let ambiguous = lock(&format!(
            "{}{}{}",
            pkg("app", "0.1.0", None, None, &["c"]),
            pkg("c", "1.0.0", Some(REG), Some(&sum('a')), &[]),
            pkg("c", "2.0.0", Some(REG), Some(&sum('b')), &[])
        ));
        assert_eq!(unknown(&ambiguous, &ambiguous, &app), "lockfile_structure");
        let missing = lock(&pkg("app", "0.1.0", None, None, &["missing"]));
        assert_eq!(unknown(&missing, &missing, &app), "lockfile_structure");
        let dup = lock(&format!(
            "{}{}{}",
            pkg("app", "0.1.0", None, None, &[]),
            pkg("dup", "1.0.0", Some(REG), Some(&sum('a')), &[]),
            pkg("dup", "1.0.0", Some(REG), Some(&sum('a')), &[])
        ));
        assert_eq!(unknown(&dup, &dup, &app), "lockfile_structure");
    }

    #[test]
    fn lock_delta_member_missing_fail_wide() {
        let app = payload(&[member("app", false, false), member("ghost", false, false)]);
        let text = lock(&pkg("app", "0.1.0", None, None, &[]));
        assert_eq!(unknown(&text, &text, &app), "lockfile_member_missing");
    }

    #[test]
    fn lock_delta_soundness_seeded_random_graphs() {
        let mut rng = Rng(0xC0FFEE);
        for _ in 0..256 {
            let base = random_graph(&mut rng);
            let mut work = base.clone();
            mutate_graph(&mut rng, &mut work);
            let base_text = emit_graph(&base);
            let work_text = emit_graph(&work);
            let members: Vec<_> = (0..3)
                .map(|idx| member(&format!("m{idx}"), false, false))
                .collect();
            let index = payload(&members);
            let got = seeds(&base_text, &work_text, &index);
            let oracle = oracle_affected(&base_text, &work_text);
            assert!(
                oracle.is_subset(&got),
                "seeds {got:?} missed oracle {oracle:?}"
            );
        }
    }

    #[derive(Clone)]
    struct Node {
        name: String,
        version: String,
        registry: bool,
        checksum: String,
        deps: BTreeSet<String>,
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() as usize) % n
        }
    }

    fn random_graph(rng: &mut Rng) -> Vec<Node> {
        let mut nodes = Vec::new();
        for idx in 0..3 {
            nodes.push(Node {
                name: format!("m{idx}"),
                version: "0.1.0".to_string(),
                registry: false,
                checksum: sum('a'),
                deps: BTreeSet::new(),
            });
        }
        for idx in 0..4 {
            nodes.push(Node {
                name: format!("r{idx}"),
                version: "1.0.0".to_string(),
                registry: true,
                checksum: sum(char::from(b'a' + idx as u8)),
                deps: BTreeSet::new(),
            });
        }
        for from in 0..nodes.len() {
            for to in (from + 1)..nodes.len() {
                if rng.below(3) == 0 {
                    let text = dep_text(&nodes[to]);
                    nodes[from].deps.insert(text);
                }
            }
        }
        nodes
    }

    fn dep_text(node: &Node) -> String {
        if node.registry {
            format!("{} {}", node.name, node.version)
        } else {
            node.name.clone()
        }
    }

    fn mutate_graph(rng: &mut Rng, nodes: &mut [Node]) {
        if rng.below(2) == 0 {
            let idx = 3 + rng.below(4);
            let tail = char::from(b'a' + rng.below(6) as u8);
            nodes[idx].checksum = sum(tail);
            return;
        }
        let from = rng.below(nodes.len() - 1);
        let to = from + 1 + rng.below(nodes.len() - from - 1);
        let text = dep_text(&nodes[to]);
        if !nodes[from].deps.insert(text.clone()) {
            nodes[from].deps.remove(&text);
        }
    }

    fn emit_graph(nodes: &[Node]) -> String {
        let mut body = String::new();
        for node in nodes {
            let deps: Vec<&str> = node.deps.iter().map(String::as_str).collect();
            if node.registry {
                body.push_str(&pkg(
                    &node.name,
                    &node.version,
                    Some(REG),
                    Some(&node.checksum),
                    &deps,
                ));
            } else {
                body.push_str(&pkg(&node.name, &node.version, None, None, &deps));
            }
        }
        lock(&body)
    }

    fn oracle_affected(base: &str, work: &str) -> BTreeSet<String> {
        let base_g = oracle_graph(base);
        let work_g = oracle_graph(work);
        let mut affected = BTreeSet::new();
        for idx in 0..3 {
            let name = format!("m{idx}");
            if oracle_differs(&base_g, &work_g, &name) {
                affected.insert(name);
            }
        }
        affected
    }

    fn oracle_graph(text: &str) -> BTreeMap<String, (Option<String>, BTreeSet<String>, String)> {
        let parsed = CargoLock::parse(text.as_bytes()).expect("oracle lock");
        let mut by_name: BTreeMap<String, Vec<(String, Option<String>, String)>> = BTreeMap::new();
        for pkg in &parsed.packages {
            by_name.entry(pkg.name.clone()).or_default().push((
                pkg.version.to_string(),
                pkg.checksum.clone(),
                source_key(&pkg.source),
            ));
        }
        let mut graph = BTreeMap::new();
        for pkg in &parsed.packages {
            let id = format!("{} {} {}", pkg.name, pkg.version, source_key(&pkg.source));
            let mut deps = BTreeSet::new();
            for dep in &pkg.dependencies {
                let hits: Vec<_> = by_name
                    .get(&dep.name)
                    .into_iter()
                    .flatten()
                    .filter(|(version, _, source)| {
                        dep.version.as_ref().is_none_or(|want| want == version)
                            && dep
                                .source
                                .as_ref()
                                .is_none_or(|want| want.render(LockVersion::V4) == *source)
                    })
                    .collect();
                assert_eq!(hits.len(), 1, "oracle resolution");
                let (version, _, source) = hits[0];
                deps.insert(format!("{} {} {}", dep.name, version, source));
            }
            graph.insert(id, (pkg.checksum.clone(), deps, pkg.name.clone()));
        }
        graph
    }

    fn oracle_differs(
        base: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        work: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        member: &str,
    ) -> bool {
        let left = oracle_relevant(base, member);
        let right = oracle_relevant(work, member);
        if left != right {
            return true;
        }
        for id in &left {
            if base.get(id).map(|n| (&n.0, &n.1)) != work.get(id).map(|n| (&n.0, &n.1)) {
                return true;
            }
        }
        false
    }

    fn oracle_relevant(
        graph: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        member: &str,
    ) -> BTreeSet<String> {
        let start = graph
            .iter()
            .find(|(_, node)| node.2 == member && node_is_member(graph, member))
            .map(|(id, _)| id.clone());
        let Some(start) = start else {
            return BTreeSet::new();
        };
        let reach = oracle_reach(graph, &start);
        oracle_anc(graph, &reach)
    }

    fn node_is_member(
        graph: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        member: &str,
    ) -> bool {
        graph.values().any(|node| node.2 == member)
    }

    fn oracle_reach(
        graph: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        start: &str,
    ) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        seen.insert(start.to_string());
        queue.push_back(start.to_string());
        while let Some(node) = queue.pop_front() {
            if let Some((_, deps, _)) = graph.get(&node) {
                for dep in deps {
                    if seen.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }
        seen
    }

    fn oracle_anc(
        graph: &BTreeMap<String, (Option<String>, BTreeSet<String>, String)>,
        targets: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (id, (_, deps, _)) in graph {
            for dep in deps {
                reverse.entry(dep.as_str()).or_default().push(id.as_str());
            }
        }
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        for target in targets {
            if graph.contains_key(target) && seen.insert(target.clone()) {
                queue.push_back(target.clone());
            }
        }
        while let Some(node) = queue.pop_front() {
            if let Some(parents) = reverse.get(node.as_str()) {
                for parent in parents {
                    if seen.insert((*parent).to_string()) {
                        queue.push_back((*parent).to_string());
                    }
                }
            }
        }
        seen
    }
}
