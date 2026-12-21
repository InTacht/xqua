//! Pure, deterministic, network-free npm `package-lock.json` v3 resolver.
//!
//! Uses a Node-resolution hoisting/nesting layout ordered by
//! `(depth, parent_install_path, dep_name)`. It produces runtime-compatible
//! `package-lock.json` v3 files, though the exact hoisting tree is not
//! guaranteed byte-identical to npm arborist.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

use semver::Version;
use serde_json::{Map, Value};
use xqua_os::{Error, Result};

use crate::{
    lock::{PackageLock, parse_sri_integrity},
    manifest::{JsWorkspace, PackageJson},
    npm_semver::{DepSpec, cmp_precedence},
    packument::{Packument, PackumentVersion},
};

/// Hard cap on resolved entries (excluding root `""`) in a generated lockfile.
pub const MAX_RESOLVED_PACKAGES: usize = 20_000;

/// Abstraction supplying npm packuments without coupling `xqua-eco-js` to the network.
pub trait PackumentSource {
    /// Fetch and parse the packument for `name`.
    fn get_packument(&mut self, name: &str) -> Result<Packument>;
}

/// Inputs to [`resolve_npm_lock`].
pub struct JsResolveRequest<'a> {
    pub workspace: &'a JsWorkspace,
    pub existing_lock: Option<&'a PackageLock>,
    pub generate_fresh: bool,
    pub update_packages: BTreeSet<String>,
    pub precise: Option<&'a str>,
}

/// Resolved `package-lock.json` v3 output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsResolveOutcome {
    /// Canonical pretty-printed JSON bytes with trailing newline.
    pub bytes: Vec<u8>,
    /// Number of package entries excluding root `""`.
    pub packages: usize,
    /// Always `3`.
    pub lockfile_version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind {
    Prod,
    Optional,
    Dev,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ReachFlags {
    prod_req: bool,
    prod_opt: bool,
    dev_req: bool,
    dev_opt: bool,
}

impl ReachFlags {
    fn mark(&mut self, dev: bool, optional: bool) -> bool {
        let slot = match (dev, optional) {
            (false, false) => &mut self.prod_req,
            (false, true) => &mut self.prod_opt,
            (true, false) => &mut self.dev_req,
            (true, true) => &mut self.dev_opt,
        };
        if *slot {
            false
        } else {
            *slot = true;
            true
        }
    }
}

#[derive(Clone, Debug)]
struct WorkspaceLink {
    member_dir: String,
    version: Option<Version>,
}

#[derive(Clone, Debug)]
struct ResolvedPkg {
    version: String,
    parsed_version: Version,
    resolved: String,
    integrity: String,
    dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
    peer_dependencies: BTreeMap<String, String>,
    optional_peer_dependencies: BTreeSet<String>,
    bin: BTreeMap<String, String>,
    has_install_script: bool,
}

#[derive(Clone, Debug)]
enum Entry {
    Root,
    WorkspaceMember(String),
    Link(WorkspaceLink),
    Pkg(ResolvedPkg),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QueueItem {
    depth: usize,
    parent_path: String,
    dep_name: String,
    raw_spec: String,
    kind: u8, // 0 = prod, 1 = optional, 2 = dev
}

fn kind_to_u8(k: EdgeKind) -> u8 {
    match k {
        EdgeKind::Prod => 0,
        EdgeKind::Optional => 1,
        EdgeKind::Dev => 2,
    }
}

fn u8_to_kind(k: u8) -> EdgeKind {
    match k {
        0 => EdgeKind::Prod,
        1 => EdgeKind::Optional,
        _ => EdgeKind::Dev,
    }
}

/// Resolve an npm workspace into a canonical `package-lock.json` v3 document.
pub fn resolve_npm_lock(
    req: &JsResolveRequest<'_>,
    source: &mut impl PackumentSource,
) -> Result<JsResolveOutcome> {
    if req.precise.is_some() && req.update_packages.len() != 1 {
        return Err(Error::usage(
            "lock.bad_precise",
            "--precise requires exactly one --package",
        ));
    }
    let precise_target = req.precise.and_then(|ver| {
        req.update_packages
            .iter()
            .next()
            .map(|name| (name.clone(), ver))
    });
    let mut precise_matched = false;

    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    entries.insert(String::new(), Entry::Root);

    let mut seen_member_names = BTreeSet::new();
    for (dir, member) in &req.workspace.members {
        if dir == "." {
            continue;
        }
        if !seen_member_names.insert(member.name.clone()) {
            return Err(Error::operational(
                "js.manifest_invalid",
                format!("duplicate workspace member name {:?}", member.name),
            ));
        }
        entries.insert(dir.clone(), Entry::WorkspaceMember(dir.clone()));
        let parsed_ver = member
            .manifest
            .version
            .as_deref()
            .and_then(|v| Version::parse(v).ok());
        entries.insert(
            format!("node_modules/{}", member.name),
            Entry::Link(WorkspaceLink {
                member_dir: dir.clone(),
                version: parsed_ver,
            }),
        );
    }

    let mut queue: BinaryHeap<Reverse<QueueItem>> = BinaryHeap::new();
    // Outgoing edges per node: (dep_name, target_install_path, edge_kind)
    let mut outgoing: BTreeMap<String, Vec<(String, String, EdgeKind)>> = BTreeMap::new();
    // All resolved edges for final Node-resolution verification: (parent, dep_name, spec, raw_spec, target)
    let mut edge_checks: Vec<(String, String, DepSpec, String, String)> = Vec::new();
    // Cached dist-tag lookups so repeated edge checks don't refetch.
    let mut dist_tags_cache: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for (dir, member) in &req.workspace.members {
        let parent_path = if dir == "." {
            String::new()
        } else {
            dir.clone()
        };
        for (dep_name, raw_spec, kind) in collect_manifest_edges(&member.manifest, true) {
            queue.push(Reverse(QueueItem {
                depth: 0,
                parent_path: parent_path.clone(),
                dep_name,
                raw_spec,
                kind: kind_to_u8(kind),
            }));
        }
    }

    while let Some(Reverse(item)) = queue.pop() {
        let spec = DepSpec::parse(&item.raw_spec)?;
        let edge_kind = u8_to_kind(item.kind);
        let ancestors = ancestors_from_parent(&item.parent_path);

        // Find the nearest ancestor containing `node_modules/<dep_name>`.
        let mut matched_target: Option<String> = None;
        let mut bad_ancestor: Option<String> = None;
        for anc in &ancestors {
            let candidate = join_nm(anc, &item.dep_name);
            if let Some(existing) = entries.get(&candidate) {
                let ok = entry_satisfies(
                    existing,
                    &item.dep_name,
                    &spec,
                    &item.raw_spec,
                    source,
                    &mut dist_tags_cache,
                )?;
                if ok {
                    matched_target = Some(candidate);
                } else {
                    bad_ancestor = Some(anc.clone());
                }
                break;
            }
        }

        if let Some(target) = matched_target {
            outgoing.entry(item.parent_path.clone()).or_default().push((
                item.dep_name.clone(),
                target.clone(),
                edge_kind,
            ));
            edge_checks.push((item.parent_path, item.dep_name, spec, item.raw_spec, target));
            continue;
        }

        let target_parent = match bad_ancestor {
            None => String::new(),
            Some(bad_anc) => {
                // Place strictly closer to `parent_path` than `bad_anc`.
                let from_root: Vec<String> = ancestors.into_iter().rev().collect();
                let pos = from_root.iter().position(|a| a == &bad_anc).unwrap_or(0);
                if pos + 1 >= from_root.len() {
                    return Err(Error::operational(
                        "lock.unresolvable",
                        format!(
                            "conflicting requirement for {} {:?} at {:?}",
                            item.dep_name, item.raw_spec, item.parent_path
                        ),
                    ));
                }
                from_root[pos + 1].clone()
            }
        };
        let target_path = join_nm(&target_parent, &item.dep_name);
        if entries.contains_key(&target_path) {
            return Err(Error::operational(
                "lock.unresolvable",
                format!(
                    "cannot place {} {:?} at {target_path:?}: slot already occupied",
                    item.dep_name, item.raw_spec
                ),
            ));
        }

        if entries.len().saturating_sub(1) >= MAX_RESOLVED_PACKAGES {
            return Err(Error::operational(
                "lock.js_too_large",
                format!(
                    "resolved npm package count exceeds MAX_RESOLVED_PACKAGES ({MAX_RESOLVED_PACKAGES})"
                ),
            ));
        }

        let packument = source.get_packument(&item.dep_name)?;
        dist_tags_cache.insert(item.dep_name.clone(), packument.dist_tags.clone());

        let is_precise_pkg = precise_target
            .as_ref()
            .is_some_and(|(name, _)| name == &item.dep_name);
        let precise_ver = if is_precise_pkg {
            precise_matched = true;
            precise_target.as_ref().map(|(_, v)| v)
        } else {
            None
        };
        let prefer_lock = !req.generate_fresh && !req.update_packages.contains(&item.dep_name);
        let locked_ver = if prefer_lock {
            req.existing_lock
                .and_then(|lock| lock.packages.get(&target_path))
                .filter(|p| !p.link && p.name == item.dep_name && !p.version.is_empty())
                .map(|p| p.version.as_str())
        } else {
            None
        };

        let (chosen_ver, parsed_ver) = pick_version(
            &item.dep_name,
            &packument,
            &spec,
            locked_ver,
            precise_ver.copied(),
        )?;
        if chosen_ver.tarball.trim().is_empty() {
            return Err(Error::operational(
                "registry.malformed",
                format!(
                    "{} {}: missing dist.tarball in packument",
                    item.dep_name, chosen_ver.version
                ),
            ));
        }
        let integrity_raw = chosen_ver.integrity.as_deref().ok_or_else(|| {
            Error::operational(
                "npm.integrity_missing",
                format!(
                    "{} {} is missing dist.integrity in packument",
                    item.dep_name, chosen_ver.version
                ),
            )
        })?;
        let parsed_integrity = parse_sri_integrity(integrity_raw)?;

        let pkg = ResolvedPkg {
            version: chosen_ver.version.clone(),
            parsed_version: parsed_ver,
            resolved: chosen_ver.tarball.clone(),
            integrity: parsed_integrity.raw,
            dependencies: chosen_ver.dependencies.clone(),
            optional_dependencies: chosen_ver.optional_dependencies.clone(),
            peer_dependencies: chosen_ver.peer_dependencies.clone(),
            optional_peer_dependencies: chosen_ver.optional_peer_dependencies.clone(),
            bin: chosen_ver.bin.clone(),
            has_install_script: chosen_ver.has_install_script,
        };

        let pkg_edges = collect_packument_edges(&pkg);
        entries.insert(target_path.clone(), Entry::Pkg(pkg));
        outgoing.entry(item.parent_path.clone()).or_default().push((
            item.dep_name.clone(),
            target_path.clone(),
            edge_kind,
        ));
        edge_checks.push((
            item.parent_path,
            item.dep_name,
            spec,
            item.raw_spec,
            target_path.clone(),
        ));

        for (child_name, child_spec, child_kind) in pkg_edges {
            queue.push(Reverse(QueueItem {
                depth: item.depth + 1,
                parent_path: target_path.clone(),
                dep_name: child_name,
                raw_spec: child_spec,
                kind: kind_to_u8(child_kind),
            }));
        }
    }

    if let Some((name, ver)) = precise_target
        && !precise_matched
    {
        return Err(Error::operational(
            "lock.unresolvable",
            format!("--precise {ver} requested for {name}, which is not in the dependency graph"),
        ));
    }

    // Re-check every recorded edge against the final Node-resolution layout.
    for (parent_path, dep_name, spec, raw_spec, expected_target) in &edge_checks {
        let resolved = ancestors_from_parent(parent_path)
            .into_iter()
            .map(|anc| join_nm(&anc, dep_name))
            .find(|cand| entries.contains_key(cand));
        let Some(actual_target) = resolved else {
            return Err(Error::invariant(
                "lock.unresolvable",
                format!("edge {parent_path:?} -> {dep_name} lost its resolved target"),
            ));
        };
        if &actual_target != expected_target {
            let entry = entries.get(&actual_target).expect("checked exists");
            let ok = entry_satisfies(
                entry,
                dep_name,
                spec,
                raw_spec,
                source,
                &mut dist_tags_cache,
            )?;
            if !ok {
                return Err(Error::operational(
                    "lock.unresolvable",
                    format!(
                        "hoisted entry {actual_target:?} shadows {expected_target:?} with incompatible version for {dep_name}"
                    ),
                ));
            }
        }
    }

    // Propagate dev / optional / devOptional reachability flags.
    let mut reach: BTreeMap<String, ReachFlags> = BTreeMap::new();
    let mut worklist: Vec<(String, bool, bool)> = Vec::new();
    for dir in req.workspace.members.keys() {
        let root_key = if dir == "." {
            String::new()
        } else {
            dir.clone()
        };
        if let Some(edges) = outgoing.get(&root_key) {
            for (_, target, kind) in edges {
                let (dev, opt) = match kind {
                    EdgeKind::Prod => (false, false),
                    EdgeKind::Optional => (false, true),
                    EdgeKind::Dev => (true, false),
                };
                if reach.entry(target.clone()).or_default().mark(dev, opt) {
                    worklist.push((target.clone(), dev, opt));
                }
            }
        }
    }
    while let Some((node, in_dev, in_opt)) = worklist.pop() {
        if let Some(edges) = outgoing.get(&node) {
            for (_, target, kind) in edges {
                let next_opt = in_opt || matches!(kind, EdgeKind::Optional);
                if reach
                    .entry(target.clone())
                    .or_default()
                    .mark(in_dev, next_opt)
                {
                    worklist.push((target.clone(), in_dev, next_opt));
                }
            }
        }
    }

    let bytes = render_lock_v3(req.workspace, &entries, &reach)?;
    let packages = entries.len().saturating_sub(1);
    Ok(JsResolveOutcome {
        bytes,
        packages,
        lockfile_version: 3,
    })
}

fn entry_satisfies(
    entry: &Entry,
    dep_name: &str,
    spec: &DepSpec,
    raw_spec: &str,
    source: &mut impl PackumentSource,
    dist_tags_cache: &mut BTreeMap<String, BTreeMap<String, String>>,
) -> Result<bool> {
    match entry {
        Entry::Link(link) => {
            if raw_spec.trim() == "*" || raw_spec.trim().is_empty() {
                return Ok(true);
            }
            let Some(ver) = &link.version else {
                return Ok(false);
            };
            match spec {
                DepSpec::Range(r) => Ok(r.satisfies(ver)),
                DepSpec::Tag(_) => Ok(false),
            }
        }
        Entry::Pkg(pkg) => match spec {
            DepSpec::Range(r) => Ok(r.satisfies(&pkg.parsed_version)),
            DepSpec::Tag(tag) => {
                if !dist_tags_cache.contains_key(dep_name) {
                    let packument = source.get_packument(dep_name)?;
                    dist_tags_cache.insert(dep_name.to_string(), packument.dist_tags);
                }
                let want = dist_tags_cache
                    .get(dep_name)
                    .and_then(|tags| tags.get(tag))
                    .map(String::as_str);
                Ok(want == Some(pkg.version.as_str()))
            }
        },
        Entry::Root | Entry::WorkspaceMember(_) => Ok(false),
    }
}

fn pick_version<'a>(
    name: &str,
    packument: &'a Packument,
    spec: &DepSpec,
    locked_ver: Option<&str>,
    precise_ver: Option<&str>,
) -> Result<(&'a PackumentVersion, Version)> {
    let matches_spec = |ver_str: &str, parsed: &Version| -> bool {
        match spec {
            DepSpec::Range(r) => r.satisfies(parsed),
            DepSpec::Tag(tag) => packument.dist_tags.get(tag).map(String::as_str) == Some(ver_str),
        }
    };

    if let Some(exact) = precise_ver {
        let Some(entry) = packument.versions.get(exact) else {
            return Err(Error::operational(
                "lock.unresolvable",
                format!("{name} has no published version {exact}"),
            ));
        };
        let parsed = Version::parse(exact).map_err(|e| {
            Error::operational(
                "lock.unresolvable",
                format!("{name}@{exact} is not valid semver: {e}"),
            )
        })?;
        if !matches_spec(exact, &parsed) {
            return Err(Error::operational(
                "lock.unresolvable",
                format!("{name}@{exact} does not satisfy required specifier"),
            ));
        }
        return Ok((entry, parsed));
    }

    if let Some(locked) = locked_ver
        && let Some(entry) = packument.versions.get(locked)
        && let Ok(parsed) = Version::parse(locked)
        && matches_spec(locked, &parsed)
    {
        return Ok((entry, parsed));
    }

    match spec {
        DepSpec::Tag(tag) => {
            let Some(tag_ver) = packument.dist_tags.get(tag) else {
                return Err(Error::operational(
                    "lock.unresolvable",
                    format!("{name} has no dist-tag {tag:?}"),
                ));
            };
            let Some(entry) = packument.versions.get(tag_ver) else {
                return Err(Error::operational(
                    "lock.unresolvable",
                    format!("{name} dist-tag {tag:?} points to missing version {tag_ver}"),
                ));
            };
            let parsed = Version::parse(tag_ver).map_err(|e| {
                Error::operational(
                    "registry.malformed",
                    format!("{name}@{tag_ver} is not valid semver: {e}"),
                )
            })?;
            Ok((entry, parsed))
        }
        DepSpec::Range(range) => {
            if let Some(latest) = packument.dist_tags.get("latest")
                && let Some(entry) = packument.versions.get(latest)
                && let Ok(parsed) = Version::parse(latest)
                && range.satisfies(&parsed)
            {
                return Ok((entry, parsed));
            }
            let mut best: Option<(&PackumentVersion, Version)> = None;
            for (ver_str, entry) in &packument.versions {
                let Ok(parsed) = Version::parse(ver_str) else {
                    continue;
                };
                if !range.satisfies(&parsed) {
                    continue;
                }
                let replace = match &best {
                    None => true,
                    Some((_, prev)) => cmp_precedence(&parsed, prev).is_gt(),
                };
                if replace {
                    best = Some((entry, parsed));
                }
            }
            best.ok_or_else(|| {
                Error::operational(
                    "lock.unresolvable",
                    format!("no published version of {name} satisfies the required range"),
                )
            })
        }
    }
}

fn collect_manifest_edges(
    manifest: &PackageJson,
    include_dev: bool,
) -> Vec<(String, String, EdgeKind)> {
    let mut map: BTreeMap<String, (String, EdgeKind)> = BTreeMap::new();
    if include_dev {
        for (k, v) in &manifest.dev_dependencies {
            map.insert(k.clone(), (v.clone(), EdgeKind::Dev));
        }
    }
    for (k, v) in &manifest.optional_dependencies {
        map.insert(k.clone(), (v.clone(), EdgeKind::Optional));
    }
    for (k, v) in &manifest.dependencies {
        map.insert(k.clone(), (v.clone(), EdgeKind::Prod));
    }
    for (k, v) in &manifest.peer_dependencies {
        if manifest.optional_peer_dependencies.contains(k) {
            continue;
        }
        map.entry(k.clone())
            .or_insert_with(|| (v.clone(), EdgeKind::Prod));
    }
    map.into_iter()
        .map(|(name, (spec, kind))| (name, spec, kind))
        .collect()
}

fn collect_packument_edges(pkg: &ResolvedPkg) -> Vec<(String, String, EdgeKind)> {
    let mut map: BTreeMap<String, (String, EdgeKind)> = BTreeMap::new();
    for (k, v) in &pkg.optional_dependencies {
        map.insert(k.clone(), (v.clone(), EdgeKind::Optional));
    }
    for (k, v) in &pkg.dependencies {
        map.insert(k.clone(), (v.clone(), EdgeKind::Prod));
    }
    for (k, v) in &pkg.peer_dependencies {
        if pkg.optional_peer_dependencies.contains(k) {
            continue;
        }
        map.entry(k.clone())
            .or_insert_with(|| (v.clone(), EdgeKind::Prod));
    }
    map.into_iter()
        .map(|(name, (spec, kind))| (name, spec, kind))
        .collect()
}

/// Ancestors ordered from innermost (`parent_path`) up to root `""`.
fn ancestors_from_parent(parent_path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if parent_path.is_empty() {
        out.push(String::new());
        return out;
    }
    let mut cur = parent_path;
    loop {
        out.push(cur.to_string());
        if let Some((prefix, _)) = cur.rsplit_once("/node_modules/") {
            cur = prefix;
        } else {
            out.push(String::new());
            break;
        }
    }
    out
}

fn join_nm(parent: &str, dep_name: &str) -> String {
    if parent.is_empty() {
        format!("node_modules/{dep_name}")
    } else {
        format!("{parent}/node_modules/{dep_name}")
    }
}

fn render_lock_v3(
    workspace: &JsWorkspace,
    entries: &BTreeMap<String, Entry>,
    reach: &BTreeMap<String, ReachFlags>,
) -> Result<Vec<u8>> {
    let mut packages = Map::new();
    for (install_path, entry) in entries {
        let obj = match entry {
            Entry::Root => render_manifest_entry(&workspace.root_manifest, true),
            Entry::WorkspaceMember(dir) => {
                let member = workspace.members.get(dir).expect("member exists");
                let mut m = render_manifest_entry(&member.manifest, false);
                if !m.contains_key("name") {
                    m.insert("name".to_string(), Value::String(member.name.clone()));
                }
                m
            }
            Entry::Link(link) => {
                let mut m = Map::new();
                m.insert("link".to_string(), Value::Bool(true));
                m.insert(
                    "resolved".to_string(),
                    Value::String(link.member_dir.clone()),
                );
                m
            }
            Entry::Pkg(pkg) => {
                let mut m = Map::new();
                if !pkg.bin.is_empty() {
                    m.insert("bin".to_string(), string_map_val(&pkg.bin));
                }
                if !pkg.dependencies.is_empty() {
                    m.insert(
                        "dependencies".to_string(),
                        string_map_val(&pkg.dependencies),
                    );
                }
                if let Some(flags) = reach.get(install_path)
                    && !flags.prod_req
                {
                    if flags.prod_opt {
                        m.insert("optional".to_string(), Value::Bool(true));
                    } else if flags.dev_req {
                        m.insert("dev".to_string(), Value::Bool(true));
                    } else if flags.dev_opt {
                        m.insert("devOptional".to_string(), Value::Bool(true));
                    }
                }
                if pkg.has_install_script {
                    m.insert("hasInstallScript".to_string(), Value::Bool(true));
                }
                m.insert(
                    "integrity".to_string(),
                    Value::String(pkg.integrity.clone()),
                );
                if !pkg.optional_dependencies.is_empty() {
                    m.insert(
                        "optionalDependencies".to_string(),
                        string_map_val(&pkg.optional_dependencies),
                    );
                }
                if !pkg.peer_dependencies.is_empty() {
                    m.insert(
                        "peerDependencies".to_string(),
                        string_map_val(&pkg.peer_dependencies),
                    );
                }
                m.insert("resolved".to_string(), Value::String(pkg.resolved.clone()));
                m.insert("version".to_string(), Value::String(pkg.version.clone()));
                m
            }
        };
        packages.insert(install_path.clone(), Value::Object(obj));
    }

    let mut root = Map::new();
    root.insert("lockfileVersion".to_string(), Value::from(3u32));
    if let Some(name) = &workspace.root_manifest.name {
        root.insert("name".to_string(), Value::String(name.clone()));
    }
    root.insert("packages".to_string(), Value::Object(packages));
    root.insert("requires".to_string(), Value::Bool(true));
    if let Some(ver) = &workspace.root_manifest.version {
        root.insert("version".to_string(), Value::String(ver.clone()));
    }

    let mut bytes = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|e| {
        Error::operational(
            "js.lock_invalid",
            format!("failed to serialize package-lock.json: {e}"),
        )
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn render_manifest_entry(manifest: &PackageJson, is_root: bool) -> Map<String, Value> {
    let mut m = Map::new();
    if !manifest.dependencies.is_empty() {
        m.insert(
            "dependencies".to_string(),
            string_map_val(&manifest.dependencies),
        );
    }
    if !manifest.dev_dependencies.is_empty() {
        m.insert(
            "devDependencies".to_string(),
            string_map_val(&manifest.dev_dependencies),
        );
    }
    if let Some(name) = &manifest.name {
        m.insert("name".to_string(), Value::String(name.clone()));
    }
    if !manifest.optional_dependencies.is_empty() {
        m.insert(
            "optionalDependencies".to_string(),
            string_map_val(&manifest.optional_dependencies),
        );
    }
    if !manifest.peer_dependencies.is_empty() {
        m.insert(
            "peerDependencies".to_string(),
            string_map_val(&manifest.peer_dependencies),
        );
    }
    if let Some(ver) = &manifest.version {
        m.insert("version".to_string(), Value::String(ver.clone()));
    }
    if is_root && !manifest.workspaces.is_empty() {
        m.insert(
            "workspaces".to_string(),
            Value::Array(
                manifest
                    .workspaces
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    m
}

fn string_map_val(map: &BTreeMap<String, String>) -> Value {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;
    use sha2::{Digest, Sha512};

    use super::*;
    use crate::manifest::JsMember;

    fn sri(seed: &str) -> String {
        let digest = Sha512::digest(seed.as_bytes());
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(digest.len().div_ceil(3) * 4);
        for chunk in digest.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        format!("sha512-{out}")
    }

    struct MemSource(BTreeMap<String, Packument>);

    impl MemSource {
        fn new() -> Self {
            Self(BTreeMap::new())
        }

        fn add(&mut self, name: &str, body: Value) {
            let p = Packument::parse(name, &serde_json::to_vec(&body).expect("json"))
                .expect("packument");
            self.0.insert(name.to_string(), p);
        }
    }

    impl PackumentSource for MemSource {
        fn get_packument(&mut self, name: &str) -> Result<Packument> {
            self.0.get(name).cloned().ok_or_else(|| {
                Error::operational("registry.not_found", format!("missing packument {name}"))
            })
        }
    }

    fn ws_with_root(root: PackageJson) -> JsWorkspace {
        let mut members = BTreeMap::new();
        members.insert(
            ".".to_string(),
            JsMember {
                name: root.name.clone().unwrap_or_else(|| "app".to_string()),
                dir: ".".to_string(),
                manifest_path: "package.json".to_string(),
                manifest: root.clone(),
                tsconfigs: Vec::new(),
                local_deps: Vec::new(),
                local_dev_deps: Vec::new(),
            },
        );
        JsWorkspace {
            root_dir: "/ws".into(),
            root_manifest: root,
            members,
        }
    }

    fn ver_json(name: &str, ver: &str, deps: Value) -> Value {
        json!({
            "dist": {
                "tarball": format!("https://registry.npmjs.org/{name}/-/{name}-{ver}.tgz"),
                "integrity": sri(&format!("{name}@{ver}")),
            },
            "dependencies": deps,
        })
    }

    #[test]
    fn diamond_dedupes_and_round_trips_canonical_v3() {
        let mut src = MemSource::new();
        src.add(
            "a",
            json!({"name": "a", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("a", "1.0.0", json!({"shared": "^1.0.0"}))}}),
        );
        src.add(
            "b",
            json!({"name": "b", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("b", "1.0.0", json!({"shared": "^1.1.0"}))}}),
        );
        src.add(
            "shared",
            json!({"name": "shared", "dist-tags": {"latest": "1.2.0"}, "versions": {"1.0.0": ver_json("shared", "1.0.0", json!({})), "1.2.0": ver_json("shared", "1.2.0", json!({}))}}),
        );

        let root = PackageJson::parse(
            br#"{"name":"app","version":"1.0.0","dependencies":{"a":"^1.0.0","b":"^1.0.0"}}"#,
            Path::new("package.json"),
        )
        .expect("root");
        let ws = ws_with_root(root);
        let req = JsResolveRequest {
            workspace: &ws,
            existing_lock: None,
            generate_fresh: true,
            update_packages: BTreeSet::new(),
            precise: None,
        };
        let out1 = resolve_npm_lock(&req, &mut src).expect("resolve 1");
        let out2 = resolve_npm_lock(&req, &mut src).expect("resolve 2");
        assert_eq!(out1.bytes, out2.bytes, "must be byte-identical");
        assert_eq!(out1.packages, 3);
        assert!(PackageLock::check_canonical(&out1.bytes).expect("canonical"));
        let parsed =
            PackageLock::parse(&out1.bytes, Path::new("package-lock.json")).expect("parse");
        parsed.validate_workspace(&ws).expect("validate workspace");
        assert_eq!(parsed.packages["node_modules/shared"].version, "1.2.0");
    }

    #[test]
    fn conflict_nests_incompatible_version_and_handles_peers() {
        let mut src = MemSource::new();
        src.add(
            "a",
            json!({"name": "a", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("a", "1.0.0", json!({"dep": "^2.0.0"}))}}),
        );
        src.add(
            "dep",
            json!({
                "name": "dep",
                "dist-tags": {"latest": "2.0.0"},
                "versions": {
                    "1.0.0": ver_json("dep", "1.0.0", json!({})),
                    "2.0.0": {
                        "dist": {
                            "tarball": "https://registry.npmjs.org/dep/-/dep-2.0.0.tgz",
                            "integrity": sri("dep@2.0.0")
                        },
                        "peerDependencies": {"peer-req": "^1.0.0", "peer-opt": "^1.0.0"},
                        "peerDependenciesMeta": {"peer-opt": {"optional": true}}
                    }
                }
            }),
        );
        src.add(
            "peer-req",
            json!({"name": "peer-req", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("peer-req", "1.0.0", json!({}))}}),
        );

        let root = PackageJson::parse(
            br#"{"name":"app","version":"1.0.0","dependencies":{"dep":"^1.0.0","a":"^1.0.0"}}"#,
            Path::new("package.json"),
        )
        .expect("root");
        let ws = ws_with_root(root);
        let out = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: None,
                generate_fresh: true,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src,
        )
        .expect("resolve");
        let parsed = PackageLock::parse(&out.bytes, Path::new("package-lock.json")).expect("parse");
        assert_eq!(parsed.packages["node_modules/dep"].version, "1.0.0");
        assert_eq!(
            parsed.packages["node_modules/a/node_modules/dep"].version,
            "2.0.0"
        );
        assert!(parsed.packages.contains_key("node_modules/peer-req"));
        assert!(!parsed.packages.contains_key("node_modules/peer-opt"));
    }

    #[test]
    fn workspace_member_becomes_link_without_registry_fetch() {
        let mut src = MemSource::new();
        src.add(
            "ext",
            json!({"name": "ext", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("ext", "1.0.0", json!({}))}}),
        );
        let root = PackageJson::parse(
            br#"{"name":"mono","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"@mono/lib":"^1.0.0","ext":"^1.0.0"}}"#,
            Path::new("package.json"),
        )
        .expect("root");
        let lib = PackageJson::parse(
            br#"{"name":"@mono/lib","version":"1.2.0"}"#,
            Path::new("packages/lib/package.json"),
        )
        .expect("lib");
        let mut members = BTreeMap::new();
        members.insert(
            ".".to_string(),
            JsMember {
                name: "mono".to_string(),
                dir: ".".to_string(),
                manifest_path: "package.json".to_string(),
                manifest: root.clone(),
                tsconfigs: Vec::new(),
                local_deps: vec!["@mono/lib".to_string()],
                local_dev_deps: Vec::new(),
            },
        );
        members.insert(
            "packages/lib".to_string(),
            JsMember {
                name: "@mono/lib".to_string(),
                dir: "packages/lib".to_string(),
                manifest_path: "packages/lib/package.json".to_string(),
                manifest: lib,
                tsconfigs: Vec::new(),
                local_deps: Vec::new(),
                local_dev_deps: Vec::new(),
            },
        );
        let ws = JsWorkspace {
            root_dir: "/ws".into(),
            root_manifest: root,
            members,
        };
        let out = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: None,
                generate_fresh: true,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src,
        )
        .expect("resolve");
        let parsed = PackageLock::parse(&out.bytes, Path::new("package-lock.json")).expect("parse");
        parsed.validate_workspace(&ws).expect("validate");
        assert!(parsed.packages["node_modules/@mono/lib"].link);
        assert_eq!(
            parsed.packages["node_modules/@mono/lib"]
                .resolved
                .as_deref(),
            Some("packages/lib")
        );
    }

    #[test]
    fn update_keeps_locked_package_bump_and_precise_fail_cleanly() {
        let mut src = MemSource::new();
        src.add(
            "foo",
            json!({"name": "foo", "dist-tags": {"latest": "1.2.0"}, "versions": {"1.0.0": ver_json("foo", "1.0.0", json!({})), "1.2.0": ver_json("foo", "1.2.0", json!({}))}}),
        );
        let root = PackageJson::parse(
            br#"{"name":"app","version":"1.0.0","dependencies":{"foo":"^1.0.0"}}"#,
            Path::new("package.json"),
        )
        .expect("root");
        let ws = ws_with_root(root);

        // First generate with 1.0.0 as latest.
        let mut src_old = MemSource::new();
        src_old.add(
            "foo",
            json!({"name": "foo", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": ver_json("foo", "1.0.0", json!({}))}}),
        );
        let initial = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: None,
                generate_fresh: true,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src_old,
        )
        .expect("initial");
        let lock =
            PackageLock::parse(&initial.bytes, Path::new("package-lock.json")).expect("parse");

        // Update without -p keeps 1.0.0.
        let kept = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: Some(&lock),
                generate_fresh: false,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src,
        )
        .expect("kept");
        let kept_lock =
            PackageLock::parse(&kept.bytes, Path::new("package-lock.json")).expect("parse");
        assert_eq!(kept_lock.packages["node_modules/foo"].version, "1.0.0");

        // Update -p foo bumps to 1.2.0.
        let mut one = BTreeSet::new();
        one.insert("foo".to_string());
        let bumped = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: Some(&lock),
                generate_fresh: false,
                update_packages: one.clone(),
                precise: None,
            },
            &mut src,
        )
        .expect("bumped");
        let bumped_lock =
            PackageLock::parse(&bumped.bytes, Path::new("package-lock.json")).expect("parse");
        assert_eq!(bumped_lock.packages["node_modules/foo"].version, "1.2.0");

        // --precise 9.9.9 fails lock.unresolvable.
        let err = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &ws,
                existing_lock: Some(&lock),
                generate_fresh: false,
                update_packages: one,
                precise: Some("9.9.9"),
            },
            &mut src,
        )
        .expect_err("must fail");
        assert_eq!(err.code, "lock.unresolvable");
    }

    #[test]
    fn rejects_unsupported_spec_and_missing_integrity() {
        let mut src = MemSource::new();
        let bad_ws = ws_with_root(
            PackageJson::parse(
                br#"{"name":"app","version":"1.0.0","dependencies":{"x":"github:org/repo"}}"#,
                Path::new("package.json"),
            )
            .expect("root"),
        );
        let err = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &bad_ws,
                existing_lock: None,
                generate_fresh: true,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src,
        )
        .expect_err("unsupported spec");
        assert_eq!(err.code, "lock.js_spec_unsupported");

        src.add(
            "nointegrity",
            json!({
                "name": "nointegrity",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {
                        "dist": {"tarball": "https://registry.npmjs.org/nointegrity/-/nointegrity-1.0.0.tgz"}
                    }
                }
            }),
        );
        let missing_ws = ws_with_root(
            PackageJson::parse(
                br#"{"name":"app","version":"1.0.0","dependencies":{"nointegrity":"^1.0.0"}}"#,
                Path::new("package.json"),
            )
            .expect("root"),
        );
        let err = resolve_npm_lock(
            &JsResolveRequest {
                workspace: &missing_ws,
                existing_lock: None,
                generate_fresh: true,
                update_packages: BTreeSet::new(),
                precise: None,
            },
            &mut src,
        )
        .expect_err("missing integrity");
        assert_eq!(err.code, "npm.integrity_missing");
    }
}
