//! Engine GC, called with no lock held, before ranks 20 and 21:
//! (1) engine dirs whose root is gone, then over `engine_dir_budget_bytes`
//! least recently used first; (1b) the shared store GC (ranks
//! 19 and 23 released at its end, then its trash deleted); (2) the bridge GC
//! for bridge build dirs and vendor dirs; (3) the joint ceiling over engine,
//! bridge, and shared bytes; (4) low disk, then `build.disk_full`. Steps 3
//! and 4 try `23x` first, then each engine dir's rank 26, and evict engine
//! dirs before shared entries. Busy means skip; the pending enginekey is
//! never a candidate.

use serde_json::json;
use xqua_bridge::{Keep, Note};
use xqua_cas::Cas;
use xqua_home::{Config, Home};
use xqua_os::{Error, Host, LockMode, Result};

use crate::{
    plan::EnginePlan,
    receipt::{Owner, owner_path},
    shared::{self, Store},
};

/// Every engine dir's owner, least recently used first. Recency is the
/// later of `last_used_ms` and the file's mtime (a run that executed
/// nothing only refreshes the mtime). An unparsable owner file
/// (torn, empty) still names an eviction candidate: recency 0, bytes
/// re-walked, root unknown (`None`), never invisible.
fn owners(home: &Home) -> Vec<(String, Owner, Option<String>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(home.path("build/engine/owners")) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(key) = name.strip_suffix(".json") else {
            continue;
        };
        let mtime_ms = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis() as u64);
        match std::fs::read(entry.path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Owner>(&bytes).ok())
        {
            Some(mut owner) => {
                owner.last_used_ms = owner.last_used_ms.max(mtime_ms);
                let root = Some(owner.root.clone());
                out.push((key.to_string(), owner, root));
            }
            None => {
                let dir = home.path("build/engine/dirs").join(key);
                let owner = Owner {
                    v: 1,
                    checkout_id: String::new(),
                    root: String::new(),
                    toolchain_id: String::new(),
                    target: String::new(),
                    last_used_ms: 0,
                    bytes: crate::receipt::tree_bytes(&dir),
                };
                out.push((key.to_string(), owner, None));
            }
        }
    }
    out.sort_by(|a, b| {
        a.1.last_used_ms
            .cmp(&b.1.last_used_ms)
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

/// Evict one engine dir under its own try-locked rank 26. False when busy.
fn evict(
    host: &Host<'_>,
    home: &Home,
    key: &str,
    reason: &str,
    notes: &mut Vec<Note>,
) -> Result<bool> {
    let lock = home.path("build/engine/locks").join(format!("{key}.lock"));
    let Some(guard) = xqua_os::try_lock_with(host.fs, &lock, LockMode::Exclusive)? else {
        return Ok(false);
    };
    host.barrier()?;
    let dir = home.path("build/engine/dirs").join(key);
    xqua_bridge::trash_dir(host, home, &dir, &format!("engine-{key}"))?;
    let _ = std::fs::remove_file(owner_path(home, key));
    drop(guard);
    notes.push(Note {
        kind: "build.evicted",
        data: json!({"kind": "engine", "enginekey": key, "reason": reason}),
    });
    Ok(true)
}

/// The engine preflight GC for `plan`.
pub fn preflight_gc(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    plan: &EnginePlan,
    config: &Config,
) -> Result<Vec<Note>> {
    collect(
        host,
        home,
        cas,
        &plan.enginekey,
        &plan.inputs.vendor_id,
        config,
    )
}

pub(crate) fn collect(
    host: &Host<'_>,
    home: &Home,
    cas: &Cas<'_>,
    pending: &str,
    vendor_id: &str,
    config: &Config,
) -> Result<Vec<Note>> {
    let mut notes = Vec::new();
    // (1) root gone, then the engine budget.
    let mut live: Vec<(String, Owner)> = Vec::new();
    for (key, owner, root) in owners(home) {
        if key != pending
            && root.is_some_and(|root| !std::path::Path::new(&root).exists())
            && evict(host, home, &key, "root_gone", &mut notes)?
        {
            continue;
        }
        live.push((key, owner));
    }
    let mut engine_bytes: u64 = live.iter().map(|(_, o)| o.bytes).sum();
    let evict_lru = |live: &mut Vec<(String, Owner)>,
                     engine_bytes: &mut u64,
                     notes: &mut Vec<Note>,
                     reason: &str,
                     done: &dyn Fn(u64) -> bool|
     -> Result<()> {
        let mut index = 0;
        while index < live.len() && !done(*engine_bytes) {
            if live[index].0 != pending && evict(host, home, &live[index].0, reason, notes)? {
                *engine_bytes = engine_bytes.saturating_sub(live[index].1.bytes);
                live.remove(index);
            } else {
                index += 1;
            }
        }
        Ok(())
    };
    let budget = config.build_engine_dir_budget_bytes;
    evict_lru(
        &mut live,
        &mut engine_bytes,
        &mut notes,
        "over_budget",
        &|b| b <= budget,
    )?;
    // (1b) the shared store: entered by a 23x try, or forced.
    let store = Store::open(home)?;
    if let Some(hold) = shared::gc_enter(host, &store, config, &mut notes)? {
        shared::gc_passes(
            host,
            &store,
            &hold,
            config.build_shared_budget_bytes,
            "over_budget",
            &mut notes,
        )?;
        drop(hold);
    }
    store.empty_trash(host)?;
    // (2) bridge build dirs and vendor dirs, their bridge budgets and locks.
    notes.extend(xqua_bridge::gc_preflight(
        host,
        home,
        cas,
        Keep {
            vendor_id: Some(vendor_id),
            buildkey: None,
            fail_on_low_disk: false,
        },
    )?);
    // (3) the joint ceiling: 23x try first, engine dirs, then shared entries.
    let bridge_bytes = xqua_bridge::build_dir_bytes(host, home)?;
    let joint = config.build_joint_dir_budget_bytes;
    // The ledger: the shared store's overshoot bound covers this ceiling too.
    let shared_bytes = store.ledger_bytes().unwrap_or_else(|| store.bytes());
    if engine_bytes
        .saturating_add(bridge_bytes)
        .saturating_add(shared_bytes)
        > joint
    {
        let hold = shared::gc_try(&store)?;
        evict_lru(
            &mut live,
            &mut engine_bytes,
            &mut notes,
            "joint_budget",
            &|b| b.saturating_add(bridge_bytes).saturating_add(shared_bytes) <= joint,
        )?;
        if let Some(hold) = &hold {
            let rest = engine_bytes.saturating_add(bridge_bytes);
            shared::gc_evict(host, &store, hold, "joint_budget", &mut notes, &|s| {
                s.saturating_add(rest) <= joint
            })?;
        }
        drop(hold);
        store.empty_trash(host)?;
    }
    // (4) low disk: 23x try first, engine dirs, then shared entries.
    let low = config.build_low_disk_bytes;
    let free = || xqua_os::free_bytes(home.root()).ok().flatten();
    if free().is_some_and(|f| f < low) {
        let hold = shared::gc_try(&store)?;
        evict_lru(
            &mut live,
            &mut engine_bytes,
            &mut notes,
            "low_disk",
            &|_| free().is_none_or(|f| f >= low),
        )?;
        if let Some(hold) = &hold {
            shared::gc_evict(host, &store, hold, "low_disk", &mut notes, &|_| {
                free().is_none_or(|f| f >= low)
            })?;
        }
        drop(hold);
        store.empty_trash(host)?;
    }
    if let Some(f) = free()
        && f < low
    {
        return Err(Error::operational(
            "build.disk_full",
            format!("{f} bytes free is under build.low_disk_bytes = {low} after eviction"),
        ));
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;

    use super::*;

    #[test]
    fn test_engine_gc_unparsable_owner_evicted() {
        // A torn or zero-length owner file never hides its engine
        // dir from GC: it is a candidate with recency 0 and walked bytes.
        let dir = xqua_test_support::scratch("engine-gc-owner");
        let host = Host::real();
        let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        let keep = "c".repeat(16);
        for (key, owner) in [
            ("a".repeat(16), "{\"v\":1,\"checkout".to_string()),
            ("b".repeat(16), String::new()),
            (
                keep.clone(),
                format!(
                    "{{\"v\":1,\"checkout_id\":\"x\",\"root\":{:?},\"toolchain_id\":\"t\",\"target\":\"h\",\"last_used_ms\":1,\"bytes\":1000}}",
                    dir.to_string_lossy()
                ),
            ),
        ] {
            let engine = home.path("build/engine/dirs").join(&key);
            std::fs::create_dir_all(&engine).expect("engine dir");
            std::fs::write(engine.join("blob"), vec![0u8; 1000]).expect("bytes");
            std::fs::write(owner_path(&home, &key), owner).expect("owner");
        }
        let listed = owners(&home);
        assert_eq!(listed.len(), 3);
        for (key, owner, root) in &listed[..2] {
            assert_ne!(key, &keep);
            assert_eq!(
                (owner.last_used_ms, owner.bytes, root.is_none()),
                (0, 1000, true)
            );
        }
        std::fs::write(
            home.path("config.toml"),
            "[build]\nengine_dir_budget_bytes = 1000\n",
        )
        .expect("config");
        let cas = Cas::new(&home, &host);
        let config = home.config(&host).expect("config");
        let notes = collect(&host, &home, &cas, "none", &"0".repeat(32), &config).expect("gc");
        let evicted: Vec<_> = notes
            .iter()
            .filter(|n| n.kind == "build.evicted")
            .map(|n| n.data["enginekey"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(evicted, ["a".repeat(16), "b".repeat(16)]);
        assert!(home.path("build/engine/dirs").join(&keep).exists());
    }
}
