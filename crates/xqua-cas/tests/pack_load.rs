//! Record-pack contention probe (ruling H3). Many concurrent publishers
//! append to one pack that already holds `XQUA_PACK_LOAD_MB` MiB of records,
//! as an engine run's workers do, and the probe reports the longest single
//! `put_record`. Run it with an fsync load on the same filesystem:
//!
//! `XQUA_PACK_LOAD_DIR=<dir> cargo test -p xqua-cas --test pack_load -- --ignored --nocapture`

use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use xqua_cas::{Cas, hash::record_key};
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, NoFailpoints, RealClock, RealFs};

fn var(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "load probe; needs XQUA_PACK_LOAD_DIR"]
fn pack_contention_probe() {
    let Some(base) = std::env::var_os("XQUA_PACK_LOAD_DIR").map(PathBuf::from) else {
        panic!("set XQUA_PACK_LOAD_DIR");
    };
    let threads = var("XQUA_PACK_LOAD_THREADS", 8);
    let puts = var("XQUA_PACK_LOAD_PUTS", 40);
    let mb = var("XQUA_PACK_LOAD_MB", 12);
    let dir = base.join(format!("probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (fs, clock, fp) = (RealFs, RealClock, NoFailpoints);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf-8"));
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let cas = Cas::new(&home, &host);
    for n in 0..mb {
        let payload = vec![(n % 251) as u8; 1024 * 1024 - 1024];
        let mut payload = payload;
        payload.extend_from_slice(format!("pregrow-{n}").as_bytes());
        cas.put_record(&record_key(&payload), &payload)
            .expect("pregrow");
    }
    let barrier = Arc::new(Barrier::new(threads));
    let started = Instant::now();
    let mut latencies: Vec<Duration> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let barrier = Arc::clone(&barrier);
                let home = &home;
                scope.spawn(move || {
                    let (fs, clock, fp) = (RealFs, RealClock, NoFailpoints);
                    let host = Host {
                        fs: &fs,
                        clock: &clock,
                        fp: &fp,
                    };
                    let cas = Cas::new(home, &host);
                    barrier.wait();
                    let mut out = Vec::with_capacity(puts);
                    for n in 0..puts {
                        let payload = format!("{t}-{n}-{}", "r".repeat(4000)).into_bytes();
                        let at = Instant::now();
                        cas.put_record(&record_key(&payload), &payload)
                            .expect("put");
                        out.push(at.elapsed());
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("join"))
            .collect()
    });
    let total = started.elapsed();
    latencies.sort();
    let at = |q: usize| latencies[(latencies.len() - 1) * q / 100];
    println!(
        "PACK_LOAD threads={threads} puts={puts} pregrow_mb={mb} total_ms={} min_ms={} p50_ms={} p99_ms={} max_ms={}",
        total.as_millis(),
        latencies[0].as_millis(),
        at(50).as_millis(),
        at(99).as_millis(),
        latencies[latencies.len() - 1].as_millis(),
    );
    let _ = std::fs::remove_dir_all(&dir);
}
