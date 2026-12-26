//! The fixed job budget: both the CPU and the memory reservation bind.

use xqua_build::Budget;
use xqua_home::{Config, default_job_memory};

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn test_scheduler_slot_bound() {
    // The CPU count binds.
    let cpu_bound = Budget {
        cpu: 3,
        mem_bytes: 64 * GIB,
        mem_per_job: GIB,
        output_bytes: 64 * 1024 * 1024,
    };
    assert_eq!(cpu_bound.max_jobs(), 3);

    // A single CPU never makes the budget zero.
    let single = Budget {
        cpu: 1,
        mem_bytes: 64 * GIB,
        mem_per_job: GIB,
        output_bytes: 64 * 1024 * 1024,
    };
    assert_eq!(single.max_jobs(), 1);

    // 8 CPUs and the 4 jobs that every machine gets by memory.
    let defaults = Budget {
        cpu: 8,
        mem_bytes: 8 * GIB,
        mem_per_job: 2 * GIB,
        output_bytes: 64 * 1024 * 1024,
    };
    assert_eq!(defaults.max_jobs(), 4);
}

#[test]
fn test_scheduler_memory_bound() {
    // Four CPUs but memory for two jobs: memory binds.
    let memory_bound = Budget {
        cpu: 4,
        mem_bytes: 4 * GIB,
        mem_per_job: 2 * GIB,
        output_bytes: 64 * 1024 * 1024,
    };
    assert_eq!(memory_bound.max_jobs(), 2);

    // Less than one job of memory still runs one job.
    let tiny = Budget {
        cpu: 4,
        mem_bytes: 512 * 1024 * 1024,
        mem_per_job: 2 * GIB,
        output_bytes: 64 * 1024 * 1024,
    };
    assert_eq!(tiny.max_jobs(), 1);
}

const GENERATED: &str = "mem_bytes = 8589934592\nmem_per_job = 2147483648\n";

/// The config `Home::config` returns for these `[jobs]` keys on a machine with
/// `memory` bytes.
fn config(cpu: u32, jobs: &str, memory: Option<u64>) -> Config {
    let text = format!("[jobs]\ncpu = {cpu}\n{jobs}");
    let (mut config, _) = Config::parse(text.as_bytes()).expect("parse");
    if config.job_memory_source != xqua_home::JobMemorySource::User {
        config.mem_bytes = default_job_memory(memory);
    }
    config
}

#[test]
fn test_default_jobs_follow_memory() {
    for (cpu, memory, want) in [
        (16, Some(64 * GIB), 16),
        (16, Some(16 * GIB), 8),
        (16, Some(15 * GIB), 7),
        // As in every version before: a small machine, a container with a low
        // limit, and unknown memory get 4, or the CPU count if that is lower.
        (16, Some(2 * GIB), 4),
        (16, None, 4),
        (2, Some(2 * GIB), 2),
        (1, Some(64 * GIB), 1),
        (4, Some(64 * GIB), 4),
    ] {
        for keys in ["", GENERATED] {
            let jobs = Budget::from_config(&config(cpu, keys, memory)).max_jobs();
            assert_eq!(jobs, want, "{cpu} CPUs, {memory:?}, {keys:?}");
        }
    }
}

#[test]
fn test_jobs_never_below_previous_default() {
    let mut config = config(1, "", None);
    for cpu in 1..=64 {
        for gib in 1..=256 {
            config.jobs_cpu = cpu;
            config.mem_bytes = default_job_memory(Some(gib * GIB));
            let jobs = Budget::from_config(&config).max_jobs();
            assert!(
                jobs >= cpu.min(4) && jobs <= cpu,
                "{cpu} CPUs, {gib} GiB: {jobs}"
            );
            let memory = u64::from(jobs) * 2;
            assert!(memory <= gib.max(8), "{cpu} CPUs, {gib} GiB: {jobs}");
        }
    }
}

#[test]
fn test_requested_jobs_exceed_only_the_default() {
    let user = "mem_bytes = 8589934593\nmem_per_job = 2147483648\n";
    let one_key = "mem_bytes = 8589934592\n";
    for (keys, requested, want) in [
        ("", Some(8), 8),
        (GENERATED, Some(8), 8),
        // Never above the CPU count.
        ("", Some(100), 12),
        // A lower number limits the run, not the slots all runs share.
        ("", Some(2), 4),
        ("", None, 4),
        // What the user wrote is a hard cap.
        (user, Some(8), 4),
        (one_key, Some(8), 4),
        ("mem_bytes = 1073741824\n", Some(8), 1),
    ] {
        let budget = Budget::for_jobs(&config(12, keys, Some(4 * GIB)), requested);
        assert_eq!(budget.max_jobs(), want, "{keys:?}, -j {requested:?}");
    }
}
