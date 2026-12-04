//! The fixed job budget: both the CPU and the memory reservation bind.

use xqua_build::Budget;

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

    // The documented defaults: min(ncpus, 8) CPU jobs and 4 by memory.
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
