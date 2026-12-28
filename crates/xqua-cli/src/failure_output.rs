//! Short `--json` data for a native `xqua test` with failing tests.
//!
//! Agents read this output on every failure. It leaves out what it says twice
//! and fields at their default value. The receipt file (`receipt_path`) has all
//! fields, and the sealed evidence the whole `failure_context`. Documented in docs/build-engine.md under
//! "Short output of a failing test"; every other run prints all fields.

use serde_json::{Map, Value};
use xqua_intel::DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES;

/// Counts of `data` that are left out at 0.
const DATA_COUNTS: [&str; 4] = [
    "read_patch_verified",
    "read_patch_untraced",
    "read_patch_truncated",
    "diagnosis",
];

/// Fields of `data.tests` that are left out at 0. The others always appear.
const TEST_COUNTS: [&str; 9] = [
    "suites_replayed_confined",
    "suites_pruned",
    "suites_quarantined",
    "quarantined_failed",
    "flaky_suites",
    "doctests_executed",
    "doctests_replayed",
    "doctests_replayed_confined",
    "cache_withheld",
];

/// Fields of `data.receipt` that the documentation describes. A field that is
/// documented later belongs here, too.
const RECEIPT_KEEPS: [&str; 12] = [
    "vendor_verify_ms",
    "crates_write_ms",
    "crates_wait_ms",
    "crates_check_ms",
    "noop_ms",
    "coordinator_ms",
    "io",
    "incremental",
    "jobserver",
    "racy",
    "sandbox",
    "units",
];

/// Hashes and cache details of `data.receipt.units`.
const UNIT_DROPS: [&str; 6] = [
    "key",
    "pre",
    "action_key",
    "scope",
    "placement",
    "stable_path_eligible",
];

/// Shorten `data` of a native test run in which a test failed.
pub fn shorten_failed_test(data: &mut Value) {
    let count = |name: &str| data["tests"][name].as_u64().unwrap_or(0);
    let failed = data["engine"] == "native"
        && data["exit"] != 0
        && count("failed") + count("doctests_failed") > 0;
    let Some(data) = data.as_object_mut().filter(|_| failed) else {
        return;
    };
    if let Some(receipt) = data.get_mut("receipt").and_then(Value::as_object_mut) {
        shorten_receipt(receipt);
    }
    if let Some(Value::Object(mut context)) = data.remove("failure_context") {
        shorten_context(&mut context, items(data));
        data.insert("failure_context".to_string(), Value::Object(context));
    }
    drop_defaults(data, &DATA_COUNTS);
    if let Some(report) = data.get_mut("diagnostics").and_then(Value::as_object_mut) {
        drop_defaults(report, &["suppressed_cascade", "machine_applicable_fixes"]);
        for item in objects(report.get_mut("items")) {
            shorten_item(item);
        }
    }
    if let Some(tests) = data.get_mut("tests").and_then(Value::as_object_mut) {
        drop_defaults(tests, &TEST_COUNTS);
        for suite in objects(tests.get_mut("suite_reports")) {
            suite.remove("test_key");
            // Paths behind `withheld_reason`, which is about the test cache.
            suite.remove("impure_samples");
            drop_defaults(
                suite,
                &["flaky", "quarantined", "ignored", "read_patch_entries"],
            );
        }
    }
}

fn shorten_receipt(receipt: &mut Map<String, Value>) {
    receipt.retain(|name, value| match name.as_str() {
        "gc_notes" | "shared_from" => !is_default(value),
        name => RECEIPT_KEEPS.contains(&name),
    });
    for unit in objects(receipt.get_mut("units")) {
        for name in UNIT_DROPS {
            unit.remove(name);
        }
        unit.retain(|name, value| match name.as_str() {
            "duration_ms" => true,
            "origin" => value != "clean",
            _ => !is_default(value),
        });
    }
}

/// `items` are the diagnostics, still complete.
fn shorten_context(context: &mut Map<String, Value>, items: &[Value]) {
    if context.get("budget_bytes") == Some(&DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES.into()) {
        context.remove("budget_bytes");
    }
    context.remove("base_commit");
    context.remove("overlay_files");
    drop_defaults(
        context,
        &["truncated", "omitted_failures", "omitted_callees"],
    );
    for frame in objects(context.get_mut("frames")) {
        let told = items.iter().any(|item| {
            ["suite", "test", "message"]
                .iter()
                .all(|name| frame.get(*name) == item["test_diff"].get(name))
        });
        if told {
            frame.remove("suite");
            frame.remove("message");
        }
        if frame.get("symbol") == frame.get("test") {
            frame.remove("symbol");
        }
        // The length and the last line follow from `content`.
        frame.remove("content_bytes");
        frame.remove("end_line");
        let package = frame.get("package").cloned();
        for callee in objects(frame.get_mut("callees")) {
            callee.remove("content_bytes");
            callee.remove("sig_end_line");
            if callee.get("package") == package.as_ref() {
                callee.remove("package");
            }
        }
    }
}

fn shorten_item(item: &mut Map<String, Value>) {
    let Some(mut diff) = item.remove("test_diff") else {
        return;
    };
    if let Some(diff) = diff.as_object_mut() {
        if diff.get("message") == item.get("primary_message") {
            diff.remove("message");
        }
        if diff.get("suite") == item.get("unit") {
            item.remove("unit");
        }
        if let Some(Value::String(place)) = diff.get_mut("panic_location") {
            shorten_doctest_path(place);
        }
    }
    item.insert("test_diff".to_string(), diff);
    drop_defaults(item, &["secondary_count"]);
    if item.get("duplicate_count") == Some(&1.into()) {
        item.remove("duplicate_count");
    }
    if let Some(span) = item.get_mut("primary_span").and_then(Value::as_object_mut) {
        for (end, start) in [("line_end", "line_start"), ("col_end", "col_start")] {
            if span.get(end) == span.get(start) {
                span.remove(end);
            }
        }
        if let Some(Value::String(file)) = span.get_mut("file") {
            shorten_doctest_path(file);
        }
    }
}

/// rustdoc compiles doctests in a temporary directory that is already gone.
/// The name of the test has the file and line of the doctest.
fn shorten_doctest_path(path: &mut String) {
    if let Some((_, inside)) = path.split_once("/tmp/rustdoctest")
        && let Some((_, rest)) = inside.split_once('/')
    {
        *path = rest.to_string();
    }
}

fn items(data: &Map<String, Value>) -> &[Value] {
    data.get("diagnostics")
        .and_then(|report| report.get("items"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn objects(list: Option<&mut Value>) -> impl Iterator<Item = &mut Map<String, Value>> {
    list.and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
}

fn drop_defaults(map: &mut Map<String, Value>, names: &[&str]) {
    for name in names {
        if map.get(*name).is_some_and(is_default) {
            map.remove(*name);
        }
    }
}

fn is_default(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(on) => !on,
        Value::Number(number) => number.as_u64() == Some(0),
        Value::String(text) => text.is_empty(),
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_failed_tests_get_shorter() {
        let data = |engine: &str, exit: i32, failed: u32| {
            json!({
                "engine": engine, "exit": exit, "diagnosis": null, "state": "exited",
                "receipt": {
                    "state": "exited", "incremental": {"on": true},
                    "units": [
                        {"key": "k", "fresh": false, "origin": "clean"},
                        {"key": "k", "fresh": false, "origin": "local"},
                    ],
                },
                "tests": {"failed": failed, "doctests_failed": 0, "flaky_suites": 0},
            })
        };
        for (engine, exit, failed) in [("native", 0, 0), ("native", 101, 0), ("js", 1, 1)] {
            let full = data(engine, exit, failed);
            let mut out = full.clone();
            shorten_failed_test(&mut out);
            assert_eq!(out, full);
        }
        let mut out = data("native", 101, 1);
        shorten_failed_test(&mut out);
        assert_eq!(
            out,
            json!({
                "engine": "native", "exit": 101, "state": "exited",
                "receipt": {"incremental": {"on": true}, "units": [{}, {"origin": "local"}]},
                "tests": {"failed": 1, "doctests_failed": 0},
            })
        );
    }

    #[test]
    fn what_is_not_said_elsewhere_stays() {
        let mut out = json!({
            "engine": "native", "exit": 101,
            "tests": {"failed": 1, "flaky_suites": 2},
            "diagnostics": {"items": [{
                "primary_message": "short", "duplicate_count": 3, "unit": "a",
                "primary_span": {"line_start": 1, "line_end": 2},
                "test_diff": {"suite": "b", "test": "t", "message": "long"},
            }]},
            "failure_context": {
                "budget_bytes": 4096, "truncated": true,
                "frames": [
                    {"suite": "b", "test": "t", "message": "other", "symbol": "s",
                     "package": "p", "callees": [{"package": "q"}]},
                ],
            },
        });
        let full = out.clone();
        shorten_failed_test(&mut out);
        assert_eq!(out, full);
    }

    #[test]
    fn doctest_paths_lose_the_temporary_directory() {
        for (path, want) in [
            (
                "/h/scratch/ab/tmp/rustdoctestX1/bundle.rs:6:1",
                "bundle.rs:6:1",
            ),
            ("src/rustdoctest.rs:1:2", "src/rustdoctest.rs:1:2"),
            ("tests/a.rs:1:2", "tests/a.rs:1:2"),
        ] {
            let mut path = path.to_string();
            shorten_doctest_path(&mut path);
            assert_eq!(path, want);
        }
    }
}
