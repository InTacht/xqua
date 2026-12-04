//! Serve a directory tree as a sparse-registry fixture for the e2e script.
//!
//!   registry-fixture --root DIR --addr 127.0.0.1:PORT --log FILE
//!
//! A request path maps to `DIR/<path>`; a missing file is 404. A `<path>.etag`
//! sidecar supplies an ETag and enables 304 responses.

use std::path::PathBuf;

fn main() {
    let mut root = None;
    let mut addr = "127.0.0.1:0".to_string();
    let mut log = PathBuf::from("registry.log");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().map(PathBuf::from),
            "--addr" => addr = args.next().unwrap_or(addr),
            "--log" => log = args.next().map(PathBuf::from).unwrap_or(log),
            other => {
                eprintln!("registry-fixture: unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    let Some(root) = root else {
        eprintln!("registry-fixture: --root is required");
        std::process::exit(2);
    };
    if let Err(error) = xqua_test_support::registry::serve_directory(&root, &addr, &log) {
        eprintln!("registry-fixture: {error}");
        std::process::exit(1);
    }
}
