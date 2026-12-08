//! One JSON envelope for every `--json` command, plus human text.

use serde_json::{Map, Value, json};
use xqua_os::Error;

/// What a command prints.
pub struct Output {
    /// Payload for `--json`.
    pub data: Value,
    /// Human text for the default output.
    pub human: String,
}

impl Output {
    /// Build an output from a JSON value and its human rendering.
    pub fn new(data: Value, human: impl Into<String>) -> Self {
        Self {
            data,
            human: human.into(),
        }
    }
}

/// Print the result and exit nonzero on failure.
pub fn finish(command: &str, json: bool, result: xqua_os::Result<Output>) {
    match result {
        Ok(output) => {
            if json {
                let envelope = json!({
                    "v": 1,
                    "ok": true,
                    "command": command,
                    "data": output.data,
                });
                println!("{}", serde_json::to_string(&envelope).expect("encode"));
            } else {
                println!("{}", output.human);
            }
        }
        Err(error) => {
            if json {
                let mut detail = Map::new();
                for (key, values) in &error.detail {
                    detail.insert(
                        key.clone(),
                        Value::Array(values.iter().cloned().map(Value::String).collect()),
                    );
                }
                let envelope = json!({
                    "v": 1,
                    "ok": false,
                    "command": command,
                    "error": {
                        "code": error.code,
                        "message": error.message,
                        "detail": Value::Object(detail),
                    },
                });
                println!("{}", serde_json::to_string(&envelope).expect("encode"));
            } else {
                eprintln!("xqua: {}: {}", error.code, error.message);
            }
            std::process::exit(error.exit);
        }
    }
}

/// Wrap an error that happens after a change as the rank-4 event failure.
pub fn event_after_change(error: Error) -> Error {
    Error::invariant(
        "event.append_failed",
        format!("change kept, event failed: {}", error.message),
    )
}
