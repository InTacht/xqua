//! One JSON envelope for every `--json` command, plus human text.

use clap::ValueEnum;
use serde_json::{Map, Value, json};
use xqua_os::Error;

/// Shared `--progress <auto|plain|off>` CLI flag for `fetch`, `exec`, and `xtask`.
#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProgressArg {
    /// Emit progress on stderr unless `--json` is active.
    #[default]
    Auto,
    /// Always emit newline-delimited progress on stderr (unless `-q`/`--quiet`).
    Plain,
    /// Suppress progress output.
    Off,
}

impl ProgressArg {
    /// Convert to [`xqua_engine::ProgressMode`].
    pub fn into_mode(self) -> xqua_engine::ProgressMode {
        match self {
            ProgressArg::Auto => xqua_engine::ProgressMode::Auto,
            ProgressArg::Plain => xqua_engine::ProgressMode::Plain,
            ProgressArg::Off => xqua_engine::ProgressMode::Off,
        }
    }
}

/// What a command prints.
#[derive(Debug)]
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

fn data_envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({
        "v": 1,
        "ok": ok,
        "command": command,
        "data": data,
    })
}

/// Print one `--json` data envelope to stdout.
pub fn print_data(command: &str, ok: bool, data: Value) {
    let envelope = data_envelope(command, ok, data);
    println!("{}", serde_json::to_string(&envelope).expect("encode"));
}

/// Print the result and exit nonzero on failure.
pub fn finish(command: &str, json: bool, result: xqua_os::Result<Output>) {
    match result {
        Ok(output) => {
            if json {
                print_data(command, true, output.data);
            } else if !output.human.is_empty() {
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::data_envelope;

    #[test]
    fn data_envelope_sets_ok_without_error_key() {
        for ok in [true, false] {
            let data = json!({ "exit": if ok { 0 } else { 101 } });
            let env = data_envelope("test", ok, data.clone());
            assert_eq!(env["v"], 1);
            assert_eq!(env["ok"], ok);
            assert_eq!(env["command"], "test");
            assert_eq!(env["data"], data);
            assert!(env.get("error").is_none());
        }
    }
}
