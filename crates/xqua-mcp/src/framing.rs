//! Bounded raw-`Read` stdio framing and recursive canonical JSON encoding.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
};

use serde::Serialize;
use serde_json::Value;

/// Maximum inbound JSON-RPC frame size in bytes (1 MiB, excluding line terminator).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

const READ_CHUNK_BYTES: usize = 8_192;

/// One event yielded by [`FrameReader::read_frame`].
#[derive(Debug, PartialEq, Eq)]
pub enum FrameEvent {
    /// One non-empty line within [`MAX_FRAME_BYTES`].
    Line(Vec<u8>),
    /// A line exceeded [`MAX_FRAME_BYTES`] and was drained through its terminator.
    Oversized { bytes_discarded: usize },
    /// Clean EOF on the input stream.
    Eof,
    /// Stop predicate became true before reading or after `ErrorKind::Interrupted`.
    Interrupted,
}

/// Outcome of writing one outbound JSON-RPC frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Frame written and flushed.
    Written,
    /// Peer closed the pipe (`BrokenPipe`).
    Disconnected,
}

/// Raw-`Read` newline-delimited frame reader that checks `should_stop` on
/// `EINTR` instead of swallowing interrupts inside `BufRead::read_line`.
pub struct FrameReader<R> {
    reader: R,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    eof: bool,
}

impl<R: Read> FrameReader<R> {
    /// Wrap a raw reader with an internal chunk buffer.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: vec![0u8; READ_CHUNK_BYTES],
            pos: 0,
            filled: 0,
            eof: false,
        }
    }

    /// Read the next non-empty line up to [`MAX_FRAME_BYTES`].
    ///
    /// Allocates up to `MAX_FRAME_BYTES + 2` raw bytes so a valid
    /// `MAX_FRAME_BYTES`-byte CRLF line succeeds, strips `\r` only when
    /// immediately preceding `\n`, skips empty lines, and drains oversized
    /// lines to the next `\n` (or EOF) so subsequent frames stay aligned.
    pub fn read_frame(&mut self, should_stop: &dyn Fn() -> bool) -> io::Result<FrameEvent> {
        let mut line = Vec::new();
        let mut oversized = false;
        let mut bytes_discarded: usize = 0;

        loop {
            if should_stop() {
                return Ok(FrameEvent::Interrupted);
            }

            if self.pos < self.filled {
                let chunk = &self.buf[self.pos..self.filled];
                if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                    let seg = &chunk[..nl];
                    self.pos += nl + 1;
                    if oversized {
                        bytes_discarded = bytes_discarded.saturating_add(seg.len() + 1);
                        return Ok(FrameEvent::Oversized { bytes_discarded });
                    }
                    let total_before_nl = line.len().saturating_add(seg.len());
                    if total_before_nl > MAX_FRAME_BYTES + 1 {
                        return Ok(FrameEvent::Oversized {
                            bytes_discarded: total_before_nl.saturating_add(1),
                        });
                    }
                    line.extend_from_slice(seg);
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    if line.len() > MAX_FRAME_BYTES {
                        return Ok(FrameEvent::Oversized {
                            bytes_discarded: total_before_nl.saturating_add(1),
                        });
                    }
                    if line.is_empty() {
                        continue;
                    }
                    return Ok(FrameEvent::Line(line));
                }

                // No newline in the current chunk.
                let chunk_len = chunk.len();
                if oversized {
                    bytes_discarded = bytes_discarded.saturating_add(chunk_len);
                } else if line.len().saturating_add(chunk_len) > MAX_FRAME_BYTES + 1 {
                    oversized = true;
                    bytes_discarded = line.len().saturating_add(chunk_len);
                    line.clear();
                    line.shrink_to(0);
                } else {
                    line.extend_from_slice(chunk);
                }
                self.pos = self.filled;
            }

            if self.eof {
                if oversized {
                    return Ok(FrameEvent::Oversized { bytes_discarded });
                }
                if line.is_empty() {
                    return Ok(FrameEvent::Eof);
                }
                // No trailing '\n' at EOF: never strip bare '\r'.
                if line.len() > MAX_FRAME_BYTES {
                    return Ok(FrameEvent::Oversized {
                        bytes_discarded: line.len(),
                    });
                }
                return Ok(FrameEvent::Line(line));
            }

            // Refill internal buffer via raw `Read::read`.
            loop {
                if should_stop() {
                    return Ok(FrameEvent::Interrupted);
                }
                match self.reader.read(&mut self.buf) {
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(n) => {
                        self.pos = 0;
                        self.filled = n;
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                        if should_stop() {
                            return Ok(FrameEvent::Interrupted);
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
}

/// Recursively canonicalized view of a `serde_json::Value` whose object keys
/// are strictly sorted in `BTreeMap` order regardless of `serde_json` features.
#[derive(Serialize)]
#[serde(untagged)]
enum CanonicalValue<'a> {
    Null,
    Bool(bool),
    Number(&'a serde_json::Number),
    String(&'a str),
    Array(Vec<CanonicalValue<'a>>),
    Object(BTreeMap<&'a str, CanonicalValue<'a>>),
}

impl<'a> CanonicalValue<'a> {
    fn from_value(value: &'a Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n),
            Value::String(s) => Self::String(s.as_str()),
            Value::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
            Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.as_str(), Self::from_value(v));
                }
                Self::Object(sorted)
            }
        }
    }
}

/// Encode `value` as compact canonical UTF-8 JSON with recursively sorted
/// `BTreeMap` object keys.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&CanonicalValue::from_value(value))
}

/// Encode `value` as a compact canonical JSON string.
pub fn canonical_json_string(value: &Value) -> Result<String, serde_json::Error> {
    let bytes = canonical_json_bytes(value)?;
    Ok(String::from_utf8(bytes).expect("serde_json emits valid UTF-8"))
}

/// Write one canonical JSON-RPC frame terminated by a single `\n` and flush.
pub fn write_frame<W: Write>(writer: &mut W, value: &Value) -> io::Result<WriteOutcome> {
    let bytes = canonical_json_bytes(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if let Err(err) = writer.write_all(&bytes) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(WriteOutcome::Disconnected);
        }
        return Err(err);
    }
    if let Err(err) = writer.write_all(b"\n") {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(WriteOutcome::Disconnected);
        }
        return Err(err);
    }
    if let Err(err) = writer.flush() {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(WriteOutcome::Disconnected);
        }
        return Err(err);
    }
    Ok(WriteOutcome::Written)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Cursor, Read, Write},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    use serde_json::json;

    use super::*;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct InterruptOnceReader {
        interrupted: bool,
        stop_flag: Arc<AtomicBool>,
    }

    impl Read for InterruptOnceReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                self.stop_flag.store(true, Ordering::SeqCst);
                return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
            }
            Ok(0)
        }
    }

    #[test]
    fn test_framing_crlf_eof_and_oversized_cap() {
        let mut input = Vec::new();
        input.extend_from_slice(b"\r\n\n");
        input.extend_from_slice(b"{\"a\":1}\r\n");
        let oversized = vec![b'x'; MAX_FRAME_BYTES + 100];
        input.extend_from_slice(&oversized);
        input.push(b'\n');
        input.extend_from_slice(b"{\"b\":2}\n");
        input.extend_from_slice(b"{\"c\":3}");

        let mut reader = FrameReader::new(Cursor::new(input));
        let never = || false;
        assert_eq!(
            reader.read_frame(&never).unwrap(),
            FrameEvent::Line(b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            reader.read_frame(&never).unwrap(),
            FrameEvent::Oversized {
                bytes_discarded: MAX_FRAME_BYTES + 101
            }
        );
        assert_eq!(
            reader.read_frame(&never).unwrap(),
            FrameEvent::Line(b"{\"b\":2}".to_vec())
        );
        assert_eq!(
            reader.read_frame(&never).unwrap(),
            FrameEvent::Line(b"{\"c\":3}".to_vec())
        );
        assert_eq!(reader.read_frame(&never).unwrap(), FrameEvent::Eof);

        // Exact MAX_FRAME_BYTES payload with CRLF succeeds (M6).
        let mut exact_crlf = vec![b'a'; MAX_FRAME_BYTES];
        exact_crlf.extend_from_slice(b"\r\n");
        let mut exact_reader = FrameReader::new(Cursor::new(exact_crlf));
        match exact_reader.read_frame(&never).unwrap() {
            FrameEvent::Line(line) => assert_eq!(line.len(), MAX_FRAME_BYTES),
            other => panic!("expected Line, got {other:?}"),
        }

        // Bare '\r' at EOF without '\n' is never stripped (M6).
        let mut bare_cr = vec![b'a'; MAX_FRAME_BYTES];
        bare_cr.push(b'\r');
        let mut bare_reader = FrameReader::new(Cursor::new(bare_cr));
        assert_eq!(
            bare_reader.read_frame(&never).unwrap(),
            FrameEvent::Oversized {
                bytes_discarded: MAX_FRAME_BYTES + 1
            }
        );

        let mut small_bare_cr = FrameReader::new(Cursor::new(b"abc\r".to_vec()));
        assert_eq!(
            small_bare_cr.read_frame(&never).unwrap(),
            FrameEvent::Line(b"abc\r".to_vec())
        );

        // BrokenPipe exits cleanly without panicking.
        let mut broken = BrokenPipeWriter;
        assert_eq!(
            write_frame(&mut broken, &json!({"ok": true})).unwrap(),
            WriteOutcome::Disconnected
        );

        // Output is always LF-only and canonically sorted recursively.
        let mut out = Vec::new();
        let val = json!({"z": 1, "a": {"d": 4, "b": 2}});
        assert_eq!(write_frame(&mut out, &val).unwrap(), WriteOutcome::Written);
        assert_eq!(out, b"{\"a\":{\"b\":2,\"d\":4},\"z\":1}\n");
    }

    #[test]
    fn test_framing_eintr_checks_stop_predicate() {
        let flag = Arc::new(AtomicBool::new(false));
        let reader_src = InterruptOnceReader {
            interrupted: false,
            stop_flag: Arc::clone(&flag),
        };
        let mut reader = FrameReader::new(reader_src);
        let stop = || flag.load(Ordering::SeqCst);
        assert_eq!(reader.read_frame(&stop).unwrap(), FrameEvent::Interrupted);
    }
}
