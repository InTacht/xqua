//! Streaming fuzz choice tape wire format (`"XQT1"`) and crash-safe recovery.

/// 4-byte magic header at the start of every streaming choice tape file.
pub const TAPE_MAGIC: &[u8; 4] = b"XQT1";

/// Frame kinds emitted into `XQUA_PROVE_TAPE_OUT`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TapeFrameKind {
    CaseStart = 0x01,
    ChoiceChunk = 0x02,
    CasePass = 0x03,
}

impl TapeFrameKind {
    /// Decode a 1-byte frame tag.
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::CaseStart),
            0x02 => Some(Self::ChoiceChunk),
            0x03 => Some(Self::CasePass),
            _ => None,
        }
    }
}

/// Encode one `"XQT1"` frame: `[u32 len_le][u8 kind][u64 iter_le][payload]`.
pub fn encode_tape_frame(kind: TapeFrameKind, iter: u64, payload: &[u8]) -> Vec<u8> {
    let payload_len = payload.len().min(u32::MAX as usize - 9);
    let frame_len = (1 + 8 + payload_len) as u32;
    let mut out = Vec::with_capacity(4 + frame_len as usize);
    out.extend_from_slice(&frame_len.to_le_bytes());
    out.push(kind as u8);
    out.extend_from_slice(&iter.to_le_bytes());
    out.extend_from_slice(&payload[..payload_len]);
    out
}

/// Recover the last in-flight (`CaseStart` without matching `CasePass`) choice stream from
/// a possibly truncated `"XQT1"` tape, bounded to `max_bytes`.
pub fn recover_inflight_tape(bytes: &[u8], max_bytes: usize) -> Option<(u64, Vec<u8>)> {
    if bytes.len() < TAPE_MAGIC.len() || &bytes[..4] != TAPE_MAGIC {
        return None;
    }

    let mut offset = 4usize;
    let mut active_iter: Option<u64> = None;
    let mut start_payload: Vec<u8> = Vec::new();
    let mut chunks: Vec<u8> = Vec::new();
    let mut has_chunks = false;

    while offset + 4 <= bytes.len() {
        let len_bytes: [u8; 4] = bytes[offset..offset + 4].try_into().ok()?;
        let frame_len = u32::from_le_bytes(len_bytes) as usize;
        if frame_len < 9 {
            break;
        }
        let frame_end = offset.checked_add(4)?.checked_add(frame_len)?;
        if frame_end > bytes.len() {
            // Tolerate a truncated trailing frame from SIGABRT/SIGSEGV/OOM/timeout.
            break;
        }

        let Some(kind) = TapeFrameKind::from_u8(bytes[offset + 4]) else {
            break;
        };
        let iter_bytes: [u8; 8] = bytes[offset + 5..offset + 13].try_into().ok()?;
        let iter = u64::from_le_bytes(iter_bytes);
        let payload = &bytes[offset + 13..frame_end];

        match kind {
            TapeFrameKind::CaseStart => {
                active_iter = Some(iter);
                start_payload.clear();
                let take = payload.len().min(max_bytes);
                start_payload.extend_from_slice(&payload[..take]);
                chunks.clear();
                has_chunks = false;
            }
            TapeFrameKind::ChoiceChunk => {
                if active_iter == Some(iter) {
                    has_chunks = true;
                    let rem = max_bytes.saturating_sub(chunks.len());
                    if rem > 0 {
                        let take = payload.len().min(rem);
                        chunks.extend_from_slice(&payload[..take]);
                    }
                }
            }
            TapeFrameKind::CasePass => {
                if active_iter == Some(iter) {
                    active_iter = None;
                    start_payload.clear();
                    chunks.clear();
                    has_chunks = false;
                }
            }
        }

        offset = frame_end;
    }

    active_iter.map(|iter| {
        if has_chunks {
            (iter, chunks)
        } else {
            (iter, start_payload)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{TAPE_MAGIC, TapeFrameKind, encode_tape_frame, recover_inflight_tape};

    #[test]
    fn recover_rejects_empty_or_bad_magic() {
        assert_eq!(recover_inflight_tape(&[], 1024), None);
        assert_eq!(recover_inflight_tape(b"XQT0", 1024), None);
        assert_eq!(recover_inflight_tape(TAPE_MAGIC, 1024), None);
    }

    #[test]
    fn recover_returns_none_when_all_cases_passed() {
        let mut tape = TAPE_MAGIC.to_vec();
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CaseStart, 0, b"seed"));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::ChoiceChunk, 0, b"abc"));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CasePass, 0, &[]));
        assert_eq!(recover_inflight_tape(&tape, 1024), None);
    }

    #[test]
    fn recover_handles_inflight_chunks_and_truncated_trailing_frame() {
        let mut tape = TAPE_MAGIC.to_vec();
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CaseStart, 0, &[]));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::ChoiceChunk, 0, b"ok"));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CasePass, 0, &[]));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CaseStart, 3, &[]));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::ChoiceChunk, 3, b"boom"));
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::ChoiceChunk, 3, b"!"));
        // Append a truncated trailing frame header/payload.
        let truncated = encode_tape_frame(TapeFrameKind::ChoiceChunk, 3, b"partial");
        tape.extend_from_slice(&truncated[..truncated.len() - 3]);

        assert_eq!(
            recover_inflight_tape(&tape, 1024),
            Some((3, b"boom!".to_vec()))
        );
    }

    #[test]
    fn recover_uses_start_payload_and_respects_max_bytes() {
        let mut tape = TAPE_MAGIC.to_vec();
        tape.extend_from_slice(&encode_tape_frame(TapeFrameKind::CaseStart, 7, b"abcdef"));
        assert_eq!(recover_inflight_tape(&tape, 4), Some((7, b"abcd".to_vec())));
    }
}
