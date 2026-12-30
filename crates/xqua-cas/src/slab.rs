//! Content-verified `XQSB` v1 binary slab format and bounds-checked cursor helpers.

use crate::hash::hash_bytes;

/// Magic header for every `XQSB` binary slab.
pub const SLAB_MAGIC: [u8; 4] = *b"XQSB";
/// Current `XQSB` format version.
pub const SLAB_VERSION: u32 = 1;
/// Fixed header length: `[magic:4][version:u32 LE][kind:u32 LE][body_len:u64 LE][blake3:32]`.
pub const SLAB_HEADER_LEN: usize = 52;

/// Typed discriminator for `XQSB` slabs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SlabKind {
    StatCache = 1,
    CrateStat = 2,
    IntelBase = 3,
}

impl SlabKind {
    fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::StatCache),
            2 => Some(Self::CrateStat),
            3 => Some(Self::IntelBase),
            _ => None,
        }
    }
}

/// Encode `body` with an `XQSB` v1 header and BLAKE3 integrity digest.
pub fn encode_slab(kind: SlabKind, body: &[u8]) -> Vec<u8> {
    let digest = hash_bytes("xqua/slab/v1", body);
    let mut out = Vec::with_capacity(SLAB_HEADER_LEN + body.len());
    out.extend_from_slice(&SLAB_MAGIC);
    out.extend_from_slice(&SLAB_VERSION.to_le_bytes());
    out.extend_from_slice(&(kind as u32).to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(body);
    out
}

/// Validate an `XQSB` v1 slab and return its body slice when magic, version,
/// kind, exact length, and BLAKE3 digest all match.
pub fn decode_slab(bytes: &[u8], expected_kind: SlabKind) -> Option<&[u8]> {
    if bytes.len() < SLAB_HEADER_LEN || bytes[0..4] != SLAB_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if version != SLAB_VERSION {
        return None;
    }
    let kind = SlabKind::from_u32(u32::from_le_bytes(bytes[8..12].try_into().ok()?))?;
    if kind != expected_kind {
        return None;
    }
    let body_len = u64::from_le_bytes(bytes[12..20].try_into().ok()?);
    let body_len_usize = usize::try_from(body_len).ok()?;
    if bytes.len().checked_sub(SLAB_HEADER_LEN)? != body_len_usize {
        return None;
    }
    let expected_digest = &bytes[20..52];
    let body = &bytes[SLAB_HEADER_LEN..];
    let actual_digest = hash_bytes("xqua/slab/v1", body);
    if actual_digest.as_slice() != expected_digest {
        return None;
    }
    Some(body)
}

/// Little-endian binary writer for `XQSB` slab bodies.
#[derive(Clone, Debug, Default)]
pub struct SlabWriter {
    buf: Vec<u8>,
}

impl SlabWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i128(&mut self, v: i128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_bytes(&mut self, v: &[u8]) {
        self.write_u64(v.len() as u64);
        self.buf.extend_from_slice(v);
    }

    pub fn write_str(&mut self, v: &str) {
        self.write_bytes(v.as_bytes());
    }
}

/// Bounds-checked little-endian binary reader for `XQSB` slab bodies.
#[derive(Clone, Debug)]
pub struct SlabReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SlabReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    pub fn read_u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn read_u32(&mut self) -> Option<u32> {
        let raw: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(raw))
    }

    pub fn read_u64(&mut self) -> Option<u64> {
        let raw: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(raw))
    }

    pub fn read_i128(&mut self) -> Option<i128> {
        let raw: [u8; 16] = self.take(16)?.try_into().ok()?;
        Some(i128::from_le_bytes(raw))
    }

    pub fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u64()?;
        let len_usize = usize::try_from(len).ok()?;
        self.take(len_usize)
    }

    pub fn read_str(&mut self) -> Option<&'a str> {
        let raw = self.read_bytes()?;
        std::str::from_utf8(raw).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_roundtrip_and_corruption_checks() {
        let mut w = SlabWriter::with_capacity(64);
        w.write_u8(7);
        w.write_bool(true);
        w.write_u32(42);
        w.write_u64(9001);
        w.write_i128(-1234567890123456789);
        w.write_str("hello-slab");
        w.write_bytes(&[1, 2, 3, 4]);
        let body = w.into_bytes();

        let encoded = encode_slab(SlabKind::StatCache, &body);
        let decoded = decode_slab(&encoded, SlabKind::StatCache).expect("valid slab");
        let mut r = SlabReader::new(decoded);
        assert_eq!(r.read_u8(), Some(7));
        assert_eq!(r.read_bool(), Some(true));
        assert_eq!(r.read_u32(), Some(42));
        assert_eq!(r.read_u64(), Some(9001));
        assert_eq!(r.read_i128(), Some(-1234567890123456789));
        assert_eq!(r.read_str(), Some("hello-slab"));
        assert_eq!(r.read_bytes(), Some(&[1, 2, 3, 4][..]));
        assert!(r.is_empty());

        // Wrong kind rejected.
        assert!(decode_slab(&encoded, SlabKind::CrateStat).is_none());

        // Truncated header or body rejected.
        assert!(decode_slab(&encoded[..SLAB_HEADER_LEN - 1], SlabKind::StatCache).is_none());
        assert!(decode_slab(&encoded[..encoded.len() - 1], SlabKind::StatCache).is_none());

        // Single-bit flip rejected.
        let mut flipped = encoded.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(decode_slab(&flipped, SlabKind::StatCache).is_none());
    }
}
