//! Bounds-checked little-endian cursor codec. No `unsafe`, no JSON.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    UnexpectedEof,
    InvalidTag(u8),
    InvalidBool(u8),
    InvalidUtf8,
    LengthExceedsCap { len: usize, cap: usize },
    TrailingBytes(usize),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected eof"),
            Self::InvalidTag(tag) => write!(f, "invalid tag {tag}"),
            Self::InvalidBool(byte) => write!(f, "invalid bool {byte}"),
            Self::InvalidUtf8 => write!(f, "invalid utf8"),
            Self::LengthExceedsCap { len, cap } => {
                write!(f, "length {len} exceeds cap {cap}")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Clone, Debug, Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn put_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn put_u16_le(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_bool(&mut self, value: bool) {
        self.put_u8(u8::from(value));
    }

    pub fn put_u32_le(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_u64_le(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).expect("byte length fits u32");
        self.put_u32_le(len);
        self.buf.extend_from_slice(bytes);
    }

    pub fn put_str(&mut self, value: &str) {
        self.put_bytes(value.as_bytes());
    }

    pub fn put_opt<T>(&mut self, value: Option<T>, write: impl FnOnce(&mut Self, T)) {
        match value {
            None => self.put_u8(0),
            Some(value) => {
                self.put_u8(1);
                write(self, value);
            }
        }
    }

    pub fn put_seq<T>(&mut self, items: &[T], mut write: impl FnMut(&mut Self, &T)) {
        let len = u32::try_from(items.len()).expect("sequence length fits u32");
        self.put_u32_le(len);
        for item in items {
            write(self, item);
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn get_u8(&mut self) -> Result<u8, WireError> {
        let byte = *self.buf.get(self.pos).ok_or(WireError::UnexpectedEof)?;
        self.pos += 1;
        Ok(byte)
    }

    pub fn get_u16_le(&mut self) -> Result<u16, WireError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes(bytes.try_into().expect("2 bytes")))
    }

    pub fn get_bool(&mut self) -> Result<bool, WireError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(WireError::InvalidBool(byte)),
        }
    }

    pub fn get_u32_le(&mut self) -> Result<u32, WireError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    pub fn get_u64_le(&mut self) -> Result<u64, WireError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
    }

    pub fn get_bytes_capped(&mut self, cap: usize) -> Result<&'a [u8], WireError> {
        let len = self.get_u32_le()? as usize;
        if len > cap {
            return Err(WireError::LengthExceedsCap { len, cap });
        }
        self.take(len)
    }

    pub fn get_str_capped(&mut self, cap: usize) -> Result<&'a str, WireError> {
        let bytes = self.get_bytes_capped(cap)?;
        std::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)
    }

    pub fn get_opt<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, WireError>,
    ) -> Result<Option<T>, WireError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(read(self)?)),
            tag => Err(WireError::InvalidTag(tag)),
        }
    }

    pub fn get_seq_capped<T>(
        &mut self,
        cap: usize,
        mut read: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let len = self.get_u32_le()? as usize;
        if len > cap {
            return Err(WireError::LengthExceedsCap { len, cap });
        }
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(read(self)?);
        }
        Ok(out)
    }

    pub fn finish_empty(&self) -> Result<(), WireError> {
        let trailing = self.buf.len().saturating_sub(self.pos);
        if trailing == 0 {
            Ok(())
        } else {
            Err(WireError::TrailingBytes(trailing))
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(WireError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_scalars_options_and_sequences() {
        let mut w = WireWriter::new();
        w.put_u8(7);
        w.put_u16_le(0xABCD);
        w.put_bool(true);
        w.put_u32_le(0x0102_0304);
        w.put_u64_le(0x1111_2222_3333_4444);
        w.put_bytes(b"hi");
        w.put_str("wal");
        w.put_opt(Some(9u32), |w, v| w.put_u32_le(v));
        w.put_opt(None::<u8>, |w, v| w.put_u8(v));
        w.put_seq(&[1u8, 2, 3], |w, v| w.put_u8(*v));
        let bytes = w.into_vec();
        let mut r = WireReader::new(&bytes);
        assert_eq!(r.get_u8().unwrap(), 7);
        assert_eq!(r.get_u16_le().unwrap(), 0xABCD);
        assert!(r.get_bool().unwrap());
        assert_eq!(r.get_u32_le().unwrap(), 0x0102_0304);
        assert_eq!(r.get_u64_le().unwrap(), 0x1111_2222_3333_4444);
        assert_eq!(r.get_bytes_capped(2).unwrap(), b"hi");
        assert_eq!(r.get_str_capped(8).unwrap(), "wal");
        assert_eq!(r.get_opt(|r| r.get_u32_le()).unwrap(), Some(9));
        assert_eq!(r.get_opt(|r| r.get_u8()).unwrap(), None);
        assert_eq!(r.get_seq_capped(8, |r| r.get_u8()).unwrap(), vec![1, 2, 3]);
        r.finish_empty().unwrap();
    }

    #[test]
    fn rejects_bad_bool_tag_cap_utf8_and_trailing() {
        let mut r = WireReader::new(&[2]);
        assert_eq!(r.get_bool().unwrap_err(), WireError::InvalidBool(2));
        let mut r = WireReader::new(&[9]);
        assert_eq!(
            r.get_opt(|r| r.get_u8()).unwrap_err(),
            WireError::InvalidTag(9)
        );
        let mut w = WireWriter::new();
        w.put_bytes(&[1, 2, 3, 4]);
        let bytes = w.into_vec();
        let mut r = WireReader::new(&bytes);
        assert_eq!(
            r.get_bytes_capped(2).unwrap_err(),
            WireError::LengthExceedsCap { len: 4, cap: 2 }
        );
        let mut r = WireReader::new(&[1, 0, 0, 0, 0xff]);
        assert_eq!(r.get_str_capped(4).unwrap_err(), WireError::InvalidUtf8);
        let mut r = WireReader::new(&[1, 2]);
        assert_eq!(r.get_u8().unwrap(), 1);
        assert_eq!(r.finish_empty().unwrap_err(), WireError::TrailingBytes(1));
        assert_eq!(
            WireReader::new(&[]).get_u32_le().unwrap_err(),
            WireError::UnexpectedEof
        );
    }
}
