//! Canonical binary encoding.
//!
//! Rules (consensus-critical, see docs/ENCODING.md):
//! * integers: fixed width, little-endian;
//! * byte strings: `u32` little-endian length prefix, then bytes, with a per-field cap;
//! * enums: one `u8` tag, unknown tags rejected;
//! * `Option<T>`: `0u8` for None, `1u8` + value for Some, any other tag rejected;
//! * decoding must consume the whole input; trailing bytes are an error.

use thiserror::Error;

/// Decoding failures. Never panics on hostile input.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// Input ended early.
    #[error("unexpected end of input")]
    Eof,
    /// Bytes left over after the value.
    #[error("trailing bytes")]
    TrailingBytes,
    /// Length prefix above the field cap.
    #[error("field too long")]
    TooLong,
    /// Unknown enum / option tag.
    #[error("invalid tag {0}")]
    BadTag(u8),
    /// Value parsed but violates a type invariant.
    #[error("invalid value: {0}")]
    Invalid(&'static str),
}

/// Values with a canonical encoding.
pub trait Canonical: Sized {
    /// Append the canonical encoding to `out`.
    fn encode_to(&self, out: &mut Vec<u8>);
    /// Decode one value from the reader.
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, DecodeError>;

    /// Encode to a fresh buffer.
    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode_to(&mut v);
        v
    }

    /// Decode, requiring the whole input to be consumed.
    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

/// Append helpers.
pub mod put {
    /// u8
    pub fn u8(out: &mut Vec<u8>, v: u8) {
        out.push(v);
    }
    /// u32 LE
    pub fn u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    /// u64 LE
    pub fn u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    /// u128 LE
    pub fn u128(out: &mut Vec<u8>, v: u128) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    /// Fixed 32 bytes.
    pub fn b32(out: &mut Vec<u8>, v: &[u8; 32]) {
        out.extend_from_slice(v);
    }
    /// Length-prefixed bytes. Callers guarantee `v.len()` is within the field cap
    /// (which is always far below `u32::MAX`); lengths are clamped, never wrapped.
    pub fn bytes(out: &mut Vec<u8>, v: &[u8]) {
        let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
        u32(out, len);
        out.extend_from_slice(v.get(..len as usize).unwrap_or(v));
    }
}

/// Strict cursor over input bytes.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// New reader.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.rest.len() < n {
            return Err(DecodeError::Eof);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let s = self.take(N)?;
        s.try_into().map_err(|_| DecodeError::Eof)
    }

    /// u8
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.take_array::<1>()?))
    }
    /// u32 LE
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take_array::<4>()?))
    }
    /// u64 LE
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take_array::<8>()?))
    }
    /// u128 LE
    pub fn u128(&mut self) -> Result<u128, DecodeError> {
        Ok(u128::from_le_bytes(self.take_array::<16>()?))
    }
    /// Fixed 32 bytes.
    pub fn b32(&mut self) -> Result<[u8; 32], DecodeError> {
        self.take_array::<32>()
    }
    /// Length-prefixed bytes, rejecting lengths above `max`.
    pub fn bytes(&mut self, max: usize) -> Result<Vec<u8>, DecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| DecodeError::TooLong)?;
        if len > max {
            return Err(DecodeError::TooLong);
        }
        Ok(self.take(len)?.to_vec())
    }
    /// Error unless all input was consumed.
    pub fn finish(&self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}
