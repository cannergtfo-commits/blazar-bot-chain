//! Fixed-width little-endian helpers for the runtime's protocol records (vault state,
//! positions). Every reader is bounds-checked and returns `None` on short input, so a
//! malformed record fails closed instead of panicking.

use bbc_types::U256;

/// Sequential reader over a fixed-layout record.
pub(crate) struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Rd { b, at: 0 }
    }
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let s: [u8; N] = self.b.get(self.at..end)?.try_into().ok()?;
        self.at = end;
        Some(s)
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_le_bytes)
    }
    pub(crate) fn u128(&mut self) -> Option<u128> {
        self.take::<16>().map(u128::from_le_bytes)
    }
    pub(crate) fn u256(&mut self) -> Option<U256> {
        self.take::<32>().map(U256::from_le_bytes)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take::<2>().map(u16::from_le_bytes)
    }
    pub(crate) fn b32(&mut self) -> Option<[u8; 32]> {
        self.take::<32>()
    }
    /// `n` raw bytes.
    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    /// `u8` length, then that many bytes.
    pub(crate) fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.bytes(usize::from(n))
    }
    /// `u16` LE length, then that many bytes.
    pub(crate) fn medium(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.bytes(usize::from(n))
    }
    /// True when every byte was consumed (records have exactly one valid length).
    pub(crate) fn done(&self) -> bool {
        self.at == self.b.len()
    }
    /// Bytes not yet consumed.
    pub(crate) fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.at)
    }
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_le_bytes());
}
/// `u8` length prefix + bytes. Callers bound `b` to 255 bytes first.
pub(crate) fn put_short(out: &mut Vec<u8>, b: &[u8]) {
    out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(b.get(..usize::from(u8::MAX)).unwrap_or(b));
}
/// `u16` LE length prefix + bytes. Callers bound `b` to 65535 bytes first.
pub(crate) fn put_medium(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u16::try_from(b.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(b.get(..usize::from(u16::MAX)).unwrap_or(b));
}
pub(crate) fn put_u256(out: &mut Vec<u8>, v: U256) {
    out.extend_from_slice(&v.to_le_bytes::<32>());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_input() {
        let mut v = Vec::new();
        put_u64(&mut v, 7);
        put_u128(&mut v, u128::MAX);
        put_u256(&mut v, U256::from(5u8));
        let mut r = Rd::new(&v);
        assert_eq!(r.u64(), Some(7));
        assert_eq!(r.u128(), Some(u128::MAX));
        assert_eq!(r.u256(), Some(U256::from(5u8)));
        assert!(r.done());
        assert_eq!(Rd::new(&v[..7]).u64(), None);
    }
}
