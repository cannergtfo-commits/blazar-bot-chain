//! Search-results buffer layout shared by the CUDA and OpenCL kernels.

/// Candidates of one search launch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchHits {
    /// Recorded nonces (at most the kernels' `max_results`).
    pub nonces: Vec<u64>,
    /// How many hashes met the target (may exceed `nonces.len()`).
    pub total: u32,
}

/// Words of a results buffer for `max_results` (`1 + 2 * max_results`).
pub fn results_words(max_results: u32) -> usize {
    usize::try_from(max_results)
        .ok()
        .and_then(|m| m.checked_mul(2)?.checked_add(1))
        .unwrap_or(1)
}

/// Decode a results buffer (`[count, lo0, hi0, lo1, hi1, ...]`), keeping at most
/// `max_results` nonces.
pub fn decode_results(r: &[u32], max_results: u32) -> SearchHits {
    let total = r.first().copied().unwrap_or(0);
    let n = usize::try_from(total.min(max_results)).unwrap_or(0);
    let nonces = r
        .get(1..)
        .unwrap_or(&[])
        .as_chunks::<2>()
        .0
        .iter()
        .take(n)
        .map(|[lo, hi]| u64::from(*lo) | (u64::from(*hi) << 32))
        .collect();
    SearchHits { nonces, total }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_decode_is_bounded() {
        assert_eq!(decode_results(&[], 4), SearchHits::default());
        let r = [9, 1, 0, 2, 1, 3, 0];
        let h = decode_results(&r, 4);
        assert_eq!(h.total, 9);
        assert_eq!(h.nonces, vec![1, 2 | (1 << 32), 3]);
        assert_eq!(decode_results(&r, 1).nonces, vec![1]);
        assert_eq!(results_words(4), 9);
        assert_eq!(results_words(u32::MAX), 8_589_934_591);
    }
}
