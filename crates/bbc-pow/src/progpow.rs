//! ProgPoW 0.9.4 (light evaluation), following the ifdefelse/ProgPOW reference
//! specification (README "ProgPoW Algorithm Walkthrough", release 0.9.4).
//!
//! 0.9.4 differs from 0.9.3 in two places, both implemented here:
//! 1. `ETHASH_DATASET_PARENTS` = 512 (light-evaluation hardening, Least Authority audit);
//! 2. the final Keccak-f\[800\] absorbs `hash_init ‖ digest` with padding instead of
//!    `header ‖ seed ‖ digest` (fix for Kik's memory-hardness bypass).
//!
//! The core is parameterised by [`ProgPowConfig`]: the epoch seed, the release
//! [`Variant`] and the per-chain [`ProgPowParams`] tuning (epoch length, period,
//! `CNT_DAG`/`CNT_CACHE`/`CNT_MATH`, DAG and cache sizes, epoch cap). [`SPEC_0_9_4`]
//! reproduces the published test vectors with the reference parameters; [`BBC`] is the
//! chain configuration (domain-tagged seed + [`PROGPOW_BBC_PROPOSED`], pinned by our own
//! generated vectors). `LANES`, `REGS`, `DAG_LOADS` and the 16 KiB cache stay at the
//! 0.9.4 values (compile-time constants shaping the kernel).

use crate::ethash::{self, Item, LightCache, SeedKind};
pub use bbc_types::params::{PROGPOW_BBC_PROPOSED, PROGPOW_REFERENCE_0_9_4, ProgPowParams};
use std::sync::{Arc, Mutex, OnceLock};

/// Lanes that work together on one hash.
pub const LANES: usize = 16;
/// Registers per lane.
pub const REGS: usize = 32;
/// 32-bit DAG words each lane loads per loop.
pub const DAG_LOADS: usize = 4;
/// Bytes of the cached DAG prefix.
pub const CACHE_BYTES: usize = 16 * 1024;
/// Words of the cached DAG prefix.
pub const CACHE_WORDS: usize = CACHE_BYTES / 4;
/// Dataset parents (0.9.4).
pub const DATASET_PARENTS: u32 = 512;
/// Upper bound on `cnt_cache`/`cnt_math`/`cnt_dag` accepted from parameters (keeps a
/// misconfigured chain from turning verification into a DoS).
pub const MAX_CNT: u32 = 256;
/// Bytes in one DAG entry read per loop (LANES * DAG_LOADS words).
pub const ENTRY_BYTES: u64 = (LANES * DAG_LOADS * 4) as u64;

const FNV_PRIME: u32 = 0x0100_0193;
const REGS_U32: u32 = 32;
const LANES_U32: u32 = 16;
const _: () = assert!(REGS_U32 as usize == REGS && LANES_U32 as usize == LANES);
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// How the per-hash mix seed is read from `hash_init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SeedWords {
    /// `(hash_init[1] << 32) | hash_init[0]` (0.9.4 spec text).
    LowFirst,
    /// `(bswap(hash_init[0]) << 32) | bswap(hash_init[1])` (chfast/ethash <= 0.9.3).
    ByteSwapped,
}

/// Final Keccak-f\[800\] absorb layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FinalKeccak {
    /// 0.9.4: `hash_init ‖ digest` (Kik bypass fix). Padding words per [`Variant::padding`].
    HashInitDigest,
    /// <= 0.9.3: `header ‖ seed(64) ‖ digest`, no padding.
    HeaderSeedDigest,
}

/// The algorithm-level knobs that differ between ProgPoW releases. BBC fixes these to
/// [`V0_9_4`]; other values exist only so published vectors from other releases can be
/// checked against the same core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Variant {
    /// Whether both Keccak passes absorb the Ethash-style padding words
    /// (`0x00000001`, `0x80008081`). See [`V0_9_4`] for why BBC uses `false`.
    pub padding: bool,
    /// Mix seed layout.
    pub seed_words: SeedWords,
    /// Ethash dataset parents.
    pub dataset_parents: u32,
    /// Final Keccak layout.
    pub final_keccak: FinalKeccak,
}

/// ProgPoW 0.9.4 exactly as the **published 0.9.4 test vectors** compute it
/// (ifdefelse/ProgPOW `test-vectors.md` and README "Example / Testcase"): 512 dataset
/// parents, `hash_init ‖ digest` final pass, seed = `hash_init[1] << 32 | hash_init[0]`,
/// and **no** padding words in either Keccak pass.
///
/// The README's prose/pseudocode (and its CUDA kernel) additionally set padding words
/// (`state[10]`/`state[18]` and `state[17]`/`state[24]`); with them the published vectors
/// do not reproduce. The padding is a fixed public constant XORed into the state and has
/// no security effect at this input size, so BBC follows the vectors, which are the only
/// externally checkable definition. [`V0_9_4_README_PADDED`] keeps the other reading.
pub const V0_9_4: Variant = Variant {
    padding: false,
    seed_words: SeedWords::LowFirst,
    dataset_parents: DATASET_PARENTS,
    final_keccak: FinalKeccak::HashInitDigest,
};

/// The README pseudocode reading of 0.9.4 (with padding words). Not used by BBC.
pub const V0_9_4_README_PADDED: Variant = Variant {
    padding: true,
    ..V0_9_4
};

/// Full configuration: tuning parameters, epoch seed and release variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgPowConfig {
    /// Chain tuning (epoch length, period, op counts, sizes, epoch cap). Higher heights
    /// than `params.max_epoch` fail closed with [`ProgPowError::EpochTooHigh`].
    pub params: ProgPowParams,
    /// Epoch seed derivation.
    pub seed: SeedKind,
    /// Algorithm variant (BBC: [`V0_9_4`]).
    pub variant: Variant,
}

/// Highest supported epoch for both configurations. BBC: DAG 3 GiB + 2047 x 4 MiB ~ 11 GiB
/// and light cache ~176 MiB; at 15,000-block epochs about 58 years. Raising it is a
/// reviewed code change, not a fork (it only removes a refusal).
pub const MAX_EPOCH: u32 = 2047;

/// The published ProgPoW 0.9.4 parameters (Ethash epochs, sizes and seeds). Test vectors.
pub const SPEC_0_9_4: ProgPowConfig = ProgPowConfig {
    params: PROGPOW_REFERENCE_0_9_4,
    seed: SeedKind::Ethash,
    variant: V0_9_4,
};

/// Blazar Bot Chain: [`PROGPOW_BBC_PROPOSED`] and the `BBC/v1/progpow-epoch-seed` seed.
pub const BBC: ProgPowConfig = ProgPowConfig {
    params: PROGPOW_BBC_PROPOSED,
    seed: SeedKind::Bbc,
    variant: V0_9_4,
};

/// Build a BBC-seeded config for arbitrary chain parameters.
pub fn bbc_config(params: ProgPowParams) -> ProgPowConfig {
    ProgPowConfig {
        params,
        seed: SeedKind::Bbc,
        variant: V0_9_4,
    }
}

/// Evaluation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProgPowError {
    /// Height maps to an epoch above `max_epoch`.
    #[error("epoch too high")]
    EpochTooHigh,
    /// Internal size computation failed, or parameters are out of the supported range.
    #[error("bad epoch parameters")]
    BadEpoch,
}

/// Output of one evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgPowResult {
    /// Keccak-f800(header ‖ nonce): first stage digest.
    pub hash_init: [u8; 32],
    /// Mix digest (goes into the block header).
    pub mix_hash: [u8; 32],
    /// Final hash; compared big-endian against the target.
    pub final_hash: [u8; 32],
}

/// Per-epoch verification context: light cache plus the 16 KiB DAG prefix.
pub struct EpochContext {
    epoch: u32,
    seed: SeedKind,
    cache: LightCache,
    l1: Vec<u32>,
    num_entries: u32,
    parents: u32,
    params: ProgPowParams,
}

impl core::fmt::Debug for EpochContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "EpochContext(epoch {}, {:?}, {:?})",
            self.epoch, self.seed, self.cache
        )
    }
}

impl EpochContext {
    /// Build the reference-sized context for `epoch` (Ethash sizes, 0.9.4 op counts).
    pub fn build(seed: SeedKind, epoch: u32, parents: u32) -> Result<EpochContext, ProgPowError> {
        Self::build_with(seed, epoch, parents, PROGPOW_REFERENCE_0_9_4)
    }

    /// Build the context for `epoch` under `params` (expensive: tens of MiB light cache).
    pub fn build_with(
        seed: SeedKind,
        epoch: u32,
        parents: u32,
        params: ProgPowParams,
    ) -> Result<EpochContext, ProgPowError> {
        check_params(&params)?;
        if epoch > params.max_epoch {
            return Err(ProgPowError::EpochTooHigh);
        }
        let cache_bytes =
            ethash::cache_size_with(params.cache_bytes_init, params.cache_bytes_growth, epoch)
                .ok_or(ProgPowError::BadEpoch)?;
        let dataset_bytes = ethash::dataset_size_with(
            params.dataset_bytes_init,
            params.dataset_bytes_growth,
            epoch,
        )
        .ok_or(ProgPowError::BadEpoch)?;
        let s = ethash::epoch_seed(seed, epoch);
        let cache = LightCache::build(&s, cache_bytes).ok_or(ProgPowError::BadEpoch)?;
        let num_entries = u32::try_from(
            dataset_bytes
                .checked_div(ENTRY_BYTES)
                .ok_or(ProgPowError::BadEpoch)?,
        )
        .map_err(|_| ProgPowError::BadEpoch)?;
        if num_entries == 0 {
            return Err(ProgPowError::BadEpoch);
        }
        let mut l1 = Vec::with_capacity(CACHE_WORDS);
        let items = u32::try_from(CACHE_BYTES / 64).map_err(|_| ProgPowError::BadEpoch)?;
        for i in 0..items {
            l1.extend_from_slice(&cache.dataset_item(i, parents));
        }
        Ok(EpochContext {
            epoch,
            seed,
            cache,
            l1,
            num_entries,
            parents,
            params,
        })
    }

    /// Tuning parameters this context was built for.
    pub fn params(&self) -> &ProgPowParams {
        &self.params
    }

    /// Epoch number.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Number of 256-byte DAG entries.
    pub fn num_entries(&self) -> u32 {
        self.num_entries
    }

    fn l1_word(&self, offset: u32) -> u32 {
        let i = usize::try_from(offset).unwrap_or(0) % CACHE_WORDS;
        self.l1.get(i).copied().unwrap_or(0)
    }

    /// The 64 words of DAG entry `entry` (four consecutive 64-byte items).
    fn entry(&self, entry: u32) -> [u32; LANES * DAG_LOADS] {
        let mut out = [0u32; LANES * DAG_LOADS];
        let first = entry.wrapping_mul(4);
        for (k, chunk) in (0u32..).zip(out.as_chunks_mut::<16>().0.iter_mut()) {
            let item: Item = self.cache.dataset_item(first.wrapping_add(k), self.parents);
            chunk.copy_from_slice(&item);
        }
        out
    }
}

// ----------------------------------------------------------------------------------
// Primitives (each has published test vectors in test-vectors.md).

/// FNV-1a 32-bit step (ProgPoW variant). Returns the new hash.
#[inline]
pub fn fnv1a(h: u32, d: u32) -> u32 {
    (h ^ d).wrapping_mul(FNV_PRIME)
}

/// KISS99 generator state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kiss99 {
    /// z
    pub z: u32,
    /// w
    pub w: u32,
    /// jsr
    pub jsr: u32,
    /// jcong
    pub jcong: u32,
}

impl Kiss99 {
    /// Next output.
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.z = 36969u32
            .wrapping_mul(self.z & 65535)
            .wrapping_add(self.z >> 16);
        self.w = 18000u32
            .wrapping_mul(self.w & 65535)
            .wrapping_add(self.w >> 16);
        let mwc = (self.z << 16).wrapping_add(self.w);
        self.jsr ^= self.jsr << 17;
        self.jsr ^= self.jsr >> 13;
        self.jsr ^= self.jsr << 5;
        self.jcong = 69069u32.wrapping_mul(self.jcong).wrapping_add(1_234_567);
        (mwc ^ self.jcong).wrapping_add(self.jsr)
    }
}

fn lo32(x: u64) -> u32 {
    let b = x.to_le_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hi32(x: u64) -> u32 {
    let b = x.to_le_bytes();
    u32::from_le_bytes([b[4], b[5], b[6], b[7]])
}

/// Fill one lane's registers from the per-hash seed.
pub fn fill_mix(seed: u64, lane_id: u32) -> [u32; REGS] {
    // The reference passes the FNV state by reference, so each call chains.
    let mut h = FNV_OFFSET_BASIS;
    h = fnv1a(h, lo32(seed));
    let z = h;
    h = fnv1a(h, hi32(seed));
    let w = h;
    h = fnv1a(h, lane_id);
    let jsr = h;
    h = fnv1a(h, lane_id);
    let jcong = h;
    let mut st = Kiss99 { z, w, jsr, jcong };
    let mut mix = [0u32; REGS];
    for m in mix.iter_mut() {
        *m = st.next_u32();
    }
    mix
}

/// Keccak-f\[800\] with ProgPoW's fixed single absorb/squeeze; returns state words 0..8.
pub fn keccak_f800_progpow(mut state: [u32; 25]) -> [u32; 8] {
    keccak::Keccak::new().with_f800(|f| f(&mut state));
    let mut out = [0u32; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Merge `b` into `a` keeping entropy.
#[inline]
pub fn merge(a: u32, b: u32, r: u32) -> u32 {
    match r % 4 {
        0 => a.wrapping_mul(33).wrapping_add(b),
        1 => (a ^ b).wrapping_mul(33),
        2 => a.rotate_left(((r >> 16) % 31).wrapping_add(1)) ^ b,
        _ => a.rotate_right(((r >> 16) % 31).wrapping_add(1)) ^ b,
    }
}

/// Random math between two registers.
#[inline]
pub fn math(a: u32, b: u32, r: u32) -> u32 {
    match r % 11 {
        0 => a.wrapping_add(b),
        1 => a.wrapping_mul(b),
        2 => hi32(u64::from(a).wrapping_mul(u64::from(b))),
        3 => a.min(b),
        4 => a.rotate_left(b % 32),
        5 => a.rotate_right(b % 32),
        6 => a & b,
        7 => a | b,
        8 => a ^ b,
        9 => a.leading_zeros().wrapping_add(b.leading_zeros()),
        _ => a.count_ones().wrapping_add(b.count_ones()),
    }
}

/// `progPowInit`: the program RNG and the shuffled destination/source sequences.
pub fn prog_init(prog_seed: u64) -> (Kiss99, [usize; REGS], [usize; REGS]) {
    let z = fnv1a(FNV_OFFSET_BASIS, lo32(prog_seed));
    let w = fnv1a(z, hi32(prog_seed));
    let jsr = fnv1a(w, lo32(prog_seed));
    let jcong = fnv1a(jsr, hi32(prog_seed));
    let mut rnd = Kiss99 { z, w, jsr, jcong };
    let mut dst = [0usize; REGS];
    let mut src = [0usize; REGS];
    for (i, (d, s)) in dst.iter_mut().zip(src.iter_mut()).enumerate() {
        *d = i;
        *s = i;
    }
    // Fisher-Yates, exactly as the reference (j drawn for dst, then for src).
    let mut i: u32 = REGS_U32.wrapping_sub(1);
    while i > 0 {
        let j = rnd.next_u32().checked_rem(i.wrapping_add(1)).unwrap_or(0);
        swap(&mut dst, i, j);
        let j = rnd.next_u32().checked_rem(i.wrapping_add(1)).unwrap_or(0);
        swap(&mut src, i, j);
        i = i.wrapping_sub(1);
    }
    (rnd, dst, src)
}

fn swap(a: &mut [usize; REGS], i: u32, j: u32) {
    let (i, j) = (
        usize::try_from(i).unwrap_or(0) % REGS,
        usize::try_from(j).unwrap_or(0) % REGS,
    );
    a.swap(i, j);
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Cache {
        src: usize,
        dst: usize,
        sel: u32,
    },
    Math {
        src1: usize,
        src2: usize,
        sel1: u32,
        dst: usize,
        sel2: u32,
    },
}

/// The random program of one period, "compiled" once (identical for all loops).
#[derive(Clone, Debug)]
struct Program {
    ops: Vec<Op>,
    dag_merges: [(usize, u32); DAG_LOADS],
}

/// Reject parameter sets the verifier must never run (zero counts, absurd sizes).
pub fn check_params(p: &ProgPowParams) -> Result<(), ProgPowError> {
    let ok = p.epoch_length > 0
        && p.period_length > 0
        && (1..=MAX_CNT).contains(&p.cnt_dag)
        && p.cnt_cache <= MAX_CNT
        && p.cnt_math <= MAX_CNT
        && p.cache_bytes_init >= 1 << 20
        && p.cache_bytes_init <= 1 << 30
        && p.cache_bytes_growth <= 1 << 24
        && p.dataset_bytes_init >= 1 << 28
        && p.dataset_bytes_growth <= 1 << 28
        && p.max_epoch <= MAX_EPOCH;
    if ok {
        Ok(())
    } else {
        Err(ProgPowError::BadEpoch)
    }
}

fn compile(prog_seed: u64, cnt_cache: usize, cnt_math: usize) -> Program {
    let (mut rnd, dst_seq, src_seq) = prog_init(prog_seed);
    let mut dst_cnt: usize = 0;
    let mut src_cnt: usize = 0;
    let next_dst = |cnt: &mut usize| {
        let d = dst_seq.get(*cnt % REGS).copied().unwrap_or(0);
        *cnt = cnt.wrapping_add(1);
        d
    };
    let mut ops = Vec::with_capacity(cnt_cache.wrapping_add(cnt_math));
    for i in 0..cnt_cache.max(cnt_math) {
        if i < cnt_cache {
            let src = src_seq.get(src_cnt % REGS).copied().unwrap_or(0);
            src_cnt = src_cnt.wrapping_add(1);
            let dst = next_dst(&mut dst_cnt);
            let sel = rnd.next_u32();
            ops.push(Op::Cache { src, dst, sel });
        }
        if i < cnt_math {
            let regs = REGS_U32;
            let src_rnd = rnd.next_u32() % (REGS_U32 * (REGS_U32 - 1));
            let src1 = usize::try_from(src_rnd % regs).unwrap_or(0);
            let mut src2 = usize::try_from(src_rnd / regs).unwrap_or(0);
            if src2 >= src1 {
                src2 = src2.wrapping_add(1);
            }
            let sel1 = rnd.next_u32();
            let dst = next_dst(&mut dst_cnt);
            let sel2 = rnd.next_u32();
            ops.push(Op::Math {
                src1,
                src2,
                sel1,
                dst,
                sel2,
            });
        }
    }
    let mut dag_merges = [(0usize, 0u32); DAG_LOADS];
    for (i, m) in dag_merges.iter_mut().enumerate() {
        let dst = if i == 0 { 0 } else { next_dst(&mut dst_cnt) };
        *m = (dst, rnd.next_u32());
    }
    Program { ops, dag_merges }
}

#[inline]
fn rd(row: &[u32; REGS], i: usize) -> u32 {
    row.get(i % REGS).copied().unwrap_or(0)
}

#[inline]
fn wr(row: &mut [u32; REGS], i: usize, v: u32) {
    if let Some(x) = row.get_mut(i % REGS) {
        *x = v;
    }
}

fn prog_loop(ctx: &EpochContext, prog: &Program, loop_i: u32, mix: &mut [[u32; REGS]; LANES]) {
    let leader = usize::try_from(loop_i).unwrap_or(0) % LANES;
    let leader0 = mix.get(leader).map(|r| rd(r, 0)).unwrap_or(0);
    let base = leader0.checked_rem(ctx.num_entries).unwrap_or(0);
    let entry = ctx.entry(base);

    // dag_entry[l][i] = entry word ((l ^ loop) % LANES) * DAG_LOADS + i
    let mut dag_entry = [[0u32; DAG_LOADS]; LANES];
    for (l, de) in (0u32..).zip(dag_entry.iter_mut()) {
        let lane_off = usize::try_from((l ^ loop_i) % LANES_U32).unwrap_or(0);
        for (i, d) in de.iter_mut().enumerate() {
            let idx = lane_off.wrapping_mul(DAG_LOADS).wrapping_add(i);
            *d = entry.get(idx).copied().unwrap_or(0);
        }
    }

    for op in &prog.ops {
        match *op {
            Op::Cache { src, dst, sel } => {
                for row in mix.iter_mut() {
                    let offset = rd(row, src);
                    let v = merge(rd(row, dst), ctx.l1_word(offset), sel);
                    wr(row, dst, v);
                }
            }
            Op::Math {
                src1,
                src2,
                sel1,
                dst,
                sel2,
            } => {
                for row in mix.iter_mut() {
                    let data = math(rd(row, src1), rd(row, src2), sel1);
                    let v = merge(rd(row, dst), data, sel2);
                    wr(row, dst, v);
                }
            }
        }
    }
    for (i, (dst, sel)) in prog.dag_merges.iter().enumerate() {
        for (row, de) in mix.iter_mut().zip(dag_entry.iter()) {
            let d = de.get(i).copied().unwrap_or(0);
            let v = merge(rd(row, *dst), d, *sel);
            wr(row, *dst, v);
        }
    }
}

fn words_to_bytes(w: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<4>().0.iter_mut().zip(w.iter()) {
        *c = x.to_le_bytes();
    }
    out
}

fn bytes_to_words(b: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (x, c) in out.iter_mut().zip(b.as_chunks::<4>().0.iter()) {
        *x = u32::from_le_bytes(*c);
    }
    out
}

/// `progPowHash` for block `height`, 32-byte `header` hash and `nonce`, using `ctx`
/// (which must be the context of `height`'s epoch).
pub fn hash(ctx: &EpochContext, height: u64, header: &[u8; 32], nonce: u64) -> ProgPowResult {
    hash_variant(ctx, &V0_9_4, height, header, nonce)
}

/// [`hash`] with explicit release knobs. `ctx` must have been built with
/// `variant.dataset_parents`; the tuning (period, op counts) comes from `ctx.params()`.
pub fn hash_variant(
    ctx: &EpochContext,
    variant: &Variant,
    height: u64,
    header: &[u8; 32],
    nonce: u64,
) -> ProgPowResult {
    let p = ctx.params;
    let prog_seed = height.checked_div(p.period_length).unwrap_or(0);
    let header_words = bytes_to_words(header);

    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&header_words);
    st[8] = lo32(nonce);
    st[9] = hi32(nonce);
    if variant.padding {
        st[10] = 0x0000_0001;
        st[18] = 0x8000_8081;
    }
    let hash_init = keccak_f800_progpow(st);
    let seed = match variant.seed_words {
        SeedWords::LowFirst => (u64::from(hash_init[1]) << 32) | u64::from(hash_init[0]),
        SeedWords::ByteSwapped => {
            (u64::from(hash_init[0].swap_bytes()) << 32) | u64::from(hash_init[1].swap_bytes())
        }
    };

    let mut mix = [[0u32; REGS]; LANES];
    for (l, row) in (0u32..).zip(mix.iter_mut()) {
        *row = fill_mix(seed, l);
    }
    let prog = compile(
        prog_seed,
        usize::try_from(p.cnt_cache).unwrap_or(0),
        usize::try_from(p.cnt_math).unwrap_or(0),
    );
    for i in 0..p.cnt_dag {
        prog_loop(ctx, &prog, i, &mut mix);
    }

    let mut digest = [FNV_OFFSET_BASIS; 8];
    for (l, row) in mix.iter().enumerate() {
        let mut lane = FNV_OFFSET_BASIS;
        for &v in row {
            lane = fnv1a(lane, v);
        }
        if let Some(d) = digest.get_mut(l % 8) {
            *d = fnv1a(*d, lane);
        }
    }

    let mut st = [0u32; 25];
    match variant.final_keccak {
        FinalKeccak::HashInitDigest => {
            st[..8].copy_from_slice(&hash_init);
            st[8..16].copy_from_slice(&digest);
            if variant.padding {
                st[17] = 0x0000_0001;
                st[24] = 0x8000_8081;
            }
        }
        FinalKeccak::HeaderSeedDigest => {
            st[..8].copy_from_slice(&header_words);
            st[8] = lo32(seed);
            st[9] = hi32(seed);
            st[10..18].copy_from_slice(&digest);
        }
    }
    let hash_final = keccak_f800_progpow(st);

    ProgPowResult {
        hash_init: words_to_bytes(&hash_init),
        mix_hash: words_to_bytes(&digest),
        final_hash: words_to_bytes(&hash_final),
    }
}

// ----------------------------------------------------------------------------------
// Shared epoch-context cache.

const CONTEXT_CACHE_SLOTS: usize = 3;

fn contexts() -> &'static Mutex<Vec<Arc<EpochContext>>> {
    static C: OnceLock<Mutex<Vec<Arc<EpochContext>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Vec::new()))
}

fn same(c: &EpochContext, cfg: &ProgPowConfig, epoch: u32) -> bool {
    c.epoch == epoch
        && c.seed == cfg.seed
        && c.parents == cfg.variant.dataset_parents
        && c.params == cfg.params
}

/// Epoch of `height` under `cfg`, refusing epochs above `cfg.max_epoch`.
pub fn epoch_of(cfg: &ProgPowConfig, height: u64) -> Result<u32, ProgPowError> {
    let e = height
        .checked_div(cfg.params.epoch_length)
        .ok_or(ProgPowError::BadEpoch)?;
    let e = u32::try_from(e).map_err(|_| ProgPowError::EpochTooHigh)?;
    if e > cfg.params.max_epoch {
        return Err(ProgPowError::EpochTooHigh);
    }
    Ok(e)
}

/// Get (building and caching if needed) the context for `height`.
pub fn context_for(cfg: &ProgPowConfig, height: u64) -> Result<Arc<EpochContext>, ProgPowError> {
    let epoch = epoch_of(cfg, height)?;
    {
        let guard = contexts().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = guard.iter().find(|c| same(c, cfg, epoch)) {
            return Ok(Arc::clone(c));
        }
    }
    // Build outside the lock; a racing duplicate build is harmless.
    let built = Arc::new(EpochContext::build_with(
        cfg.seed,
        epoch,
        cfg.variant.dataset_parents,
        cfg.params,
    )?);
    let mut guard = contexts().lock().unwrap_or_else(|p| p.into_inner());
    if !guard.iter().any(|c| same(c, cfg, epoch)) {
        if guard.len() >= CONTEXT_CACHE_SLOTS {
            guard.remove(0);
        }
        guard.push(Arc::clone(&built));
    }
    Ok(built)
}

/// Evaluate ProgPoW 0.9.4 under `cfg`.
pub fn evaluate(
    cfg: &ProgPowConfig,
    height: u64,
    header: &[u8; 32],
    nonce: u64,
) -> Result<ProgPowResult, ProgPowError> {
    let ctx = context_for(cfg, height)?;
    Ok(hash_variant(&ctx, &cfg.variant, height, header, nonce))
}
