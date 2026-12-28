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
use std::sync::atomic::{AtomicU64, Ordering};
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

    /// The epoch's light cache (uploaded to a GPU to generate the full DAG).
    pub fn light_cache(&self) -> &LightCache {
        &self.cache
    }

    /// Dataset parents this context was built with.
    pub fn parents(&self) -> u32 {
        self.parents
    }

    /// The cached DAG prefix (`CACHE_WORDS` words; the GPU kernels' shared-memory copy).
    pub fn l1_words(&self) -> &[u32] {
        &self.l1
    }

    /// The 64 words of 256-byte DAG entry `entry` (light evaluation), as a GPU kernel
    /// reads them from the full DAG. For miner tests.
    pub fn dag_entry_words(&self, entry: u32) -> [u32; LANES * DAG_LOADS] {
        self.entry(entry)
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

/// One operation of a period program, in execution order. Public (read-only view) so
/// GPU kernel generators (track T6, `bbc-miner`) emit exactly the op sequence the verifier
/// runs; the verifier itself is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `mix[dst] = merge(mix[dst], l1[mix[src] % CACHE_WORDS], sel)`.
    Cache {
        /// Source register (cache offset).
        src: usize,
        /// Destination register.
        dst: usize,
        /// Merge selector.
        sel: u32,
    },
    /// `mix[dst] = merge(mix[dst], math(mix[src1], mix[src2], sel1), sel2)`.
    Math {
        /// First source register.
        src1: usize,
        /// Second source register (never equal to `src1`).
        src2: usize,
        /// Math selector.
        sel1: u32,
        /// Destination register.
        dst: usize,
        /// Merge selector.
        sel2: u32,
    },
}

/// The random program of one period, "compiled" once (identical for all loops).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// Cache and math ops in execution order.
    pub ops: Vec<Op>,
    /// `(dst, sel)` of the `DAG_LOADS` merges at the end of each loop; word `i` of the
    /// lane's DAG load merges into `dst` (the first one always into register 0).
    pub dag_merges: [(usize, u32); DAG_LOADS],
}

/// The program of period `prog_seed` (= `height / period_length`) under `params`: the
/// exact op sequence [`hash`] runs. For kernel generators and their tests.
pub fn period_program(params: &ProgPowParams, prog_seed: u64) -> Program {
    compile(
        prog_seed,
        usize::try_from(params.cnt_cache).unwrap_or(0),
        usize::try_from(params.cnt_math).unwrap_or(0),
    )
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

/// Slots in the process-wide epoch cache: three pinned tip-window epochs
/// (`tip-1`, `tip`, `tip+1`) plus one ordinary LRU slot for IBD and reorgs.
pub const CONTEXT_CACHE_SLOTS: usize = 4;

type Built = Result<Arc<EpochContext>, ProgPowError>;

struct CacheEntry {
    epoch: u32,
    seed: SeedKind,
    parents: u32,
    params: ProgPowParams,
    /// Single-flight cell: the first caller builds, every other caller for the same key
    /// blocks on this cell and shares the result.
    cell: Arc<OnceLock<Built>>,
    last_used: u64,
}

#[derive(Default)]
struct CacheState {
    entries: Vec<CacheEntry>,
    pinned: Vec<u32>,
    tick: u64,
}

/// Cache of epoch contexts: real LRU, tip window pinned, **single-flight** builds.
///
/// Security review R-FE-M1: before this, concurrent misses each built their own 48 MiB
/// copy (N peers = N x 1.5 s and N x 48 MiB) and the FIFO policy let four cycling epochs
/// evict the tip epoch on every switch. Now:
/// * one build per (epoch, seed, parents, params) at a time; waiters share the result;
/// * at most **one off-window build** runs at once (off-window build lane), so a flood of
///   distinct old epochs cannot multiply CPU and memory;
/// * hits refresh recency (LRU), and epochs in the pinned tip window are never evicted by
///   other requests.
///
/// Security review R-FE-M1b: builds for epochs in the pinned tip window use their **own**
/// lane ([`EpochCache::pinned_lane`]), which off-window builds never take. A pinned-window
/// miss (tip+1 at an epoch boundary, node start) therefore never queues behind a flood of
/// off-window builds; at most one pinned build and one off-window build run at once (two
/// contexts in flight, ~96 MiB at launch sizes). The lane is chosen when the build
/// *starts*, from the pinned set at that moment.
pub struct EpochCache {
    state: Mutex<CacheState>,
    /// Lane for epochs outside the pinned window.
    build_lock: Mutex<()>,
    /// Lane for epochs inside the pinned window (R-FE-M1b).
    pinned_lock: Mutex<()>,
    slots: usize,
    builds: AtomicU64,
    pinned_builds: AtomicU64,
}

impl EpochCache {
    /// New cache with `slots` entries (>= 1).
    pub fn new(slots: usize) -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
            build_lock: Mutex::new(()),
            pinned_lock: Mutex::new(()),
            slots: slots.max(1),
            builds: AtomicU64::new(0),
            pinned_builds: AtomicU64::new(0),
        }
    }

    /// Builds that ran on the pinned-window lane (subset of [`Self::builds`]).
    pub fn pinned_builds(&self) -> u64 {
        self.pinned_builds.load(Ordering::Relaxed)
    }

    /// The pinned tip window (empty until [`Self::pin_tip_window`] is called).
    pub fn pinned_window(&self) -> Vec<u32> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pinned
            .clone()
    }

    /// Whether `epoch` is in the pinned tip window.
    pub fn is_pinned(&self, epoch: u32) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pinned
            .contains(&epoch)
    }

    /// Whether a context for `epoch` under `cfg` is built (or being built) right now.
    /// Lets the node count cache **misses** against per-peer budgets before calling
    /// [`Self::get`] (R-FE-M1 per-peer build budgets).
    pub fn contains(&self, cfg: &ProgPowConfig, epoch: u32) -> bool {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.entries.iter().any(|e| {
            e.epoch == epoch
                && e.seed == cfg.seed
                && e.parents == cfg.variant.dataset_parents
                && e.params == cfg.params
                && e.cell.get().is_some_and(Result::is_ok)
        })
    }

    /// The lock a build of `epoch` must hold: the pinned lane for pinned-window epochs,
    /// the off-window lane otherwise. Off-window builds can never hold the pinned lane.
    fn lane(&self, epoch: u32) -> (&Mutex<()>, bool) {
        if self.is_pinned(epoch) {
            (&self.pinned_lock, true)
        } else {
            (&self.build_lock, false)
        }
    }

    /// Test hook: hold the off-window lane as if a slow off-window build were running.
    #[cfg(test)]
    fn hold_off_window_lane(&self) -> std::sync::MutexGuard<'_, ()> {
        self.build_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Number of context builds started so far (for tests and metrics).
    pub fn builds(&self) -> u64 {
        self.builds.load(Ordering::Relaxed)
    }

    /// Epochs currently held (most recently used last).
    pub fn cached_epochs(&self) -> Vec<u32> {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<&CacheEntry> = g.entries.iter().collect();
        v.sort_by_key(|e| e.last_used);
        v.into_iter().map(|e| e.epoch).collect()
    }

    /// Pin the epochs around the chain tip: `tip_epoch - 1 ..= tip_epoch + 1`. Pinned
    /// entries are not evicted to make room for other epochs. The node calls this when
    /// its tip's epoch changes (T8).
    pub fn pin_tip_window(&self, tip_epoch: u32) {
        self.pin_epochs(&[
            tip_epoch.saturating_sub(1),
            tip_epoch,
            tip_epoch.saturating_add(1),
        ]);
    }

    /// Pin only the epochs a node needs at `height`: the current epoch, the previous
    /// one in the first `margin` blocks (reorgs), and the next one in the last `margin`
    /// blocks (the coming boundary). Mid-epoch this is one ~48 MiB cache, not three.
    pub fn pin_for_height(&self, height: u64, epoch_length: u64, margin: u64) {
        let epoch_length = epoch_length.max(1);
        let tip_epoch =
            u32::try_from(height.checked_div(epoch_length).unwrap_or(0)).unwrap_or(u32::MAX);
        let pos = height.checked_rem(epoch_length).unwrap_or(0);
        let mut epochs = vec![tip_epoch];
        if pos < margin {
            epochs.push(tip_epoch.saturating_sub(1));
        }
        if pos.saturating_add(margin) >= epoch_length {
            epochs.push(tip_epoch.saturating_add(1));
        }
        self.pin_epochs(&epochs);
    }

    fn pin_epochs(&self, epochs: &[u32]) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.pinned = epochs.to_vec();
        g.pinned.sort_unstable();
        g.pinned.dedup();
    }

    /// Get or build the context for `epoch` under `cfg`.
    pub fn get(&self, cfg: &ProgPowConfig, epoch: u32) -> Built {
        let cell = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.tick = g.tick.wrapping_add(1);
            let tick = g.tick;
            let hit = g.entries.iter_mut().find(|e| {
                e.epoch == epoch
                    && e.seed == cfg.seed
                    && e.parents == cfg.variant.dataset_parents
                    && e.params == cfg.params
            });
            if let Some(e) = hit {
                e.last_used = tick;
                Arc::clone(&e.cell)
            } else {
                if g.entries.len() >= self.slots {
                    // Evict the least recently used entry that is not pinned. If every
                    // slot is pinned (only possible with a tiny cache), evict the LRU one
                    // anyway rather than refuse service.
                    let pinned = g.pinned.clone();
                    let victim = g
                        .entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| !pinned.contains(&e.epoch))
                        .min_by_key(|(_, e)| e.last_used)
                        .or_else(|| {
                            g.entries
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, e)| e.last_used)
                        })
                        .map(|(i, _)| i);
                    if let Some(i) = victim {
                        g.entries.swap_remove(i);
                    }
                }
                let cell = Arc::new(OnceLock::new());
                g.entries.push(CacheEntry {
                    epoch,
                    seed: cfg.seed,
                    parents: cfg.variant.dataset_parents,
                    params: cfg.params,
                    cell: Arc::clone(&cell),
                    last_used: tick,
                });
                cell
            }
        };
        // Outside the state lock: slow work never blocks hits on other epochs. Only one
        // thread runs the closure per cell; each lane serialises distinct cells, and
        // pinned-window builds never wait for off-window ones (R-FE-M1b).
        cell.get_or_init(|| {
            let (lock, pinned) = self.lane(epoch);
            let _one_at_a_time = lock.lock().unwrap_or_else(|p| p.into_inner());
            self.builds.fetch_add(1, Ordering::Relaxed);
            if pinned {
                self.pinned_builds.fetch_add(1, Ordering::Relaxed);
            }
            EpochContext::build_with(cfg.seed, epoch, cfg.variant.dataset_parents, cfg.params)
                .map(Arc::new)
        })
        .clone()
    }
}

fn global_cache() -> &'static EpochCache {
    static C: OnceLock<EpochCache> = OnceLock::new();
    C.get_or_init(|| EpochCache::new(CONTEXT_CACHE_SLOTS))
}

/// Pin the tip window in the process-wide cache (see [`EpochCache::pin_tip_window`]).
pub fn pin_tip_epoch(tip_epoch: u32) {
    global_cache().pin_tip_window(tip_epoch);
}

/// Pin the epoch caches needed at `height` (see [`EpochCache::pin_for_height`]).
pub fn pin_tip_height(height: u64, epoch_length: u64) {
    global_cache().pin_for_height(height, epoch_length, 128);
}

/// Epochs held by the process-wide cache (LRU order, most recent last).
pub fn cached_epochs() -> Vec<u32> {
    global_cache().cached_epochs()
}

/// The pinned tip window of the process-wide cache (empty until [`pin_tip_epoch`]).
pub fn pinned_epochs() -> Vec<u32> {
    global_cache().pinned_window()
}

/// Whether the process-wide cache already holds a built context for `epoch` under `cfg`
/// (a lookup would be a hit, not a build).
pub fn is_cached(cfg: &ProgPowConfig, epoch: u32) -> bool {
    global_cache().contains(cfg, epoch)
}

/// Get (building and caching if needed) the context for `height` from the process-wide
/// cache.
pub fn context_for(cfg: &ProgPowConfig, height: u64) -> Result<Arc<EpochContext>, ProgPowError> {
    let epoch = epoch_of(cfg, height)?;
    global_cache().get(cfg, epoch)
}

/// Cheap pre-check (R-FE-M1): the final hash a header **claims**, computed from
/// `hash_init` and the claimed `mix` only (two Keccak-f800 calls, ~0.6 us, no epoch
/// context, no DAG). In 0.9.4 `final = Keccak-f800(hash_init || mix)`, so a header whose
/// claimed mix does not satisfy the target can be rejected before any cache work. A
/// passing pre-check proves nothing about the mix itself; the full evaluation must still
/// bind it. Forging a claimed mix that passes costs about target-difficulty Keccak work.
///
/// `None` if the variant's final pass is not `hash_init || mix` (not used by BBC).
pub fn claimed_final_hash(
    variant: &Variant,
    header: &[u8; 32],
    nonce: u64,
    claimed_mix: &[u8; 32],
) -> Option<[u8; 32]> {
    if variant.final_keccak != FinalKeccak::HashInitDigest {
        return None;
    }
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&bytes_to_words(header));
    st[8] = lo32(nonce);
    st[9] = hi32(nonce);
    if variant.padding {
        st[10] = 0x0000_0001;
        st[18] = 0x8000_8081;
    }
    let hash_init = keccak_f800_progpow(st);
    let mut st = [0u32; 25];
    st[..8].copy_from_slice(&hash_init);
    st[8..16].copy_from_slice(&bytes_to_words(claimed_mix));
    if variant.padding {
        st[17] = 0x0000_0001;
        st[24] = 0x8000_8081;
    }
    Some(words_to_bytes(&keccak_f800_progpow(st)))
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

#[cfg(test)]
mod cache_tests {
    use super::*;

    /// Smallest legal parameters so a build takes milliseconds.
    fn tiny() -> ProgPowConfig {
        let mut p = PROGPOW_BBC_PROPOSED;
        p.cache_bytes_init = 1 << 20;
        p.cache_bytes_growth = 1 << 10;
        p.dataset_bytes_init = 1 << 28;
        bbc_config(p)
    }

    #[test]
    fn single_flight_one_build_per_epoch_under_contention() {
        let c = Arc::new(EpochCache::new(4));
        let cfg = tiny();
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || c.get(&cfg, 3).map(|x| x.epoch()))
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().ok().and_then(Result::ok), Some(3));
        }
        assert_eq!(c.builds(), 1, "16 racing callers must share one build");
        // Distinct epochs raced together: exactly one build each.
        let handles: Vec<_> = (10..14)
            .flat_map(|e| (0..4).map(move |_| e))
            .map(|e| {
                let c = Arc::clone(&c);
                std::thread::spawn(move || c.get(&cfg, e).is_ok())
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().ok(), Some(true));
        }
        assert_eq!(c.builds(), 1 + 4);
    }

    #[test]
    fn period_program_is_the_verifiers_program() {
        let p = PROGPOW_BBC_PROPOSED;
        for seed in [0u64, 1, 3, 4, 3749, u64::from(u32::MAX) + 7] {
            let prog = period_program(&p, seed);
            let n = usize::try_from(p.cnt_cache + p.cnt_math).unwrap();
            assert_eq!(prog.ops.len(), n);
            assert_eq!(prog.dag_merges[0].0, 0);
            for op in &prog.ops {
                if let Op::Math { src1, src2, .. } = op {
                    assert_ne!(src1, src2);
                }
            }
            assert_eq!(prog, compile(seed, 12, 20));
        }
        assert_ne!(period_program(&p, 0), period_program(&p, 1));
        // The DAG view matches the light evaluation's L1 prefix.
        let ctx =
            EpochContext::build_with(SeedKind::Bbc, 0, DATASET_PARENTS, tiny().params).unwrap();
        let e0 = ctx.dag_entry_words(0);
        assert_eq!(&e0[..], &ctx.l1_words()[..64]);
        assert_eq!(ctx.l1_words().len(), CACHE_WORDS);
        let n = ctx.light_cache().items().len() * 64;
        assert!(n <= 1 << 20 && n > (1 << 20) - 4096);
    }

    #[test]
    fn lru_refreshes_on_hit_and_evicts_least_recent() {
        let c = EpochCache::new(3);
        let cfg = tiny();
        for e in [1, 2, 3] {
            assert!(c.get(&cfg, e).is_ok());
        }
        assert!(c.get(&cfg, 1).is_ok()); // refresh epoch 1
        assert!(c.get(&cfg, 4).is_ok()); // evicts 2 (least recently used), not 1
        let held = c.cached_epochs();
        assert!(held.contains(&1) && held.contains(&3) && held.contains(&4));
        assert!(!held.contains(&2));
        assert_eq!(c.builds(), 4);
    }

    #[test]
    fn pinned_tip_window_survives_off_window_flood() {
        let c = EpochCache::new(CONTEXT_CACHE_SLOTS);
        let cfg = tiny();
        c.pin_tip_window(100);
        for e in [99, 100, 101] {
            assert!(c.get(&cfg, e).is_ok());
        }
        let before = c.builds();
        // Flood with many distinct old epochs: only the single unpinned slot churns.
        for e in 0..20 {
            assert!(c.get(&cfg, e).is_ok());
        }
        let held = c.cached_epochs();
        for e in [99, 100, 101] {
            assert!(held.contains(&e), "pinned epoch {e} was evicted: {held:?}");
        }
        assert_eq!(held.len(), CONTEXT_CACHE_SLOTS);
        assert_eq!(c.builds(), before + 20);
        // The pinned epochs are hits (no rebuild).
        for e in [99, 100, 101] {
            assert!(c.get(&cfg, e).is_ok());
        }
        assert_eq!(c.builds(), before + 20);
    }

    /// R-FE-M1b: a pinned-window miss is built on its own lane and completes while the
    /// off-window lane is held (as by a slow flood build).
    #[test]
    fn pinned_miss_does_not_wait_for_off_window_lane() {
        let c = Arc::new(EpochCache::new(CONTEXT_CACHE_SLOTS));
        let cfg = tiny();
        c.pin_tip_window(50);
        assert!(c.is_pinned(51) && !c.is_pinned(7));
        let guard = c.hold_off_window_lane();
        let (tx, rx) = std::sync::mpsc::channel();
        let c2 = Arc::clone(&c);
        let h = std::thread::spawn(move || {
            let r = c2.get(&cfg, 51).map(|x| x.epoch());
            let _ = tx.send(r);
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(60));
        drop(guard);
        let _ = h.join();
        assert_eq!(got.ok().and_then(Result::ok), Some(51));
        assert_eq!(c.pinned_builds(), 1);
        assert!(c.contains(&cfg, 51));
        // An off-window epoch takes the off-window lane (and waits for it).
        let guard = c.hold_off_window_lane();
        let (tx, rx) = std::sync::mpsc::channel();
        let c3 = Arc::clone(&c);
        let h = std::thread::spawn(move || {
            let _ = tx.send(c3.get(&cfg, 7).is_ok());
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "off-window build must queue on its own lane"
        );
        drop(guard);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(60)).ok(),
            Some(true)
        );
        let _ = h.join();
        assert_eq!(c.pinned_builds(), 1);
        assert_eq!(c.builds(), 2);
    }
}
