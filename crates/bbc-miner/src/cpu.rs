//! Multithreaded CPU reference miner.
//!
//! Threads claim nonce batches from one shared counter, so no nonce is hashed twice and
//! the search stops promptly when any thread wins, the range is exhausted, or the caller
//! raises `stop`. Safe Rust only (`unsafe_code = "forbid"` in the workspace).
//!
//! ProgPoW here is the verifier's **light** evaluation (each DAG entry is recomputed from
//! the 48 MiB light cache), so it is slow, roughly tens of hashes per second per core. It
//! exists for agents, CI, regtest/testnet participation and as the reference the GPU
//! backends are checked against. GPUs hold the full DAG and are orders of magnitude faster.

use crate::MinerError;
use crate::job::{Job, Solution};
use bbc_pow::PowAlgorithm;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Shared counters (read by the telemetry thread).
#[derive(Debug, Default)]
pub struct Stats {
    /// Hashes evaluated so far.
    pub hashes: AtomicU64,
}

impl Stats {
    /// Hashes evaluated so far.
    pub fn hashes(&self) -> u64 {
        self.hashes.load(Ordering::Relaxed)
    }
}

/// Result of one search call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A solution, already re-verified.
    Found(Solution),
    /// The nonce range was searched without a winner.
    Exhausted,
    /// The caller raised `stop`.
    Stopped,
}

/// CPU miner over any PoW algorithm.
#[derive(Clone)]
pub struct CpuMiner {
    algo: Arc<dyn PowAlgorithm>,
    threads: usize,
    batch: u64,
}

impl core::fmt::Debug for CpuMiner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "CpuMiner(threads {}, batch {})",
            self.threads, self.batch
        )
    }
}

/// Default number of nonces a thread claims at once.
pub const DEFAULT_BATCH: u64 = 16;

impl CpuMiner {
    /// Miner with `threads` workers (0 = one per available core).
    pub fn new(algo: Arc<dyn PowAlgorithm>, threads: usize) -> Self {
        let threads = if threads == 0 {
            std::thread::available_parallelism().map_or(1, |n| n.get())
        } else {
            threads
        };
        Self {
            algo,
            threads: threads.clamp(1, 1024),
            batch: DEFAULT_BATCH,
        }
    }

    /// Nonces claimed per batch (>= 1). Smaller = faster reaction to `stop`.
    pub fn with_batch(mut self, batch: u64) -> Self {
        self.batch = batch.max(1);
        self
    }

    /// Worker threads.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// The algorithm.
    pub fn algo(&self) -> &Arc<dyn PowAlgorithm> {
        &self.algo
    }

    /// Search `count` nonces from `start` (wrapping) for `job`.
    pub fn search(
        &self,
        job: &Job,
        start: u64,
        count: u64,
        stop: &AtomicBool,
        stats: &Stats,
    ) -> Result<Outcome, MinerError> {
        // Fail fast (and cheaply) on heights the verifier refuses.
        self.algo.check_height(job.height)?;
        let next = AtomicU64::new(0);
        let done = AtomicBool::new(false);
        let found: Mutex<Option<(u64, bbc_crypto::Hash32)>> = Mutex::new(None);
        let failure: Mutex<Option<MinerError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..self.threads {
                s.spawn(|| {
                    self.worker(
                        job, start, count, stop, stats, &next, &done, &found, &failure,
                    );
                });
            }
        });
        if let Some(e) = failure.lock().unwrap_or_else(|p| p.into_inner()).take() {
            return Err(e);
        }
        let hit = *found.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((nonce, mix)) = hit {
            // Independent re-check through the verifier before anything leaves the miner.
            return job
                .verify(self.algo.as_ref(), nonce, &mix)
                .map(Outcome::Found)
                .ok_or_else(|| MinerError::Pow("candidate failed re-verification".into()));
        }
        Ok(if stop.load(Ordering::Relaxed) {
            Outcome::Stopped
        } else {
            Outcome::Exhausted
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn worker(
        &self,
        job: &Job,
        start: u64,
        count: u64,
        stop: &AtomicBool,
        stats: &Stats,
        next: &AtomicU64,
        done: &AtomicBool,
        found: &Mutex<Option<(u64, bbc_crypto::Hash32)>>,
        failure: &Mutex<Option<MinerError>>,
    ) {
        loop {
            if done.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
                return;
            }
            let first = next.fetch_add(self.batch, Ordering::Relaxed);
            if first >= count {
                return;
            }
            let end = first.saturating_add(self.batch).min(count);
            let mut hashed: u64 = 0;
            for i in first..end {
                if done.load(Ordering::Relaxed) {
                    break;
                }
                let nonce = start.wrapping_add(i);
                match self.algo.evaluate(&job.pow_preimage, job.height, nonce) {
                    Ok(out) => {
                        hashed = hashed.saturating_add(1);
                        if out.value <= job.target {
                            let mut g = found.lock().unwrap_or_else(|p| p.into_inner());
                            if g.is_none() {
                                *g = Some((nonce, out.mix_hash));
                            }
                            done.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    Err(e) => {
                        let mut g = failure.lock().unwrap_or_else(|p| p.into_inner());
                        if g.is_none() {
                            *g = Some(e.into());
                        }
                        done.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            stats.hashes.fetch_add(hashed, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbc_crypto::Hash32;
    use bbc_pow::{DevSha3, search};
    use bbc_types::U256;

    fn job(target: U256) -> Job {
        Job {
            template: Hash32([1; 32]),
            pow_preimage: Hash32([7; 32]),
            height: 3,
            target,
        }
    }

    #[test]
    fn multithreaded_search_finds_a_verified_winner() {
        let m = CpuMiner::new(Arc::new(DevSha3), 4).with_batch(3);
        let j = job(U256::MAX >> 10);
        let stats = Stats::default();
        let out = m
            .search(&j, 0, 1 << 20, &AtomicBool::new(false), &stats)
            .unwrap();
        let Outcome::Found(sol) = out else {
            panic!("{out:?}")
        };
        assert!(sol.value <= j.target);
        assert_eq!(j.verify(&DevSha3, sol.nonce, &sol.mix), Some(sol));
        assert!(stats.hashes() >= 1);
    }

    #[test]
    fn one_thread_matches_the_reference_search() {
        // With one thread and batch 1 the first winner is the reference `search` winner.
        let m = CpuMiner::new(Arc::new(DevSha3), 1).with_batch(1);
        let j = job(U256::MAX >> 8);
        let mut h = bbc_types::BlockHeader {
            version: 1,
            chain_id: 0,
            height: 3,
            prev_id: Hash32::ZERO,
            timestamp: 0,
            tx_root: Hash32::ZERO,
            state_root: Hash32::ZERO,
            receipts_root: Hash32::ZERO,
            target: j.target,
            base_fee: 0,
            gas_used: 0,
            gas_limit: 0,
            nonce: 0,
            mix_hash: Hash32::ZERO,
        };
        let j = Job {
            pow_preimage: h.pow_preimage_hash(),
            ..j
        };
        let (n, o) = search(&DevSha3, &h, 100, 100_000).unwrap().unwrap();
        let Outcome::Found(sol) = m
            .search(&j, 100, 100_000, &AtomicBool::new(false), &Stats::default())
            .unwrap()
        else {
            panic!()
        };
        assert_eq!((sol.nonce, sol.mix), (n, o.mix_hash));
        h.nonce = n;
        h.mix_hash = o.mix_hash;
        assert!(DevSha3.verify(&h).is_ok());
    }

    #[test]
    fn exhausts_and_stops() {
        let m = CpuMiner::new(Arc::new(DevSha3), 3);
        let j = job(U256::from(1u8)); // practically impossible
        let stats = Stats::default();
        assert_eq!(
            m.search(&j, u64::MAX - 5, 1000, &AtomicBool::new(false), &stats)
                .unwrap(),
            Outcome::Exhausted
        );
        assert_eq!(stats.hashes(), 1000); // every nonce exactly once, wrapping past u64::MAX
        assert_eq!(
            m.search(&j, 0, u64::MAX, &AtomicBool::new(true), &stats)
                .unwrap(),
            Outcome::Stopped
        );
    }
}
