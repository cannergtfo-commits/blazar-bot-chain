# D7 benchmark plan: BBC ProgPoW parameters

Decision D7 (SPEC §4.1.1, §12) keeps `PROGPOW_BBC_PROPOSED` (epoch 15,000, period 4,
`CNT_DAG` 64, `CNT_CACHE` 12, `CNT_MATH` 20, DAG 3 GiB + 4 MiB/epoch, light cache 48 MiB)
**proposed** until NVIDIA and AMD benchmarks across 2-3 GPU generations are in. This file
is the plan, the tool and the results table.

## Gate before any benchmark number counts

The kernel must first pass the kernel-vs-verifier test on that card (pinned vectors +
10^4 random triples across period and epoch boundaries, byte-identical mix and final):

```sh
BBC_REQUIRE_GPU=1 cargo test --release -p bbc-miner-gpu --features cuda \
  --test kernel_vs_verifier -- --nocapture --test-threads=1
# AMD / OpenCL:
BBC_REQUIRE_GPU=1 cargo test --release -p bbc-miner-gpu --features opencl \
  --test kernel_vs_verifier -- --nocapture --test-threads=1
```

A fast wrong kernel is worthless; no result is recorded for a card that fails this.

## What we measure

`scripts/bench-d7.sh` (Linux/macOS) and `scripts/bench-d7.ps1` (Windows) run
`bbc-miner bench` for each candidate set at heights 0 and 4 (a fresh period kernel) and
write JSON lines (`d7_header` with host/driver info, then one `d7_run` per run with the
miner's `bench` event: `hashrate`, `setup_seconds` = DAG build + kernel compile,
`period_switch_seconds` = switching to the next period in the same epoch (kernel recompile
only, no DAG rebuild), `device`).

| Set | Spec | Question it answers |
|---|---|---|
| `bbc-proposed` | `bbc` | Baseline. |
| `ref-shape` | `cnt_cache=11,cnt_math=18` | Cost of BBC's program-shape change vs reference/KawPow. Expect ≈ equal H/s (bandwidth-bound). |
| `lighter-math` | `cnt_cache=12,cnt_math=16` | Does less math raise H/s? If yes, the card is compute-bound at 20. |
| `heavier-math` | `cnt_cache=12,cnt_math=24` | Headroom: where does math start to cost hashrate (Turing vs RDNA)? |
| `heavier-cache` | `cnt_cache=16,cnt_math=20` | Shared-memory pressure. |
| `dag-2560` / `dag-4096` | `dag_mib=…` | DAG-size sensitivity (TLB effects), VRAM floor tradeoff. |

Also record: power draw (`nvidia-smi` / Adrenalin overlay) for H/W, GPU temperature,
driver version, and `period_switch_seconds` (period recompiles every ~2 min must stay < 1-2 s or
they cost measurable hashrate: if not, pre-compile the next period in the background,
a known follow-up).

Decision rule (proposal for review): keep `cnt_cache=12, cnt_math=20` if, on every card,
`bbc-proposed` is within 3% of `ref-shape` and `heavier-math` shows the cards are not
compute-bound at 20 (i.e. hashrate is memory-bound on both vendors). Otherwise move toward
the largest counts that keep all cards within 3% of `ref-shape`. DAG size stays 3 GiB
unless `dag-4096` shows no penalty *and* the VRAM policy changes.

## Hardware matrix

| Card | Arch | VRAM | Backend | Who / where | Status |
|---|---|---|---|---|---|
| RTX 2070 Super | Turing | 8 GB | cuda + opencl | owner's main PC | **done 2026-12-06** (gate PASS both backends) |
| RTX 3060 | Ampere | 12 GB | cuda | rented/volunteer | not scheduled |
| RTX 40xx | Ada | 8-16 GB | cuda | rented/volunteer | not scheduled |
| RX 6600 | RDNA2 | 8 GB | opencl | rented/volunteer | not scheduled |
| RX 7600 / 7800 | RDNA3 | 8-16 GB | opencl | rented/volunteer | not scheduled |
| Polaris (RX 580 8 GB) | GCN4 | 8 GB | opencl | optional | not scheduled |

Renting a GPU costs money: needs the owner's explicit OK before anything is booked.

## Running on the RTX 2070 Super (Windows, owner's PC)

Only with the owner's go-ahead; the run is read-only (no node, no network, no keys) and
takes ~15 minutes at 30 s per set.

1. Install Rust (rustup) and the NVIDIA driver (R525+). Get NVRTC 12 (CUDA toolkit, or
   `pip install nvidia-cuda-nvrtc-cu12` and add its `nvidia\cuda_nvrtc\bin` folder to
   `PATH`).
2. In the repo: `cargo build --release -p bbc-miner --features cuda`
3. Gate: `set BBC_REQUIRE_GPU=1` then the `kernel_vs_verifier` command above.
4. Sweep: `powershell -ExecutionPolicy Bypass -File scripts\bench-d7.ps1 -Backend cuda -Miner target\release\bbc-miner.exe`
5. Optional OpenCL on the same card: rebuild with `--features opencl` and rerun with
   `-Backend opencl`.
6. Send back the `bench-results\d7-*.jsonl` file (contains the hostname and GPU/driver
   names only).

Close games and other GPU apps first; let the card warm up (the first set runs twice if
you want a steady-state number: rerun with `-Seconds 120`).

## Results

| Card | Driver | Backend | Set | H/s | setup s | Notes |
|---|---|---|---|---|---|---|
| (dev box, 8 vCPU, no GPU) | n/a | cpu | bbc-proposed | ≈ 600-810 | 1.5 | CPU light evaluation; reference only, not a GPU proxy |

### RTX 2070 Super (Turing, 8 GB, driver 610.88, Windows, NVRTC 12.9 wheel), 2026-12-06

Gate: `kernel_vs_verifier` PASS on CUDA and on OpenCL (10,016 random triples each, 0
mismatches). Same PC, AMD side: the OpenCL kernel also passes on the Ryzen 7 5700G's Vega
iGPU (`gfx90c`, `BBC_GPU_DEVICE=1`, 10,016 triples, 0 mismatches), a first check of AMD's
OpenCL compiler (iGPU hashrate not benchmarked: shared system memory, not a D7 data point). Sweep: 30 s per run, mean of heights 0 and 4 (raw JSON lines in
`docs/bench-results/d7-rtx2070s-*.jsonl`). Run-to-run spread is about 1-3%, so differences
under ~3% are within noise for a single card.

| Set | CUDA MH/s | vs ref | OpenCL MH/s | vs ref |
|---|---|---|---|---|
| bbc-proposed | 17.97 | -2.5% | 18.74 | **-4.6%** |
| ref-shape | 18.43 | 0 | 19.65 | 0 |
| lighter-math (math 16) | 18.86 | +2.3% | 18.95 | -3.5% |
| heavier-math (math 24) | 17.57 | -4.7% | 18.94 | -3.6% |
| heavier-cache (cache 16) | 16.97 | -7.9% | 16.32 | -16.9% |
| dag-2560 | 17.98 | -2.5% | 18.78 | -4.4% |
| dag-4096 | 17.98 | -2.5% | n/a (see below) | |

Setup (DAG build + compile) for the 3 GiB DAG: CUDA ≈ 17.3-17.9 s, OpenCL ≈ 15.0 s (dag-2560
≈ 13-15 s, dag-4096 22.7 s on CUDA).

Separate 60 s runs of `bbc-proposed` with `nvidia-smi` sampled every second (stock card,
215 W power limit, samples at ≥90% utilization):

| Backend | H/s | Avg power | H/W | Max temp | SM / mem clock | Period switch, cold / cached |
|---|---|---|---|---|---|---|
| CUDA | 17.8-18.2 M | 191-199 W | ≈ 90-94 k | 72 °C | ≈ 1820-1840 / 6801 MHz | 0.63 s / 0.02 s |
| OpenCL | 18.7-18.8 M | 194-202 W | ≈ 93-97 k | 72 °C | ≈ 1820-1835 / 6801 MHz | 0.58 s / 0.01 s |

"Cold" is a period whose kernel was never compiled on this PC (the NVIDIA driver caches
compiled kernels in its ComputeCache, so repeats are near-instant). Both are well under the
1-2 s budget, so background pre-compilation is not needed on this card. Crossing an epoch
boundary (height 14,996 → 15,000) costs a full DAG rebuild: 17.7 s CUDA, 15.0 s OpenCL,
once per epoch (~5.2 days); pre-building the next epoch's DAG is a possible later
optimization (VRAM permitting).

Findings on this card:
- Hashrate is near the memory-bandwidth range expected for ProgPoW on 448 GB/s GDDR6, and
  the card runs at its power limit; OpenCL is ~4% faster than CUDA with the current kernels.
- **CNT_CACHE is the costly knob**: cache 16 costs 5.5% (CUDA) / 12.9% (OpenCL). On OpenCL,
  math 16/20/24 are within 1.1% of each other, so the -4.6% vs ref-shape comes mostly from
  cache 11 → 12. On CUDA, math does cost (+4.9% at 16, -2.3% at 24): Turing CUDA is partly
  compute-bound at math 20.
- DAG size 2.5 / 3 / 4 GiB: no hashrate difference on CUDA (TLB is not a factor on 8 GB).
- **OpenCL dag-4096 cannot run on NVIDIA**: the driver caps a single allocation at 2047 MiB
  and the miner splits the DAG into two buffers, so a DAG above ~4094 MiB fails with a clear
  error. The 3 GiB launch DAG reaches that limit after ≈ 256 epochs (~3.6 years) at
  +4 MiB/epoch; the OpenCL host code should split into more buffers before then (follow-up).
- Decision rule on this card: CUDA passes (bbc-proposed within 3% of ref-shape), OpenCL
  misses by about 1.6 points (-4.6%) and CUDA shows some math sensitivity. One card is not
  enough to settle D7; candidates if AMD shows the same: `cnt_cache=11` with `cnt_math=20`.
  D7 stays **proposed** until AMD and another NVIDIA generation are measured.
