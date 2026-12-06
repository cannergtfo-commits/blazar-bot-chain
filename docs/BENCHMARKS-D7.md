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
`device`).

| Set | Spec | Question it answers |
|---|---|---|
| `bbc-proposed` | `bbc` | Baseline. |
| `ref-shape` | `cnt_cache=11,cnt_math=18` | Cost of BBC's program-shape change vs reference/KawPow. Expect ≈ equal H/s (bandwidth-bound). |
| `lighter-math` | `cnt_cache=12,cnt_math=16` | Does less math raise H/s? If yes, the card is compute-bound at 20. |
| `heavier-math` | `cnt_cache=12,cnt_math=24` | Headroom: where does math start to cost hashrate (Turing vs RDNA)? |
| `heavier-cache` | `cnt_cache=16,cnt_math=20` | Shared-memory pressure. |
| `dag-2560` / `dag-4096` | `dag_mib=…` | DAG-size sensitivity (TLB effects), VRAM floor tradeoff. |

Also record: power draw (`nvidia-smi` / Adrenalin overlay) for H/W, GPU temperature,
driver version, and `setup_seconds` (period recompiles every ~2 min must stay < 1-2 s or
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
| RTX 2070 Super | Turing | 8 GB | cuda + opencl | owner's main PC | **pending owner approval** |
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

GPU rows: none yet.
