# Mining BBC (testnet / regtest only)

> **Read this first.** Blazar Bot Chain has **no mainnet and no token launch**. Mining
> today runs against a local regtest node or a test network. Testnet coins have **no
> value** and may be reset at any time. Nothing here promises, estimates or implies
> earnings. The miner refuses mainnet (`bbc1…`) addresses until a mainnet exists.

`bbc-miner` is one binary for gamers (GPU) and agents (JSON in, JSON out). It needs only a
**payout address**; it never asks for, reads, stores or prints a private key or seed.

## 1. Get an address

Use a testnet (`tbbc1…`) or regtest (`rbbc1…`) address from your BBC wallet. Only the
address goes to the miner. Keep keys in the wallet.

## 2. Get the miner

Build from source (Rust 1.100 via rustup):

```sh
# CPU only (works everywhere, slow: reference/test miner)
cargo build --release -p bbc-miner
# NVIDIA GPU
cargo build --release -p bbc-miner --features cuda
# AMD / Intel / NVIDIA via OpenCL
cargo build --release -p bbc-miner --features opencl
```

Binary: `target/release/bbc-miner` (`bbc-miner.exe` on Windows). No GPU SDK is needed to
build; drivers are loaded when the miner starts.

GPU runtime requirements:

* **NVIDIA (`cuda`)**: a driver supporting CUDA 12 (R525 or newer) **and NVRTC 12** (the
  runtime kernel compiler: `nvrtc64_120_0.dll` / `libnvrtc.so.12`). NVRTC ships with the
  CUDA toolkit; a smaller route is the redistributable Python wheel
  `pip install nvidia-cuda-nvrtc-cu12` and putting its `bin`/`lib` folder on `PATH` /
  `LD_LIBRARY_PATH`. The miner compiles a fresh kernel every ProgPoW period (~2 min).
* **OpenCL (`opencl`)**: the vendor's OpenCL driver (AMD Adrenalin/ROCm, NVIDIA driver,
  Intel). AMD cards may need `GPU_MAX_ALLOC_PERCENT=100` for the DAG buffers.
* **VRAM**: the DAG is 3 GiB at launch (+4 MiB per ~5-day epoch). Cards with 4 GB or less
  are not supported; 6 GB+ recommended (SPEC §4.1.1).

## 3. Check your setup

```sh
bbc-miner selftest                 # verifier vectors + a real ProgPoW solve on the CPU
bbc-miner devices --backend cuda   # or --backend opencl
bbc-miner bench --backend cuda --seconds 30
```

**GPU status:** the CUDA and OpenCL kernels are generated from the verifier's own
parameters and checked on the CPU (emulator, host-compiled C, libclang syntax check).
On real hardware, both kernels pass the kernel-vs-verifier test (10,016 random triples,
0 mismatches each) on an **NVIDIA RTX 2070 Super** (Turing, driver 610.88, CUDA via NVRTC 12
and NVIDIA OpenCL), and the OpenCL kernel also passes on an **AMD Radeon Vega iGPU**
(`gfx90c`, Ryzen 7 5700G, AMD's OpenCL compiler), 2026-12-06. Discrete AMD cards (RDNA2/3)
are not tested yet. Before any testnet miner release the test must also pass on a discrete
AMD card and more NVIDIA generations:

```sh
BBC_REQUIRE_GPU=1 cargo test --release -p bbc-miner-gpu --features cuda \
  --test kernel_vs_verifier -- --nocapture --test-threads=1
```

Even if a kernel were wrong, every GPU result is re-checked on the CPU before submission,
so a bad kernel wastes power but cannot submit an invalid block.

## 4. Mine (gamers)

Run a BBC node with mining writes enabled on the same PC (node: track T3), then:

```sh
bbc-miner mine --address tbbc1… --backend cuda
```

Stop with Ctrl+C. Human-readable status lines show hashrate, jobs and submissions. The
miner talks only to `http://127.0.0.1:8645/rpc` unless you pass `--rpc`; remote nodes
additionally need `--allow-remote`. Tips: mining heats your GPU like a game does; watch
temperatures, and don't mine on hardware or power you don't own or pay for.

## 5. Mine (agents)

Everything is scriptable and machine-readable:

```sh
bbc-miner info --json                       # version, backends, limits, exit codes
bbc-miner mine --address rbbc1… --backend cpu --max-blocks 1 --max-seconds 600 --json
```

* `--json` prints exactly one JSON object per line (events `start`, `job`, `hashrate`,
  `found`, `submit`, `error`, `bench`, `check`, `summary`, `stop`). Schema:
  `crates/bbc-miner/telemetry.schema.json` (validated in tests).
* Bounded runs: `--max-blocks`, `--max-seconds`, `--max-retries`.
* Exit codes:

| code | meaning | typical agent action |
|---|---|---|
| 0 | finished (limit reached / stopped) | done |
| 2 | usage error | fix the command line |
| 3 | config (bad/mainnet address, remote host without `--allow-remote`, network mismatch) | fix config; do not retry blindly |
| 4 | node unreachable after retries | start the node / back off |
| 5 | node rejected (writes disabled, RPC error) | enable `allow_writes` on your own node |
| 6 | PoW/self-test failure | stop and report (do not mine) |
| 7 | GPU backend unavailable (not compiled / no driver / no device) | fall back to `--backend cpu` or report |

The node protocol is in [MINING-RPC.md](MINING-RPC.md). An agent does not need a wallet
key to mine: it needs an address to be paid to.

## 6. Performance reference

Measured on the 8-vCPU development box (no GPU), release build, BBC parameters:
ProgPoW light-evaluation CPU mining ≈ 600-810 H/s on 8 threads (≈ 67-81 H/s per thread; varies with box load), epoch
setup ≈ 1.6 s. The CPU miner exists for tests, regtest and verification; it is not
competitive with GPUs. GPU numbers will be published in
[BENCHMARKS-D7.md](BENCHMARKS-D7.md) once measured.

## 7. Safety notes

* The miner never handles keys. If anything asks you for your wallet recovery words to "mine", it is a
  scam.
* Download/build only from the project repository; the GPU code loads vendor drivers
  from your system and downloads nothing.
* Report problems per [SECURITY.md](../SECURITY.md).
