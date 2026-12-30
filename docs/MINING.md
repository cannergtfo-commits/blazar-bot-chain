# Mining BBC

> **Read this first.** Mining runs against a node on your own PC: regtest, testnet, or the
> beta mainnet in a launch build (one that pins the mainnet genesis; other builds refuse
> `bbc1…` addresses). Testnet coins have **no value** and may be reset at any time.
> Nothing here promises, estimates or implies earnings. New users: start with
> [QUICKSTART.md](QUICKSTART.md).

`bbc-miner` is one binary for gamers (GPU) and agents (JSON in, JSON out). Prefer a window to a command line? The
[miner app](MINER-APP.md) wraps this same miner in a small local page. It needs only a
**payout address**; it never asks for, reads, stores or prints a private key or seed.

## BBC Miner 2

BBC Miner 2 v0.2.0 is the new pool miner for Blazar Bot Chain (BBC), available for Windows and Linux from the Blazar Bot Chain (BBC) team. It mines on [pool.blazarforce.net](https://pool.blazarforce.net/) with a 0% pool fee.

- [BBC Miner 2 in Blazar Apps](https://blazarforce.net/blazar-apps.html) (first card)
- [GitHub release v0.2.0](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/tag/v0.2.0)
- GPU/CPU usage slider, with 10/25/50/80/100% presets and pause.
- Optional built-in wallet: create or import key files (same format as the solo miner and the Blazar Wallet extension), see live balance and activity, and receive with a QR code. Sends go through the public node `https://rpc.blazarforce.net/rpc`, so no local node is needed. Every send is simulated first and confirmed by you before it is sent.
- Gold or classic theme.
- GPU fix: keeps up to 64 shares per launch instead of 4.

| Download | SHA-256 |
|---|---|
| [bbc-pool-miner-windows-x86_64.zip](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/download/v0.2.0/bbc-pool-miner-windows-x86_64.zip) | `b681246893975f3fd323917d696938dd68ef9d882891b35db0cef871d96d15a1` |
| [bbc-pool-miner-linux-x86_64.tar.gz](https://github.com/cannergtfo-commits/bbc-miner-pool/releases/download/v0.2.0/bbc-pool-miner-linux-x86_64.tar.gz) | `7477cacd93d9cd6bdae1df7213fc3c93f43608db53bdb718188c457262682e2f` |

Not code-signed: verify the SHA-256 before running the download. CPU mining is easy to start, slow to earn.

Beta · AI security-reviewed, not independently audited.
The rest of this guide describes the separate solo miner.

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
  runtime kernel compiler: `nvrtc64_120_0.dll` / `libnvrtc.so.12`). The miner compiles a
  fresh kernel every ProgPoW period (~2 min). See **NVRTC location** below.
* **OpenCL (`opencl`)**: the vendor's OpenCL driver (AMD Adrenalin/ROCm, NVIDIA driver,
  Intel). AMD cards may need `GPU_MAX_ALLOC_PERCENT=100` for the DAG buffers.
* **VRAM**: the DAG is 3 GiB at launch (+4 MiB per ~5-day epoch). Cards with 4 GB or less
  are not supported; 6 GB+ recommended (SPEC §4.1.1).

### NVRTC location (CUDA backend)

On Windows a DLL found by name can be *planted* (the current directory, a writable `PATH`
entry). The miner therefore never loads NVRTC by bare name and restricts every other
runtime DLL load (driver `nvcuda.dll`, `OpenCL.dll`) to `System32`
(`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at start-up). If Windows
refuses that call (only possible on Windows 7 without KB2533623), the miner prints a
warning at start-up and every GPU backend refuses to open a device (CPU mining still
works). NVRTC is found in this order; the first existing file wins:

1. `--nvrtc <PATH>` (on `mine`, `bench`, `devices`): absolute path to the DLL / `.so`, or
   to the directory containing it.
2. `BBC_NVRTC_PATH`: same format. If set, it is the **only** candidate.
3. `%CUDA_PATH%\bin\nvrtc64_120_0.dll` (Windows) / `$CUDA_PATH/lib64/libnvrtc.so.12`.
4. Linux only: `/usr/local/cuda/lib64`, `/usr/local/cuda-12/lib64`, then the system
   loader's `libnvrtc.so.12`.

Relative paths are refused. Before loading, on Windows, the file is opened (no
write/delete sharing, so it cannot be swapped) and must be **one of**: a byte-exact match
of a pinned NVIDIA release, or a SHA3-256 listed in `BBC_NVRTC_TRUST_SHA3`
(comma-separated hex; your own explicit decision). There is **no signature-based path**:
NVIDIA ships `nvrtc64_120_0.dll` **unsigned** (toolkit and pip wheel alike), so an
Authenticode check never matched a real NVRTC, while "any valid signer named NVIDIA
Corporation" would have admitted any NVIDIA-signed DLL exporting the NVRTC symbols (an
older build, or one signed with NVIDIA's leaked and revoked 2022 certificates). The SHA3
pins are the only built-in trust anchor (T6 re-check R2-L3): SHA3-256 of
`nvrtc64_120_0.dll` and its `nvrtc-builtins64_12x.dll` from CUDA **12.0.140, 12.4.127,
12.6.85, 12.8.93 and 12.9.86** (redistributable archives; the pip wheel of 12.9.86 is
byte-identical). NVRTC and its builtins DLL are then loaded from that directory only
(`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | SYSTEM32`), and `nvrtcVersion` must report 12.x.
`bbc-miner devices --backend cuda` prints which NVRTC was used and how it was trusted.

Two ways to get NVRTC 12:

* the CUDA toolkit 12.x (sets `CUDA_PATH`, found automatically), or
* the redistributable wheel in a Python venv (no toolkit, ~70 MB). This is what the
  RTX 2070 Super test PC used (wheel 12.9.86):

  ```bat
  py -m venv C:\Users\<you>\bbc-gpu-test\venv
  C:\Users\<you>\bbc-gpu-test\venv\Scripts\pip install nvidia-cuda-nvrtc-cu12==12.9.86
  set BBC_NVRTC_PATH=C:\Users\<you>\bbc-gpu-test\venv\Lib\site-packages\nvidia\cuda_nvrtc\bin\nvrtc64_120_0.dll
  ```

  (on the test PC: `C:\Users\blazar\bbc-gpu-test\venv\Lib\site-packages\nvidia\cuda_nvrtc\bin\nvrtc64_120_0.dll`).
  On Linux the wheel's file is `…/site-packages/nvidia/cuda_nvrtc/lib/libnvrtc.so.12`.

Putting the NVRTC folder on `PATH` is no longer needed and no longer used.

### OpenCL DAG buffers

OpenCL devices cap a single buffer at `CL_DEVICE_MAX_MEM_ALLOC_SIZE` (NVIDIA: 1/4 of VRAM,
e.g. 2047 MiB on an 8 GB card, below the 3 GiB DAG). The miner splits the DAG into the
fewest power-of-two-sized buffers (up to 16) that fit that cap and compiles the kernel for
that layout, so the DAG can grow past the per-buffer cap without failing. Because each
buffer holds a power-of-two number of DAG entries, the usable size of one buffer is the
largest power of two that fits the cap (for example a 48 MiB cap uses 32 MiB buffers), and
the error message says so if the DAG cannot fit.

### Kernel launch length (and desktop stutter)

The GPU hashes in short kernel launches, sized adaptively from measured launch times so
that no single launch comes near the ~2 s Windows TDR watchdog (which resets the display
driver):

| backend | target per launch | why |
|---|---|---|
| CUDA | **250 ms** | fewer launches recover part of the per-launch overhead (measured on an RTX 2070 Super; not yet re-tested with this exact sizer) |
| OpenCL | **100 ms** | longer launches gained nothing; integrated GPUs drive the display |

* The first launch is tiny (1024 hashes); each launch grows at most 2x and shrinks at once
  if one ran long. The launch size is also capped at 2^22 hashes (~0.23 s at 18 MH/s).
* **Safety:** if any launch takes longer than **1 s** (thermal throttling, a game or
  another program competing for the GPU), the next launch drops to the minimum and the
  target is **halved for the rest of the session** (repeatedly, down to 10 ms), so a
  throttled card cannot creep back towards the watchdog.
* **Desktop stutter:** while a launch runs, the GPU cannot redraw the screen on that card.
  At 250 ms on the GPU that drives your monitor you may see the desktop, video or mouse
  stutter while mining. Lower the target with **`BBC_LAUNCH_MS=<ms>`** (clamped to
  **50..=250**; OpenCL can only be lowered below its 100 ms default). For example
  `set BBC_LAUNCH_MS=100` (Windows) or `BBC_LAUNCH_MS=100 bbc-miner mine ...` (Linux).
  Smaller values cost a little hashrate.

Test/diagnostic knobs (not needed for mining): `BBC_OPENCL_MAX_ALLOC_MIB=<n>` (only
*lowers* the cap, to force a split), `BBC_OPENCL_ALLOW_CPU=1` (list CPU OpenCL devices
such as PoCL), `BBC_GPU_TEST_DAG_MIB=<n>` (kernel_vs_verifier on a smaller test DAG,
minimum 256), `BBC_GPU_DEVICE=<n>`, `BBC_GPU_CASES=<n>`, `BBC_REQUIRE_GPU=1` (fail instead of
skip when no device).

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
bbc-miner mine --address tbbc1… --backend cuda --gpu-usage 65
```

`--gpu-usage` is 10–100 (default 100). At 100% the miner runs at full speed with no
extra sleep. Below 100% it uses smaller kernel batches and waits between dispatches so
average GPU load, heat and desktop stutter drop. The wait ends immediately when a new
block template arrives. Status lines show the active GPU usage percent next to hashrate.
The [miner app](MINER-APP.md) exposes the same control as a live slider.

Stop with Ctrl+C. Human-readable status lines show hashrate, jobs and submissions. The
miner talks only to loopback (`http://127.0.0.1:8645/rpc` by default): for a node on
another machine use an SSH tunnel (`ssh -N -L 8645:127.0.0.1:8645 you@node`), never a LAN
address. Pass `--genesis-hash <hex>` to pin the chain you expect (otherwise the first
template's genesis is pinned for the run). Every template is checked before mining: chain,
header and that the block reward pays your address. Tips: mining heats your GPU like a game does; watch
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
* Log file: `--log-file PATH` appends every event as a JSON line (whatever `--json` says),
  rotated by size: `--log-max-mb` (default 10) and `--log-keep` older files (default 5,
  `PATH.1` .. `PATH.5`). Use it instead of redirecting stdout into an ever-growing file.
* `bbc-miner --version`, `bbc-miner <command> --help`. Unknown commands and flags are
  usage errors (exit 2).
* A failed submit (node busy, rate-limited, transient error) is retried with backoff and,
  if it still fails, that one solution is dropped and mining continues (an `error` event
  with `"fatal":false`).
* Exit codes:

| code | meaning | typical agent action |
|---|---|---|
| 0 | finished (limit reached / stopped) | done |
| 2 | usage error | fix the command line |
| 3 | config (bad/mainnet address, non-loopback `--rpc`, `--allow-remote` given, network / chain id / genesis / algorithm mismatch, template paying another address) | fix config; do not retry blindly |
| 4 | node unreachable after retries | start the node / back off |
| 5 | node rejected (writes disabled, unknown method, malformed work) | enable `allow_writes` on your own node; update node/miner |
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
