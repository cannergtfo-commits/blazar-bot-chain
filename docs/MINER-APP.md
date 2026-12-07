# BBC Miner app (testnet / regtest only)

> **Read this first.** Blazar Bot Chain has **no mainnet and no token launch**. The app
> mines **testnet** (coins have no value and may be reset) or a private **regtest** chain.
> The Mainnet button is locked until a mainnet genesis exists. Nothing here estimates or
> promises earnings: the numbers shown are statistics for a solo miner at the current
> difficulty.

`bbc-miner-ui` is one small program with a window in your browser: pick a wallet, pick a
node, press **Start mining**. It runs the same miner as the command line
([MINING.md](MINING.md)); it adds no mining code of its own.

![First start](img/miner-app-first-run.png)

![Mining](img/miner-app-mining.png)

## What you need

1. **A BBC node on this PC with mining enabled** (`rpc_allow_writes = true`, see
   [NODE.md](NODE.md)). Mining works only against a node on the same machine, because
   getwork is plain HTTP and the node serves it to loopback only (MINING-RPC.md). For a
   node on another machine, tunnel it first:
   `ssh -N -L 8645:127.0.0.1:8645 you@node-host`, then use the default local node.
2. For GPU mining: an NVIDIA card with CUDA 12 / NVRTC 12, or an AMD / Intel / NVIDIA card
   with an OpenCL driver, and **6 GB or more of video memory** (MINING.md, section 2). The
   CPU works everywhere but is slow on testnet.

## Run it

**Windows:** double-click `bbc-miner-ui.exe`. A black window opens (leave it open; closing
it stops mining) and your browser opens the app. Windows may warn that the program is
from an unknown publisher: the exe is not code-signed yet. Only run builds you made
yourself or got from the project repository.

**Linux:** `./bbc-miner-ui` (add `--no-browser` on a machine without a desktop and open
the printed address yourself).

Options: `--port N`, `--data-dir PATH`, `--no-browser`, `--help`.

The address the program prints looks like `http://127.0.0.1:41873/#<long key>`. The key
changes every launch. Anyone who does not have that exact address cannot use the app.

## Using it

1. **Network.** Testnet or Regtest. Mainnet is shown with a lock.
2. **Wallet.**
   * *Create a new wallet:* choose a password (10+ characters). The key is generated on
     this PC and saved to an encrypted file (Argon2id + XChaCha20-Poly1305, the SDK's
     keystore). The page shows the address and where the file is. It never shows the key.
     **Back the file up and remember the password: there is no recovery.**
   * *Use an address I already have:* paste a `tbbc1…` (testnet) or `rbbc1…` (regtest)
     address. The app then holds **no key** (receive-only); whoever has the key controls
     the coins.
   * A `bbc1…` mainnet address is refused until mainnet exists.
3. **Node.** *Local node* (`http://127.0.0.1:8645/rpc`) or a *Node URL*. The URL must be a
   loopback address (the miner refuses anything else; use a tunnel for remote nodes).
4. **Hardware.** *CPU* with a thread count, or a *GPU* (one card at a time; the GPU tabs
   appear only in builds that include them, see below).
5. **Start mining.** The page shows:
   * **Hashrate** (smoothed over the last few reports) and a live graph;
   * **Blocks accepted** and **Rejected** (*stale* = another block arrived first, *invalid*
     = the node refused it, which should never happen and is worth reporting);
   * **Chain height** and **Difficulty** (expected hashes per block);
   * **Estimate (solo)**: expected time per block and BBC per day from your hashrate, the
     difficulty and the block subsidy. Fees are not included. It is a statistic, not a
     promise;
   * **Balance** of the payout address, split into **Mature** (spendable) and
     **Immature**. Mined coins are locked for the coinbase maturity (**120 blocks** on
     testnet and mainnet, 10 on regtest) before they can be spent;
   * a **Log** of what the miner is doing (node errors, found blocks, retries).

Settings can only be changed while mining is stopped.

## If something is wrong

| You see | Meaning |
|---|---|
| "Cannot reach the node" | Start your node, check the URL. The miner keeps retrying by itself. |
| "The node refused the work" | Enable `rpc_allow_writes = true` on your own node; make sure node and app versions match. |
| "The node is on regtest but you selected testnet" | Pick the network your node runs. |
| `unavailable` in the log on regtest | The node refuses templates while its chain time is ahead of the clock (regtest blocks come in milliseconds). It clears by itself. |
| "That GPU backend is not available" | This build has no GPU support, or the driver is missing. Use the GPU build or the CPU. |
| Desktop stutters while GPU mining | See MINING.md, "Kernel launch length": set `BBC_LAUNCH_MS=100` before starting the app. |

## Building

Rust 1.100 (rustup). From the repository root:

```sh
# CPU only
cargo build --release -p bbc-miner-ui
# Windows or Linux with GPU support compiled in (drivers are loaded at run time)
cargo build --release -p bbc-miner-ui --features cuda,opencl
```

The program is `target/release/bbc-miner-ui` (`bbc-miner-ui.exe` on Windows). It is a
single file: the page, the miner and the wallet code are inside it. **Windows .exe:** build
it on Windows with the MSVC toolchain (Visual Studio Build Tools, then the command above in
a normal terminal). From Linux you can cross-build a test copy with
`rustup target add x86_64-pc-windows-gnu`, the `mingw-w64` package, and
`CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc cargo build --release --target x86_64-pc-windows-gnu -p bbc-miner-ui --features cuda,opencl`.
Release builds should come from the MSVC toolchain, like the GPU test results in MINING.md.

`scripts/ci.sh` lints the Windows build (`clippy` for `x86_64-pc-windows-msvc`, with the GPU
features) next to the GPU crates.

## What the app protects (and what it does not)

* **Only this PC can reach it.** The server listens on `127.0.0.1` only.
* **Other web pages cannot drive it.** Every request needs the exact `Host`
  (`127.0.0.1:<port>` or `localhost:<port>`; blocks DNS rebinding) and every API call needs
  the random per-launch key in a header (256 bits, constant-time check, delivered in the
  URL fragment so the browser never sends it to a server or in `Referer`). POSTs also need
  `Content-Type: application/json` (so browsers must preflight, which is never granted), a
  matching `Origin` and `Sec-Fetch-Site: same-origin` when sent. A strict
  Content-Security-Policy blocks inline script and every remote resource.
* **No wallet or signing API.** The API can create a wallet (the key goes into the
  encrypted file and is not returned) and choose an address. There is no endpoint that
  exports a key, signs, spends or reads files. The password is only in the request that
  creates the wallet; it is never stored, logged or passed to another process.
* **The miner never gets a key.** It runs as a child process of the same program with the
  public address only. If the app is closed or crashes, the child notices (its stdin
  closes) and exits.
* **No telemetry, no remote calls.** The only network traffic is to the node you chose
  (loopback), plus the browser talking to the program on 127.0.0.1.
* **Not protected:** malware already running as you (it can read the key file, which is
  protected only by your password and your OS account), someone with your key file *and*
  password, or a weak password. Testnet coins have no value, but build the habit.
* **Wallet files** live in `%APPDATA%\bbc-miner\wallets` (Windows) or
  `~/.local/share/bbc-miner/wallets` (Linux), created with owner-only permissions on Linux.
  The keystore format is documented in `crates/bbc-crypto/src/keystore.rs`.

## Limits of this first version

* One GPU at a time. To use two cards, run two copies with different `--data-dir` and
  `--port`, each pointed at its own device, or use the command-line miner.
* No built-in node: start the node yourself.
* The exe is not code-signed.
* The wallet file can be used with the SDK keystore API; there is no spend screen yet.
