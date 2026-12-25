# BBC Miner app

> **Read this first.** The app mines **testnet** (coins have no value and may be reset),
> a private **regtest** chain, or the **beta mainnet** in a launch build (a build that pins
> the mainnet genesis; in other builds the Mainnet button is locked). Nothing here
> estimates or promises earnings: the numbers shown are statistics for a solo miner at
> the current difficulty. New users: [QUICKSTART.md](QUICKSTART.md).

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

The address the program prints looks like `http://127.0.0.1:41873/#n=<nonce>`. The nonce
is single-use and valid for about a minute: the page exchanges it for a session key that
never appears on the command line or in the console. Anyone who does not open that
address in time cannot use the app; start the program again to get a fresh one.

## Using it

1. **Network.** Mainnet (launch builds only; otherwise shown with a lock), Testnet or Regtest.
2. **Wallet.**
   * *Create a new wallet:* choose a password (12+ characters; common or repeated
     passwords are refused). The key is generated on this PC in a short-lived helper
     process and saved to an encrypted file (Argon2id + XChaCha20-Poly1305, the SDK's
     keystore). Confirm the password, tick that you will save the file, then after
     creation confirm that you have actually saved a copy. The page shows the address
     and where the file is. It never shows the key.
     **Back the file up and remember the password: there is no recovery.**
   * *Use an address I already have:* paste a `bbc1…` (mainnet), `tbbc1…` (testnet) or
     `rbbc1…` (regtest) address. The app then holds **no key** (receive-only); whoever has the key controls
     the coins.
   * A `bbc1…` mainnet address is refused by builds that do not pin the mainnet genesis.
3. **Node.** *Local node* (`http://127.0.0.1:8645/rpc`) or a *Node URL*. The URL must be a
   loopback IP literal or `localhost` (host names that need DNS are refused; use a
   tunnel for remote nodes).
4. **Hardware.** *CPU* with a thread count, or a *GPU* (one card at a time; the GPU tabs
   appear only in builds that include them, see below). GPU mining also has a **GPU
   usage** slider (10–100%, default 100%) with **Light 30%**, **Balanced 65%** and
   **Full 100%** presets. The slider and **Pause / Resume** apply immediately, including
   while mining. CPU mining keeps the existing thread-count slider.
5. **Start mining.** The page shows:
   * **Hashrate** (smoothed over the last few reports) and a live graph;
   * **GPU usage** percent next to the hashrate while a GPU backend is selected;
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

Most settings can only be changed while mining is stopped. GPU usage and Pause / Resume
can be changed while mining; they take effect without a restart.

## If something is wrong

| You see | Meaning |
|---|---|
| "Cannot reach the node" | Start your node, check the URL. The miner keeps retrying by itself. |
| "The node refused the work" | Enable `rpc_allow_writes = true` on your own node; make sure node and app versions match. |
| "The node is on regtest but you selected testnet" | Pick the network your node runs. |
| `unavailable` in the log on regtest | The node refuses templates while its chain time is ahead of the clock (regtest blocks come in milliseconds). It clears by itself. |
| "That GPU backend is not available" | This build has no GPU support, or the driver is missing. Use the GPU build or the CPU. |
| Desktop stutters while GPU mining | Lower **GPU usage**, or see MINING.md, "Kernel launch length": set `BBC_LAUNCH_MS=100` before starting the app. |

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
  a one-time launch nonce (128 bits, ~60 s, single use, in the URL fragment) exchanged
  for a 256-bit session key in a header (constant-time check; the session key is never
  printed or put on a command line). The nonce itself is in the URL the program prints
  and on the `xdg-open` / `rundll32` command line until the page redeems it (usually
  well under a second, at most 60 s). On a shared host, another local user who can
  read that command line *before* redeem could steal the session. After redeem or
  expiry those copies are useless, and a nonce is never reminted without restarting the
  app. POSTs also need
  `Content-Type: application/json` (so browsers must preflight, which is never granted), a
  matching `Origin` and `Sec-Fetch-Site: same-origin` when sent. A strict
  Content-Security-Policy blocks inline script and every remote resource. Connections
  use a 10 second header-read timeout, a 10 second body-read timeout, a 16 KiB
  HTTP/1 header buffer, and a cap of 32 concurrent connections. A slow local
  client cannot hold the header parser or a request body open indefinitely, and
  extra connections are closed. There is no graceful-shutdown hook: quitting the
  process is the normal exit, and the miner child then sees its stdin close.
* **No wallet or signing API in the page.** The API can create a wallet (the key goes into the
  encrypted file and is not returned) and choose an address. There is no endpoint that
  exports a key, signs, spends or reads files. The password is sent only in the create
  request, then piped to a short-lived helper on stdin and dropped; it is not stored or
  logged. After create (success or refused) the Linux build also walks anonymous
  process memory and overwrites leftover HTTP copies of the password. That wipe is
  best-effort: Linux only, anonymous maps only, and skipped if `/proc/self/mem` cannot
  be opened. Every mode of the Linux build (UI, wallet helper, miner child) starts by
  setting the core-dump limit to 0 (soft and hard; pre-beta, HoS MU2-d), so a crash
  writes no core file. `PR_SET_DUMPABLE` stays on on purpose: clearing it makes
  `/proc/self/mem` root-owned and would disable the wipe. The wipe is installed from the raw
  request body before JSON parsing, so a truncated body or an unknown field is
  scrubbed too. Windows relies on `Zeroizing` (explicit zero on drop) alone.
  Release builds set `panic = "abort"`, which does not run `Drop`; a panic during
  wallet create would skip that wipe. Clippy denies `panic!`, and this path has no
  obvious panic. Brief copies can still exist until the request finishes (and
  possibly in a crash dump), so treat the password as sensitive while the program is
  running.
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
  On Windows, if you pass `--data-dir` outside `%APPDATA%` / `%USERPROFILE%`, the app
  warns you: that folder may be readable by other accounts unless you tighten the ACL
  (for example `icacls <dir> /inheritance:r /grant:r %USERNAME%:(OI)(CI)F`).
  The keystore format is documented in `crates/bbc-crypto/src/keystore.rs`.

## Sending (`bbc-miner-ui send`)

`bbc-miner-ui send --network NAME --to ADDRESS --amount BBC [--fee BBC] [--from ADDRESS]
[--node-url URL] [--dry-run] [--yes] [--password-stdin]` is a separate short-lived
command of the same program (it does not start the web page). It is the only place the
app signs.

* **Key and password.** The key is read from the same keystore file as above, decrypted
  in memory for the command only (zeroizing buffers; the core-dump limit is 0 on Linux),
  and never printed or logged. The password is typed with echo off (Linux terminal) or
  read from the first line of a pipe with `--password-stdin` (the only way on Windows,
  where hiding console input needs `unsafe`, which this workspace forbids). It is never
  taken from arguments or the environment. If Ctrl-C ends the command while you type,
  run `reset` or `stty sane` if the terminal stays silent.
* **What is signed.** A plain `Transfer` built by `bbc-sdk` (hedged ML-DSA-65 signature,
  public key in the witness on the account's first spend only); the format is the chain's,
  unchanged. The signature is verified locally against the key before anything is sent.
* **Checks before sending.** The node's network, chain id and genesis must match (on
  mainnet, the pinned genesis); the address must be valid for the network; `amount +
  maximum fee` must be spendable (immature coinbase cannot pay); the node must simulate
  the signed transaction as a success (`bbc_simulate`). Then the summary (network, from,
  to, amount, fee expected and maximum, total, nonce) is shown, and the user types `yes`
  (on mainnet also `mainnet`; with `--yes` on mainnet, `--confirm-network mainnet` is
  required). End of input is a no. `--dry-run` stops after the summary.
* **Node.** Same rule as mining: a loopback address (plain HTTP). The node needs
  `rpc_allow_writes = true`; without it the command says so and sends nothing.
* **Mainnet** is available only when the build pins the mainnet genesis
  (`mainnet_launched()`), like everything else in the app.
* **Exit codes:** 0 sent (or dry run done), 1 error (nothing sent), 3 not confirmed.
* A second send while the first is still waiting for a block is refused with a plain
  message (the node simulates against the latest block); try again after the next block.

## Limits of this first version

* One GPU at a time. To use two cards, run two copies with different `--data-dir` and
  `--port`, each pointed at its own device, or use the command-line miner.
* No built-in node: start the node yourself.
* The exe is not code-signed.
* No spend screen: sending is the command `bbc-miner-ui send` (see below and
  [QUICKSTART.md](QUICKSTART.md) section 6). The wallet file also works with the SDK
  keystore API.
