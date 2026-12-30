# BBC quick start (beta mainnet)

This guide gets you from download to mining in about 15 minutes. You need a Windows or
Linux PC. A gaming GPU helps but is not required.

The beta mainnet started on **13 December 2026 at 4:00 PM PST** (14 December 2026, 00:00 UTC).
It is a **beta**: the chain's history is kept, but the software is new. Read
[Beta known limits](#beta-known-limits) before you start.

You will run two programs:

* **`bbc-node`**: your own copy of the chain. It talks to other nodes over the internet.
* **`bbc-miner-ui`**: the miner app. It shows a page in your browser, holds your wallet
  file, and mines against your node. (`bbc-miner` is the same miner for the command
  line.)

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
The rest of this guide describes setting up your own node with the solo miner.

## 1. Download and check the files

Each release has a folder per system plus one `SHA256SUMS` file:

| Folder | What is in it | Use it for |
|---|---|---|
| `windows-x86_64/` | `bbc-node.exe`, `bbc-miner.exe`, `bbc-miner-ui.exe` | Windows 10/11, NVIDIA, AMD or Intel GPU, or CPU |
| `linux-x86_64-musl/` | `bbc-node`, `bbc-miner`, `bbc-miner-ui` | any 64-bit Linux; CPU mining only |
| `linux-x86_64-gnu/` | `bbc-miner`, `bbc-miner-ui` | Linux with a GPU (NVIDIA CUDA or OpenCL) |

Check that your files are the real ones before you run them. The fingerprints must
match the lines in `SHA256SUMS` exactly.

**Windows (PowerShell, in the release folder):**

```powershell
Get-FileHash .\windows-x86_64\*.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
```

**Linux (in the release folder):**

```sh
sha256sum -c SHA256SUMS --ignore-missing
chmod +x linux-x86_64-*/bbc-*
```

Only use files from the project's official release page, or build them yourself (see
[RELEASE.md](RELEASE.md); the builds are reproducible, so your hashes should match).

**Windows SmartScreen will warn you.** The `.exe` files are not code-signed yet, so
Windows says "Windows protected your PC" / "unknown publisher". If the hashes match,
click **More info** and then **Run anyway**. Windows Firewall may also ask whether
`bbc-node` may use the network: allow it on **private** networks.

## 2. Run a node

Make a folder, for example `C:\BBC` or `~/bbc`, and put the programs in it. In that
folder, create a text file called `node.toml` with this content:

```toml
network = "mainnet"
data_dir = "data"                 # the chain is stored here (relative to where you start the node)
p2p_bind = "0.0.0.0:18645"        # talk to other nodes (UDP port 18645)
rpc_allow_writes = true           # lets the miner on THIS PC submit blocks (loopback only)
# prune = true                    # optional on a desktop node: keep the newest 10000 bodies
# keep_blocks = 10000             # seed / backup nodes must leave prune off (full archive)

[log]
file = "node.log"                 # inside data_dir; rotated at 10 MB, 5 old files kept
```

The node already knows the built-in mainnet seeds (`64.23.185.55:18645`,
`146.190.24.206:18645` and `192.241.250.20:18645`), so you do not need to list any peers.
To add a friend's node, add `connect = ["their.ip.address:18645"]`.

Start it from a terminal in that folder:

```text
Windows:  .\bbc-node.exe --config node.toml
Linux:    ./bbc-node --config node.toml
```

It prints one line with `"network":"mainnet"` and your node id, then keeps running.
**Leave this window open.** Closing it stops the node. Mistyped options are refused
with an error (run `bbc-node --help` to see them all).

Check it is in sync (in a second terminal):

```powershell
# Windows PowerShell
Invoke-RestMethod -Uri http://127.0.0.1:8645/rpc -Method Post -ContentType 'application/json' -Body '{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":[]}' | Select-Object -ExpandProperty result
```

```sh
# Linux
curl -s -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"bbc_chainInfo","params":[]}' http://127.0.0.1:8645/rpc
```

`best_height` should climb to the same height other people report, and `genesis_id`
must equal the genesis id published with the release.

## 3. Mine

### The easy way: the miner app

Start `bbc-miner-ui.exe` (Windows) or `./bbc-miner-ui` (Linux). A small console window
opens (leave it open) and your browser shows the app. Then:

1. **Network:** Mainnet.
2. **Wallet:** *Create a new wallet* (see section 4), or paste a `bbc1…` address you
   already have.
3. **Node:** *Local node*.
4. **Hardware:** CPU, or your GPU:
   * **NVIDIA:** the *CUDA* tab. You need a recent NVIDIA driver and the CUDA 12
     **NVRTC** library (`nvrtc64_120_0.dll` on Windows, `libnvrtc.so.12` on Linux). See
     "NVRTC location" in [MINING.md](MINING.md). The *OpenCL* tab also works on NVIDIA.
   * **AMD or Intel:** the *OpenCL* tab, with the normal graphics driver installed.
   * The GPU needs **6 GB or more of video memory**.
5. Press **Start mining**.

The app shows your hashrate, found blocks and your balance. Mining heats your GPU like
a game does. Watch temperatures, and only mine on hardware and power you own or pay for.

### The command line

Same miner, for scripts and headless PCs:

```sh
bbc-miner selftest                                  # checks the miner works on this PC
bbc-miner devices --backend cuda                    # or --backend opencl
bbc-miner mine --address bbc1… --backend cuda       # or opencl, or cpu
bbc-miner mine --address bbc1… --backend cuda --gpu-usage 65   # leave GPU headroom for the desktop
bbc-miner mine --address bbc1… --backend opencl --log-file miner.jsonl   # with a rotated log
```

Stop with Ctrl+C. Only an **address** goes to the miner, never a key. More in
[MINING.md](MINING.md).

### When are mined coins spendable?

A mined block's reward is locked for **120 blocks** (coinbase maturity). At the 30 s
target that is about an hour, longer while few people mine. The app shows it as
**Immature** first, then **Mature** (spendable).

## 4. Your wallet: create it and back it up

In the miner app choose **Create a new wallet** and pick a strong password (12+
characters; common passwords are refused). The app makes a key on your PC and saves it
in an encrypted file. It shows your `bbc1…` address and where the file is:

* Windows: `%APPDATA%\bbc-miner\wallets\`
* Linux: `~/.local/share/bbc-miner/wallets/`

**Back it up now.** Copy that file to a USB stick or another safe place, and remember
or write down the password. **There is no recovery**: if you lose the file or the
password, nobody can get the coins back. Anyone who has both the file and the password
can take the coins. Never send either to anyone, including people who say they are
from the project.

## 5. Check your balance

* In the miner app: **Balance**, split into Mature and Immature.
* From the node (replace the address):

```sh
curl -s -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"bbc_getBalance","params":{"address":"bbc1…"}}' http://127.0.0.1:8645/rpc
```

`spendable_bbc` is what you can send now. `locked_base_units` is still maturing.

## 6. Send coins

**The miner app's web page has no Send screen; sending is a command** in the same
program, `bbc-miner-ui send`. It uses your wallet file, asks for your password, shows you
the network, recipient, amount, fee and total, and sends only after you type `yes`.

1. Your node must be on this computer and have `rpc_allow_writes = true` in its settings
   (see [NODE.md](NODE.md)). You can keep mining while you send.
2. Wait until the coins you want to send are **Mature** (see section 5).
3. Check first with `--dry-run` (it signs and asks the node to simulate, but sends nothing):

```sh
bbc-miner-ui send --network testnet --to tbbc1… --amount 1.5 --dry-run
```

4. Send for real: run the same command without `--dry-run`, type the wallet password
   (typing is hidden), read the summary, type `yes`. On mainnet you must also type
   `mainnet`. The command prints the transaction id; it is final after the number of
   confirmations your node recommends (`bbc_chainInfo`, `finality`).

`--fee BBC` sets the most the network fee may be (you pay the actual fee, normally less);
without it the node's suggestion is used. If you have more than one wallet, add
`--from ADDRESS`. A first send from a wallet is a little dearer: it stores your public key
on the chain. `bbc-miner-ui send --help` lists every option.

**Windows:** the Windows console cannot hide typing in this build, so the password is
piped in with `--password-stdin` (it is never taken from arguments or the environment).
In PowerShell, run the dry run first (the pipe feeds only the password, so the command
cannot ask `yes` itself), then repeat with `--yes`:

```powershell
$p = Read-Host "Wallet password" -AsSecureString
$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p)
[Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) | .\bbc-miner-ui.exe send --network testnet --to tbbc1... --amount 1.5 --password-stdin --dry-run
# if the summary is right, run it again with --yes instead of --dry-run
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)
```

Never give your wallet file or password to a website or a person who offers to "send for
you". Every transaction pays a base fee (half goes to miners, half to the holder vault)
plus a small tip to the block's miner.

## Beta known limits

The beta is safe to run, but two weaknesses are known and accepted for now:

* **Fake peers can slow down new blocks a little.** If many fake nodes connect to you
  and never send data, your node waits for them before asking someone else. Blocks then
  reach you a few seconds late (about 3-13 s, up to about half a minute with dozens of
  fake peers). Your node does not stop or split from the chain. It catches up by itself
  and drops peers that never deliver.
* **A very slow, single connection wastes some bandwidth.** If your node has only one
  peer and that link is slower than about 1.6 MB/s, it may download the same block data
  up to about 3 times while syncing full blocks. Sync still finishes. More peers or a
  faster link avoid it.

Also: the node keeps the whole chain (no pruning yet), the software has not had an
outside security audit, and the beta may get required updates. Watch the release page.

## If something goes wrong

| You see | What to do |
|---|---|
| `error: unknown option ...` | A typo on the command line. Run `bbc-node --help`. |
| `mainnet is not launched in this build` | You have a pre-launch build. Download the launch release. |
| Node never gets peers | Check that UDP port 18645 is allowed out (and in, if you want inbound peers) in your firewall/router. Add a known node with `connect = [...]`. |
| App: "Cannot reach the node" | Start `bbc-node` first, with `rpc_allow_writes = true`. |
| App: "The node is on testnet but you selected mainnet" | Your `node.toml` says another network. Fix `network = "mainnet"` and restart. |
| GPU tab missing or "backend not available" | Install the GPU driver (and NVRTC for CUDA). Or use OpenCL or the CPU. |
| Desktop stutters while GPU mining | Lower GPU usage in the miner app (or pass `--gpu-usage 65`), or set `BBC_LAUNCH_MS=100` before starting the miner (MINING.md). |
| Logs | `data\node.log` (and `node.log.1` ... for older ones). |
