# Building a release (reproducible)

Anyone can rebuild the published binaries from the tagged commit and compare hashes with
the release's `SHA256SUMS`.

## Toolchain

* Rust **1.100.1** (pinned in `rust-toolchain.toml`; rustup installs it automatically).
  Targets: `rustup target add x86_64-unknown-linux-musl` (Linux),
  `x86_64-pc-windows-msvc` is the default host on Windows.
* Linux: **zig** as the C compiler and linker (static musl, and glibc 2.28 for the GPU
  build). `zig` on `PATH`, or `pip install ziglang` and
  `export BBC_ZIG="python3 -m ziglang"`. The beta.1 builds used zig 0.17.0 (pip
  `ziglang`). A different zig version can change the bytes of the C parts.
* Windows: Visual Studio Build Tools (MSVC linker), git, and what `aws-lc-sys` needs
  (CMake + NASM). The MSVC version is recorded in `BUILDINFO-windows.txt`.

## Linux

```sh
git checkout <release commit>
scripts/release.sh --out /path/to/release/<version>
```

Builds from `git archive HEAD` at a fixed path (`$BBC_RELEASE_WORK`, default
`/var/tmp/bbc-release-work`), with remapped paths, `SOURCE_DATE_EPOCH` = commit time,
stripped symbols and `--locked`. It refuses a dirty tree. Output:

| Path | Contents |
|---|---|
| `linux-x86_64-musl/` | `bbc-node`, `bbc-miner`, `bbc-miner-ui`: static, any x86_64 Linux, CPU mining |
| `linux-x86_64-gnu/` | `bbc-miner`, `bbc-miner-ui` with CUDA + OpenCL (glibc 2.28+; static musl cannot load GPU drivers) |
| `BUILDINFO-linux.txt` | commit, rustc, zig, flags |
| `SHA256SUMS` | every file in the folder |

Check reproducibility: build twice with different work dirs and compare:

```sh
scripts/release.sh --work /tmp/rel-a --out /tmp/out-a
scripts/release.sh --work /tmp/rel-b --out /tmp/out-b
diff /tmp/out-a/SHA256SUMS /tmp/out-b/SHA256SUMS && echo reproducible
```

## Windows

In a checkout at the same commit (`git -c core.autocrlf=false` is used for the export,
so line-ending settings do not matter):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\release.ps1 -Out C:\path\to\release\<version>
```

Output: `windows-x86_64\{bbc-node,bbc-miner,bbc-miner-ui}.exe` (miner and app with CUDA +
OpenCL + CPU), `BUILDINFO-windows.txt`, `SHA256SUMS-windows.txt`. The PE timestamp is
removed (`/Brepro`). The `.exe` files are **not code-signed**, so SmartScreen warns.

Copy `windows-x86_64\` and the two Windows text files into the Linux release folder,
then refresh the combined list:

```sh
scripts/release.sh --sums-only --out /path/to/release/<version>
```

## Launch day (beta mainnet)

The genesis time is already pinned (`MAINNET_GENESIS_TIMESTAMP`, 2026-12-13T21:00:00Z).
The headline is pinned on the day:

```sh
scripts/pin-genesis.sh "<headline, 1-128 printable ASCII characters>" --out /path/to/release/<version>
```

It writes `MAINNET_GENESIS_MESSAGE`, runs the genesis and mainnet-gate tests, commits that
one file locally, prints the mainnet genesis (`genesis_id`, `mix_hash` = the headline
commitment), and runs `scripts/release.sh`. Then build Windows at the new commit
(`scripts/release.ps1`), merge the folders, and `--sums-only`. Publish the genesis id
next to `SHA256SUMS`. Anyone can check the headline: `bbc-node --print-genesis --network
mainnet` prints it with its commitment.
