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

Builds from `git archive HEAD` in a private work directory (`mktemp -d`, removed at the
end; or `--work DIR`, which must be yours, not a symlink; it needs about 750 MB, so point
it at a disk with room), with remapped paths, `SOURCE_DATE_EPOCH` = commit time, stripped
symbols and `--locked`. The build runs under `env -i` with an allow-list (PATH, HOME,
CARGO_HOME, RUSTUP_HOME, SOURCE_DATE_EPOCH, TZ, LC_ALL, `BBC_COMMIT`), so ambient
`RUSTFLAGS`, `RUSTC_WRAPPER` and the like cannot change the bytes; the script refuses a
cargo config with `rustc-wrapper` / `rustflags`. The zig wrapper passes arguments through
`"$@"` (no `eval`). It refuses a dirty tree. `BBC_COMMIT` (the short commit) is what
`--version` prints: `bbc-node 0.1.0-beta.1 (commit abc123def456, mainnet unpinned ...)` for
a pre-pin build, `mainnet pinned, genesis <id>` for a launch build. Output:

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
removed (`/Brepro`) and the build's `C:\Users\...` paths are trimmed from the C objects
(`/d1trimfile`, check with `strings`: no user name should remain). The script stops at the
first error and deletes the old `windows-x86_64\` folder first, so a stale file is never
hashed. A different user name or CARGO_HOME must give the same bytes; try it if you can.
The `.exe` files are **not code-signed**, so SmartScreen warns.

Copy `windows-x86_64\` and the two Windows text files into the Linux release folder,
then refresh the combined list:

```sh
scripts/release.sh --sums-only --out /path/to/release/<version>
```

## Launch day (beta mainnet)

`MAINNET_GENESIS_TIMESTAMP` in the repo is a placeholder (the original 1 PM PST pick, in the
past for a later launch). The timestamp, headline and id are pinned together on the day, in
one commit (add `--timestamp EPOCH`, at most 10 minutes in the past; see pin-genesis.sh):

```sh
scripts/pin-genesis.sh "<headline, 1-128 printable ASCII characters>" --timestamp <unix seconds> --out /path/to/NEW/release/dir
```

The release dir must be new or empty (never reuse the pre-pin folder). The script refuses a
headline that starts with `-` (and `--help` prints usage), a dirty tree, an already pinned
headline (re-pin needs `--force`: that is a different chain), and any change beyond the two
pin statements. It writes `MAINNET_GENESIS_MESSAGE`, prints the mainnet genesis
(`genesis_id`, `mix_hash` = the headline commitment), writes that id as
`MAINNET_GENESIS_ID` (nodes then refuse another mainnet genesis; the miner insists on it),
runs the genesis and mainnet-gate tests (they also check the pinned id equals the real
one), commits that one file locally (two statements: `git show --stat` = 1 file), and runs
`scripts/release.sh`. Then build Windows at the new commit
(`scripts/release.ps1`), merge the folders, and `--sums-only`. Publish the genesis id
next to `SHA256SUMS`. Anyone can check the headline: `bbc-node --print-genesis --network
mainnet` prints it with its commitment.
