//! # bbc-miner-ui
//!
//! The Blazar Bot Chain miner app (docs/MINER-APP.md). One small binary:
//!
//! * [`server`]: a loopback-only HTTP server (127.0.0.1, one-time launch nonce exchanged
//!   for a per-launch session token, Host and Origin checks) that serves one embedded
//!   page and a small JSON API. No telemetry; the only network traffic is to the node the
//!   user picked (a loopback address).
//! * [`miner`]: runs the existing `bbc-miner` code as a child process of this same binary
//!   (`bbc-miner-ui __miner mine ...`), reads its `--json` telemetry, and kills it on stop.
//!   The mining, GPU and consensus-check code is `bbc-miner`'s; nothing is duplicated.
//! * [`wallet`]: creates a key pair with the SDK and writes an Argon2id + XChaCha20-Poly1305
//!   keystore to the data directory. The key never leaves that file: no endpoint returns
//!   it, and the miner only ever receives the public address. Creation runs in a
//!   short-lived `__wallet` helper so the password and seed do not stay in the UI process.
//! * [`settings`], [`stats`], [`chain`]: validated settings, telemetry parsing and node
//!   queries (balance, immature coinbase, height, difficulty, estimates).

pub mod chain;
pub mod miner;
pub mod server;
pub mod settings;
pub mod stats;
pub mod wallet;

/// Version shown in the UI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Entry of the `__wallet` helper (see [`wallet::run_helper`]). Kept out of `main`
/// so the `__miner` path never names the wallet module.
pub fn run_wallet_helper(args: &[String]) -> i32 {
    wallet::run_helper(args)
}
