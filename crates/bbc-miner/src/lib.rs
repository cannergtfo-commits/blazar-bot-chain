//! # bbc-miner
//!
//! Blazar Bot Chain miner library and CLI (track T6).
//!
//! * [`cpu`]: multithreaded CPU reference miner over any [`bbc_pow::PowAlgorithm`]
//!   (ProgPoW 0.9.4 light evaluation on testnet, dev SHA3 on regtest). No `unsafe`.
//! * [`rpc`]: minimal JSON-RPC client for the node's `bbc_getWork` / `bbc_submitWork`
//!   (spec: docs/MINING-RPC.md). Plain HTTP to your own node; refuses public hosts unless
//!   asked.
//! * [`telemetry`]: JSON-lines events for agents (schema `telemetry.schema.json`).
//! * [`job`]: work templates and solutions.
//!
//! The miner needs only a **payout address**. It has no code path that reads, derives or
//! stores a private key, and links `bbc-crypto` without its signing or key-storage
//! features. Every solution is re-verified with `bbc-pow` before it is submitted.

pub mod cli;
pub mod cpu;
pub mod error;
pub mod job;
pub mod rpc;
pub mod telemetry;
pub mod usage;

pub use error::MinerError;
pub use job::{Job, Solution};
