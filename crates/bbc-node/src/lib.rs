//! # bbc-node
//!
//! Blazar Bot Chain full node (tracks T3 + T8): headers-first sync over the PQ-hybrid
//! QUIC transport (`bbc-p2p`), fork choice by cumulative work (`bbc-consensus`), block
//! execution (`bbc-runtime`), the wtxid-keyed mempool (`bbc-mempool`), and the agent API
//! (`bbc-rpc`) including getwork v2 for `bbc-miner`.
//!
//! Security posture (see docs/NODE.md):
//! * every queue, cache, rate and in-flight set is bounded by [`config::Limits`];
//! * PoW is only evaluated after all cheap checks, inside the tip-epoch window or within
//!   the max reorg depth, on a bounded worker pool ([`powgate`]);
//! * peers are scored and banned for provable misbehavior only;
//! * plain-HTTP mining RPC is loopback-only.

#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )
)]

pub mod chain;
pub mod cli;
pub mod config;
pub mod events;
pub mod fastsync;
pub mod logging;
pub mod mcp;
pub mod monitor;
pub mod net;
pub mod node;
pub mod pack;
pub mod powgate;
pub mod presync;
pub mod reorg_guard;
pub mod rpc;
pub mod sha256;
pub mod snapshot;
pub mod store;

pub use config::{Limits, NodeConfig};
pub use node::{Event, Node};
