//! Security review of e2e-suite @ 5e650aa (coinbase maturity BUG-1, reorg re-validation,
//! BUG-2/3/5/7 node fixes). Defense-in-depth checks only, no exploit payloads.
//! `finding_*` tests PASS while the documented gap exists; flip them when it is fixed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_adversarial::*;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR;
use bbc_consensus::emission::block_reward;
use bbc_consensus::miner_pool_address;
use bbc_consensus::vault::MIN_STAKE;
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{
    BlockEnv, BlockError, TxError, TxStatus, apply_block, apply_tx, maturity, modules, next_env,
};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::{Action, Address, Amount, ChainParams, SignedTx};

const SINK: Address = Address([9; 32]);
const FEE_MONEY: u128 = 1_000_000_000_000_000; // 1e15: gas only, below any deposit

struct Chain {
    s: MemoryState,
    p: ChainParams,
}

impl Chain {
    fn new(allocs: &[(Address, u128)]) -> Self {
        let p = params();
        let mut s = MemoryState::default();
        apply_genesis(&mut s, &p, allocs).expect("genesis");
        Chain { s, p }
    }
    fn env(&self) -> BlockEnv {
        let h = maturity::current_height(&self.s);
        next_env(&self.s, &self.p, GENESIS, h * 30, MINER).expect("env")
    }
    fn claim(&self, e: &BlockEnv, tips: u128) -> u128 {
        let pool = load_pool(&self.s).expect("pool");
        block_reward(&self.p, e.height) + pool.next_release(&self.p).expect("release") + tips
    }
    fn tips(&self, e: &BlockEnv, txs: &[SignedTx]) -> u128 {
        let mut probe = self.s.clone();
        txs.iter()
            .filter_map(|t| apply_tx(&mut probe, e, t).ok())
            .map(|r| r.tip)
            .sum()
    }
    /// Block paying the claim split over `outs` (shares of 1/100).
    fn block_split(
        &mut self,
        outs: &[(Address, u128)],
        txs: &[SignedTx],
    ) -> Result<Vec<TxStatus>, BlockError> {
        let e = self.env();
        let c = self.claim(&e, self.tips(&e, txs));
        let cb: Vec<(Address, u128)> = outs.iter().map(|(a, pct)| (*a, c / 100 * pct)).collect();
        let out = apply_block(&mut self.s, &self.p, &e, &cb, txs)?;
        Ok(out.receipts.into_iter().map(|r| r.status).collect())
    }
    fn block(&mut self, to: Address, txs: &[SignedTx]) -> Vec<TxStatus> {
        let e = self.env();
        let c = self.claim(&e, self.tips(&e, txs));
        assert!(c >= COINBASE_DUST_FLOOR);
        apply_block(&mut self.s, &self.p, &e, &[(to, c)], txs)
            .expect("block")
            .receipts
            .into_iter()
            .map(|r| r.status)
            .collect()
    }
    fn probe(&self, t: &SignedTx) -> Result<bbc_runtime::Receipt, TxError> {
        let mut p = self.s.clone();
        apply_tx(&mut p, &self.env(), t)
    }
}

fn ledger_key(a: &Address) -> Vec<u8> {
    let mut k = maturity::LEDGER_PREFIX.to_vec();
    k.extend_from_slice(&a.0);
    k
}

fn due_key(h: u64) -> Vec<u8> {
    let mut k = maturity::DUE_PREFIX.to_vec();
    k.extend_from_slice(&h.to_be_bytes());
    k
}

fn stake(u: &User, nonce: u64) -> SignedTx {
    sign(
        u,
        &body(
            u.addr,
            nonce,
            Action::Native {
                module: modules::VAULT,
                method: bbc_runtime::vault::methods::STAKE,
                args: MIN_STAKE.to_le_bytes().to_vec(),
            },
        ),
        nonce == 0,
    )
}

/// Vault stake of coinbase funds: refused in block h+M-1, accepted in block h+M (the
/// vault's `move_native` uses the same boundary as transfers).
#[test]
fn vault_stake_boundary_is_exact() {
    let m = user(61);
    let mut ch = Chain::new(&[(m.addr, FEE_MONEY), (user(62).addr, 10u128.pow(22))]);
    assert_eq!(ch.p.coinbase_maturity, 10);
    ch.block(m.addr, &[]); // block 1 pays m: unlocks at 11
    assert!(ch.s.account(&m.addr).balance.0 > MIN_STAKE);
    for h in 2..=10u64 {
        let t = stake(&m, 0);
        let r = ch.probe(&t).expect("passes precheck (value 0)");
        assert!(matches!(r.status, TxStatus::Failed(_)), "h={h}: {r:?}");
        assert_eq!(ch.block(MINER, &[]).len(), 0);
    }
    assert_eq!(ch.env().height, 11);
    let r = ch.probe(&stake(&m, 0)).expect("stake");
    assert_eq!(r.status, TxStatus::Success, "stake in block h+M");
}

/// Storage deposits (code + slots) are charged through `deposit::charge`, which checks
/// the lock: a deploy paid with immature coinbase fails, the same deploy at maturity works.
#[test]
fn deploy_deposit_cannot_use_locked_coinbase() {
    let m = user(63);
    let mut ch = Chain::new(&[(m.addr, FEE_MONEY)]);
    ch.block(m.addr, &[]); // block 1 → unlocks at 11
    let code = wat::parse_str(r#"(module (memory (export "memory") 1 1) (func (export "noop")))"#)
        .expect("wat");
    let deploy = |n| {
        let mut b = body(
            m.addr,
            n,
            Action::DeployContract {
                code: code.clone(),
                init_args: vec![],
                salt: [5; 32],
            },
        );
        b.gas_limit = 5_000_000;
        sign(&m, &b, n == 0)
    };
    for h in 2..=10u64 {
        let r = ch.probe(&deploy(0)).expect("included");
        assert!(
            matches!(&r.status, TxStatus::Failed(f) if !format!("{f:?}").contains("invalid module")),
            "h={h}: deposit paid from locked coinbase: {r:?}"
        );
        ch.block(MINER, &[]);
    }
    let r = ch.probe(&deploy(0)).expect("deploy");
    assert_eq!(r.status, TxStatus::Success, "deploy at h+M");
    assert!(
        r.storage_deposit_charged > FEE_MONEY,
        "the deposit really needed the coinbase"
    );
}

/// Two coinbase outputs to the same address in one block: either refused, or recorded
/// as one merged entry (one due-list entry) that unlocks in full at h+M.
#[test]
fn duplicate_outputs_to_one_address_merge() {
    let a = user(64);
    let mut ch = Chain::new(&[(a.addr, FEE_MONEY)]);
    let before = ch.s.account(&a.addr).balance.0;
    match ch.block_split(&[(a.addr, 40), (a.addr, 50)], &[]) {
        Err(e) => {
            // acceptable: duplicates refused by settle_coinbase
            eprintln!("duplicate outputs refused: {e}");
        }
        Ok(_) => {
            let got = ch.s.account(&a.addr).balance.0 - before;
            assert_eq!(
                maturity::locked_at(&ch.s, &a.addr, 2),
                got,
                "both outputs locked"
            );
            let rec =
                ch.s.storage(&miner_pool_address(), &ledger_key(&a.addr))
                    .unwrap();
            assert_eq!(rec.len(), 24, "one merged entry");
            let due = ch.s.storage(&miner_pool_address(), &due_key(11)).unwrap();
            assert_eq!(due, a.addr.0.to_vec(), "address listed once in due[11]");
            assert_eq!(maturity::locked_at(&ch.s, &a.addr, 10), got);
            assert_eq!(
                maturity::locked_at(&ch.s, &a.addr, 11),
                0,
                "unlocks at h+M exactly"
            );
        }
    }
}

/// The ledger lives in miner-pool storage, so it is part of the state root (snapshots,
/// state-root checks and peers all see it), and it is pruned at h+M with its due list.
#[test]
fn ledger_is_committed_and_pruned_on_time() {
    let a = user(65);
    let mut ch = Chain::new(&[(a.addr, FEE_MONEY)]);
    ch.block(a.addr, &[]);
    let pool = miner_pool_address();
    assert!(ch.s.storage(&pool, &ledger_key(&a.addr)).is_some());
    assert!(ch.s.storage(&pool, &due_key(11)).is_some());
    let mut tampered = ch.s.clone();
    tampered.set_storage(pool, ledger_key(&a.addr), None);
    assert_ne!(
        tampered.state_root(),
        ch.s.state_root(),
        "ledger is in the state root"
    );
    // a malformed ledger record fails closed (everything locked)
    let mut bad = ch.s.clone();
    bad.set_storage(pool, ledger_key(&a.addr), Some(vec![1; 23]));
    assert_eq!(maturity::locked_at(&bad, &a.addr, 1_000), u128::MAX);
    for _ in 2..=10 {
        ch.block(MINER, &[]);
    }
    assert!(
        ch.s.storage(&pool, &ledger_key(&a.addr)).is_some(),
        "still locked at 10"
    );
    ch.block(MINER, &[]); // block 11: mature() prunes at the start
    assert!(
        ch.s.storage(&pool, &ledger_key(&a.addr)).is_none(),
        "pruned at 11"
    );
    assert!(
        ch.s.storage(&pool, &due_key(11)).is_none(),
        "due list removed"
    );
}

/// Coinbase in consecutive blocks to one address: each output unlocks on its own height
/// (partial spends release in order; `spendable_from` reports the first sufficient one).
#[test]
fn staggered_outputs_release_in_order() {
    let a = user(66);
    let mut ch = Chain::new(&[(a.addr, FEE_MONEY), (user(67).addr, 10u128.pow(22))]);
    let b0 = ch.s.account(&a.addr).balance.0;
    ch.block(a.addr, &[]); // unlock 11
    let b1 = ch.s.account(&a.addr).balance.0;
    ch.block(a.addr, &[]); // unlock 12
    let b2 = ch.s.account(&a.addr).balance.0;
    let (c1, c2) = (b1 - b0, b2 - b1);
    for _ in 3..=10 {
        ch.block(MINER, &[]);
    }
    // block 11: c1 is free, c2 is not
    let ok = sign(&a, &body(a.addr, 0, transfer(SINK, c1)), true);
    assert_eq!(ch.probe(&ok).expect("c1").status, TxStatus::Success);
    let too_much = sign(&a, &body(a.addr, 0, transfer(SINK, c1 + c2 / 2)), true);
    match ch.probe(&too_much) {
        Err(TxError::ImmatureCoinbase {
            locked,
            spendable_from,
        }) => {
            assert_eq!(locked, c2);
            assert_eq!(spendable_from, 12);
        }
        other => panic!("{other:?}"),
    }
    ch.block(MINER, &[]);
    assert_eq!(
        ch.probe(&too_much).expect("block 12").status,
        TxStatus::Success
    );
}

// ------------------------------------------------------------------------------ node

mod node {
    use super::*;
    use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
    use bbc_node::NodeConfig;
    use bbc_node::node::Node;
    use bbc_types::{Network, TxBody, Witness};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    pub struct NUser {
        kp: MlDsa65Keypair,
        addr: Address,
    }

    pub fn nuser(seed: u8) -> NUser {
        let kp = MlDsa65Keypair::from_seed(&[seed; 32]);
        let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
        NUser { kp, addr }
    }

    fn cfg(seed: u8, dir: Option<&Path>) -> NodeConfig {
        let mut c = NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([seed; 32])), // public test constant
            genesis_alloc: vec![(
                nuser(1).addr.encode(Network::Regtest),
                "1000000000000000000000000".into(),
            )],
            data_dir: dir.map(Path::to_path_buf),
            ..NodeConfig::default()
        };
        c.limits.state_snapshot_interval = 16;
        c.limits.state_snapshots_kept = 2;
        c
    }

    fn signed(n: &Node, from: &NUser, nonce: u64, gas: u64, action: Action) -> SignedTx {
        let (p, g) = {
            let c = n.chain.lock().unwrap();
            (c.params().clone(), c.genesis_id())
        };
        let body = TxBody {
            chain_id: p.chain_id,
            sender: from.addr,
            nonce,
            valid_until: 1_000_000,
            gas_limit: gas,
            max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            // e2e-r3 (E2R-f): max_cost counts the signed deposit cap, so plain transfers
            // sign none (a miner's 2.5 BBC can't cover a 10,000 BBC cap).
            max_storage_deposit: if matches!(action, Action::Transfer { .. }) {
                0
            } else {
                10u128.pow(22)
            },
            action,
        };
        let sig = from
            .kp
            .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
        SignedTx {
            body,
            witness: Witness {
                scheme: 1,
                public_key: (nonce == 0).then(|| from.kp.public_key()),
                signature: sig,
            },
        }
    }

    async fn mine(n: &Node, count: usize, pay: Address) {
        for _ in 0..count {
            n.mine_one(pay).await.expect("mined");
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bbc-sec-mat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// The coinbase lock survives a restart from a persistent state snapshot (the
    /// ledger is restored with the miner-pool storage; nothing re-derives it).
    #[tokio::test]
    async fn lock_survives_snapshot_restart() {
        let dir = test_dir("restart");
        let m = nuser(70);
        let x = Node::new(cfg(90, Some(&dir))).unwrap();
        mine(&x, 10, Address([3; 32])).await;
        x.mine_one(m.addr).await.unwrap(); // block 11 → unlocks at 21
        mine(&x, 7, Address([3; 32])).await; // tip 18 (snapshot at 16 holds the ledger)
        drop(x);
        let x = Node::new(cfg(90, Some(&dir))).unwrap();
        assert_eq!(x.tip().0, 18);
        let spend = signed(&x, &m, 0, 1_000_000, transfer(SINK, 10u128.pow(18)));
        match x.submit_tx(spend.clone(), None) {
            Err(bbc_node::chain::AdmitError::Invalid(TxError::ImmatureCoinbase {
                spendable_from,
                ..
            })) => assert_eq!(spendable_from, 21),
            other => panic!("lock lost on restart: {other:?}"),
        }
        mine(&x, 2, Address([3; 32])).await; // tip 20 → next block 21
        x.submit_tx(spend, None).expect("mature after restart");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F1 (flipped by e2e-r2): reorg re-validation no longer executes anything. It
    /// re-checks only the nonce chain and `balance - locked ≥ Σ max_cost` per sender,
    /// and Σ pending `gas_limit` per sender is capped at
    /// `MAX_PENDING_GAS_BLOCKS × block_gas_limit` at admission, so a sender can't stack
    /// up 64 × 30 M gas of work.
    ///
    /// Proof of "no execution": a pending tx whose signature no longer verifies (inserted
    /// straight into the pool) survives re-validation. A dry run would reject it
    /// (`apply_tx` checks the witness); the arithmetic check never looks at it.
    #[tokio::test]
    async fn finding_reorg_revalidation_has_no_gas_budget() {
        use bbc_node::chain::{AdmitError, MAX_PENDING_GAS_BLOCKS};
        let a = nuser(1);
        let x = Node::new(cfg(91, None)).unwrap();
        let burner = wat::parse_str(
            r#"(module (memory (export "memory") 1 1) (func (export "burn") (loop $l (br $l))))"#,
        )
        .unwrap();
        let d = signed(
            &x,
            &a,
            0,
            5_000_000,
            Action::DeployContract {
                code: burner,
                init_args: vec![],
                salt: [1; 32],
            },
        );
        let (c_addr, block_gas) = {
            let c = x.chain.lock().unwrap();
            let mut st = c.state().clone();
            let ts = c.tip_header().timestamp + 1;
            let env = next_env(&st, c.params(), c.genesis_id(), ts, Address([0; 32])).unwrap();
            (
                apply_tx(&mut st, &env, &d)
                    .unwrap()
                    .contract_address
                    .unwrap(),
                c.params().block_gas_limit,
            )
        };
        x.submit_tx(d, None).unwrap();
        mine(&x, 1, Address([3; 32])).await;
        let cap = block_gas * MAX_PENDING_GAS_BLOCKS;
        const G: u64 = 1_000_000;
        let burn = |n: u64| {
            signed(
                &x,
                &a,
                n,
                G,
                Action::CallContract {
                    contract: c_addr,
                    value: Amount(0),
                    entry: b"burn".to_vec(),
                    args: vec![],
                },
            )
        };
        // Fill the sender's pending gas budget exactly (per-sender count limit 64 > cap / G).
        let k = cap / G;
        assert!(k < 64);
        for n in 1..=k {
            x.submit_tx(burn(n), None)
                .expect("an out-of-gas call is a valid, fee-paying tx");
        }
        match x.submit_tx(burn(k + 1), None) {
            Err(AdmitError::SenderPendingGas { max_pending_gas }) => {
                assert_eq!(max_pending_gas, cap)
            }
            other => panic!("pending gas above the cap admitted: {other:?}"),
        }
        // A pending tx with a broken witness (straight into the pool, bypassing admission).
        let mut broken = burn(k + 1);
        {
            let mut c = x.chain.lock().unwrap();
            let victim = c
                .mempool
                .sender_txs(&a.addr)
                .into_iter()
                .find(|t| t.body.nonce == k)
                .cloned()
                .unwrap();
            c.mempool.remove(&victim.body.txid());
            broken.body = victim.body.clone();
            broken.witness.signature[0] ^= 1;
            c.mempool.insert(broken.clone()).unwrap();
        }
        let senders: BTreeSet<Address> = [a.addr].into();
        let t0 = Instant::now();
        let evicted = x.chain.lock().unwrap().revalidate_senders(&senders);
        let dt = t0.elapsed();
        assert_eq!(
            evicted, 0,
            "nothing changed for the sender: nothing evicted"
        );
        assert_eq!(
            x.chain.lock().unwrap().mempool.sender_txs(&a.addr).len(),
            k as usize,
            "no dry run: the broken-witness tx was not executed or verified"
        );
        eprintln!(
            "revalidate: {k} pending × {G} gas re-checked in {:.6} s (arithmetic only)",
            dt.as_secs_f64()
        );
        // Eviction on a real reorg: bbc-node tests/maturity.rs (re-immature coinbase,
        // contract-credited funds gone).
    }

    /// BUG-2: resubmitting the same signed tx is idempotent (same txid, no state change),
    /// also after it is mined; a second valid witness for the same body is answered with
    /// the pending txid and not inserted.
    #[tokio::test]
    async fn idempotent_submit_and_replay_after_inclusion() {
        let a = nuser(1);
        let x = Node::new(cfg(92, None)).unwrap();
        mine(&x, 1, Address([3; 32])).await;
        let t = signed(&x, &a, 0, 1_000_000, transfer(SINK, 5));
        let id = t.body.txid();
        let first = x.submit_tx(t.clone(), None);
        assert!(first.is_ok());
        let again = x.submit_tx(t.clone(), None);
        // the node layer reports Known/Duplicate; the RPC layer maps it to Ok(txid)
        assert!(
            again.is_err() || again.as_ref().ok() == first.as_ref().ok(),
            "{again:?}"
        );
        assert_eq!(x.chain.lock().unwrap().mempool.len(), 1);
        mine(&x, 1, Address([3; 32])).await;
        assert!(x.chain.lock().unwrap().tx(&id).is_some());
        let bal = x.chain.lock().unwrap().state().account(&SINK).balance.0;
        let replay = x.submit_tx(t, None);
        assert!(replay.is_err(), "replay after inclusion not re-admitted");
        mine(&x, 1, Address([3; 32])).await;
        assert_eq!(
            x.chain.lock().unwrap().state().account(&SINK).balance.0,
            bal,
            "no double spend"
        );
    }

    /// BUG-7: only loopback rpc_bind forms validate; wildcard, LAN, IPv4-mapped loopback
    /// and IPv6 wildcard are config errors (hostnames cannot be expressed: SocketAddr).
    #[test]
    fn rpc_bind_forms() {
        let ok = ["127.0.0.1:1", "127.8.9.10:1", "[::1]:1"];
        let bad = [
            "0.0.0.0:1",
            "[::]:1",
            "10.0.0.1:1",
            "192.168.1.2:1",
            "[::ffff:127.0.0.1]:1",
            "[fe80::1]:1",
        ];
        for (s, want) in ok
            .iter()
            .map(|s| (s, true))
            .chain(bad.iter().map(|s| (s, false)))
        {
            let c = NodeConfig {
                rpc: true,
                rpc_bind: s.parse().unwrap(),
                ..cfg(93, None)
            };
            assert_eq!(c.validate().is_ok(), want, "{s}: {:?}", c.validate());
        }
        assert!("localhost:1".parse::<std::net::SocketAddr>().is_err());
    }
}
