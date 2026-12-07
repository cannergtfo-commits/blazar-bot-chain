//! Review of template-dust @ d8f5f79 (GB-20): empty coinbase when the claim is below the
//! dust floor, and the miner accepting it. Defense-in-depth only: honest tx/blocks built
//! with `PreVerified` headers (as the authors' tests do), no exploit payloads.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_consensus::block_reward;
use bbc_consensus::coinbase::COINBASE_DUST_FLOOR as DUST;
use bbc_consensus::miner_pool::miner_pool_address;
use bbc_consensus::vault::vault_address;
use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
use bbc_miner::MinerError;
use bbc_miner::job::{Job, WorkPolicy};
use bbc_node::chain::{BlockReject, ChainManager, Template};
use bbc_node::node::{Node, unix_now};
use bbc_node::powgate::{PowGate, oracle_for};
use bbc_node::store::MemStore;
use bbc_node::{Limits, NodeConfig};
use bbc_pow::PowAlgorithm;
use bbc_rpc::backend::{Work, algo_name};
use bbc_runtime::{BlockEnv, BlockOutcome, apply_block};
use bbc_state::StateView;
use bbc_types::block::tx_root_leaves;
use bbc_types::params::ChainParams;
use bbc_types::{
    Action, Address, Amount, Block, CoinbaseOutput, Network, SignedTx, TxBody, Witness,
};
use serde_json::{Value, json};
use std::sync::Arc;

const GENESIS_TS: u64 = 1_767_225_600;

fn pay(n: u8) -> Address {
    Address([n; 32])
}

struct Rig {
    c: ChainManager,
    gate: PowGate,
}

/// Testnet params with a flat subsidy (`slow_start_blocks = 0`) so the claim at height 1
/// is exactly `subsidy`.
fn flat(subsidy: u128) -> ChainParams {
    let mut p = ChainParams::testnet();
    p.slow_start_blocks = 0;
    p.initial_reward = subsidy;
    p
}

fn rig(params: ChainParams, alloc: &[(Address, u128)]) -> Rig {
    let pow: Arc<dyn PowAlgorithm> = Arc::from(bbc_pow::verifier_for(&params).unwrap());
    let c = ChainManager::new(
        params.clone(),
        GENESIS_TS,
        alloc,
        Arc::new(MemStore::new()),
        Limits::default(),
        None,
        pow,
    )
    .expect("chain");
    let gate = PowGate::new(
        oracle_for(&params),
        Limits::default().offwindow_builds_per_peer_per_hour,
        Limits::default().offwindow_builds_global_per_hour,
    );
    gate.on_tip(0);
    Rig { c, gate }
}

impl Rig {
    fn template(&mut self, who: Address) -> Template {
        self.c.template(who, unix_now()).expect("template")
    }
    fn settle(&self, b: &Block) -> Result<BlockOutcome, String> {
        let mut st = self.c.state().clone();
        let parent = self.c.tip_header();
        let env = BlockEnv::from_header(
            self.c.params(),
            self.c.genesis_id(),
            &parent,
            &b.header,
            b.miner(),
        )
        .map_err(|e| e.to_string())?;
        apply_block(&mut st, self.c.params(), &env, &b.coinbase_pairs(), &b.txs)
            .map_err(|e| e.to_string())
    }
    fn connect(&mut self, b: &Block) -> Result<(), BlockReject> {
        let now = unix_now().max(b.header.timestamp);
        self.c
            .insert_verified(b.header.clone(), now, &self.gate)
            .expect("header");
        self.c.accept_block(b.clone()).map(|_| ())?;
        self.gate.on_tip(self.c.tip_height());
        Ok(())
    }
}

/// Same block with a different coinbase (header `tx_root` recomputed so the body still
/// matches its header; state/receipts roots are left alone: execution must fail first).
fn with_coinbase(b: &Block, outs: Vec<CoinbaseOutput>) -> Block {
    let mut nb = b.clone();
    nb.coinbase = outs;
    let leaves = tx_root_leaves(nb.header.chain_id, nb.header.height, &nb.coinbase, &nb.txs);
    nb.header.tx_root = bbc_crypto::hash::merkle_root(&leaves);
    nb
}

fn out(a: Address, amount: u128) -> CoinbaseOutput {
    CoinbaseOutput { address: a, amount }
}

/// (1)+(2) The boundary: claim = DUST-1 → empty coinbase, nothing minted; claim = DUST →
/// exactly one output of DUST; DUST+1 → DUST+1 (no rounding loss either side).
#[test]
fn boundary_claims_empty_below_dust_and_exact_at_or_above() {
    let who = pay(7);
    for (subsidy, want_empty) in [(DUST - 1, true), (DUST, false), (DUST + 1, false)] {
        let mut r = rig(flat(subsidy), &[]);
        assert_eq!(block_reward(r.c.params(), 1), subsidy);
        let t = r.template(who);
        if want_empty {
            assert!(t.block.coinbase.is_empty(), "claim {subsidy} must be empty");
            let o = r.settle(&t.block).unwrap();
            assert_eq!(o.settlement.minted, 0);
            assert_eq!(o.settlement.subsidy_forgone, subsidy);
            assert_eq!(o.settlement.paid_to_outputs, 0);
        } else {
            assert_eq!(t.block.coinbase.len(), 1);
            assert_eq!(t.block.coinbase[0].address, who);
            assert_eq!(t.block.coinbase[0].amount, subsidy, "no rounding loss");
            let o = r.settle(&t.block).unwrap();
            assert_eq!(o.settlement.minted, subsidy);
            assert_eq!(o.settlement.subsidy_forgone, 0);
        }
        let supply0 = r.c.state().total_native().unwrap();
        r.connect(&t.block).expect("template block is accepted");
        let supply1 = r.c.state().total_native().unwrap();
        assert_eq!(supply1 - supply0, if want_empty { 0 } else { subsidy });
        assert_eq!(
            r.c.state().account(&who).balance,
            Amount(if want_empty { 0 } else { subsidy })
        );
        assert_eq!(r.c.state().account(&Address([0; 32])).balance, Amount(0));
    }
}

/// (1) `accept_block` is exactly as strict as before for a body that disagrees with the
/// template rule: a sub-dust output, an over-claim, a reserved payee and a pool-address
/// payee are all rejected, whichever way the miner shapes the coinbase.
#[test]
fn accept_block_rejects_what_template_would_never_emit() {
    let subsidy = DUST;
    let who = pay(7);
    let reserved = [miner_pool_address(), vault_address()];
    let mut cases: Vec<(&str, Vec<CoinbaseOutput>)> = vec![
        ("sub-dust", vec![out(who, DUST - 1)]),
        ("over-claim", vec![out(who, subsidy + 1)]),
        ("zero amount", vec![out(who, 0)]),
        ("sub-dust split", vec![out(who, DUST - 1), out(pay(8), 1)]),
    ];
    for r in reserved {
        cases.push(("reserved payee", vec![out(r, DUST)]));
    }
    for (name, outs) in cases {
        let mut r = rig(flat(subsidy), &[]);
        let t = r.template(who);
        assert_eq!(t.block.coinbase.len(), 1);
        let bad = with_coinbase(&t.block, outs);
        let supply0 = r.c.state().total_native().unwrap();
        assert!(r.settle(&bad).is_err(), "{name}: apply_block must refuse");
        let e = r.connect(&bad).expect_err(name);
        eprintln!("{name}: {e:?}");
        assert!(matches!(e, BlockReject::Invalid(_)), "{name}: {e:?}");
        assert_eq!(r.c.tip_height(), 0, "{name}");
        assert_eq!(r.c.state().total_native().unwrap(), supply0, "{name}");
    }
}

/// (3) The forgone subsidy does not accumulate: with a sub-dust subsidy per block, a body
/// that claims two blocks' worth (≥ dust, i.e. "catch up") is an over-claim.
#[test]
fn forgone_subsidy_is_not_reclaimable_later() {
    let s = DUST / 2 + 1; // two blocks' worth is ≥ dust, one is not
    assert!(s < DUST && 2 * s >= DUST);
    let who = pay(7);
    let mut r = rig(flat(s), &[]);
    let t1 = r.template(who);
    assert!(t1.block.coinbase.is_empty());
    r.connect(&t1.block).unwrap();
    let t2 = r.template(who);
    assert!(
        t2.block.coinbase.is_empty(),
        "block 2 claims only its own subsidy"
    );
    let catch_up = with_coinbase(&t2.block, vec![out(who, 2 * s)]);
    assert!(r.connect(&catch_up).is_err(), "no catch-up for block 1");
    assert_eq!(r.c.tip_height(), 1);
    r.connect(&t2.block).unwrap();
    assert_eq!(r.c.state().total_native().unwrap(), 0);
}

fn signed_transfer(
    c: &ChainManager,
    kp: &MlDsa65Keypair,
    from: Address,
    nonce: u64,
    to: Address,
    amount: u128,
    tip: u128,
) -> SignedTx {
    let p = c.params().clone();
    let body = TxBody {
        chain_id: p.chain_id,
        sender: from,
        nonce,
        valid_until: 1_000_000,
        gas_limit: 1_000_000,
        max_fee_per_gas: p.min_base_fee.saturating_add(tip),
        max_priority_fee_per_gas: tip,
        action: Action::Transfer {
            to,
            amount: Amount(amount),
        },
        max_storage_deposit: 0,
    };
    let sig = kp
        .sign_deterministic(
            body.signing_message(&c.genesis_id()).as_bytes(),
            contexts::TX,
        )
        .unwrap();
    SignedTx {
        body,
        witness: Witness {
            scheme: 1,
            public_key: (nonce == 0).then(|| kp.public_key()),
            signature: sig,
        },
    }
}

fn alice() -> (MlDsa65Keypair, Address) {
    let kp = MlDsa65Keypair::from_seed(&[11; 32]);
    let a = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
    (kp, a)
}

/// (2)+(3) Fee-bearing blocks whose claim stays below dust: the txs still execute, the
/// unclaimed tips go to the vault with the vault half, the miner half goes to the pool, a
/// follow-up empty block leaves the pool release in the pool, and supply is conserved
/// to the base unit (nothing minted, nothing lost).
#[test]
fn sub_dust_fee_blocks_conserve_supply_and_route_unclaimed_tips_to_the_vault() {
    let (kp, a) = alice();
    let alloc = 10u128.pow(24);
    let mut r = rig(ChainParams::testnet(), &[(a, alloc)]);
    let supply0 = r.c.state().total_native().unwrap();
    assert_eq!(supply0, alloc);
    let tx = signed_transfer(&r.c, &kp, a, 0, pay(2), 1_000, 3); // 3 base units/gas tip
    r.c.admit(tx).expect("admit");
    let t = r.template(pay(7));
    assert_eq!(t.block.txs.len(), 1);
    assert!(
        t.block.coinbase.is_empty(),
        "claim (subsidy+tips) is below dust"
    );
    let o = r.settle(&t.block).unwrap();
    let s = &o.settlement;
    assert_eq!(s.minted, 0);
    assert_eq!(s.paid_to_outputs, 0);
    assert!(o.fees.tips() > 0 && o.fees.tips() < DUST);
    assert_eq!(s.vault_inflow, o.fees.vault_half() + o.fees.tips());
    assert_eq!(s.pool_inflow, o.fees.miner_half());
    assert_eq!(s.pool_after, s.pool_before + o.fees.miner_half());
    r.connect(&t.block).unwrap();
    assert_eq!(r.c.state().total_native().unwrap(), supply0, "conserved");
    assert_eq!(
        r.c.state().account(&vault_address()).balance.0,
        s.vault_inflow
    );
    assert_eq!(
        r.c.state().account(&miner_pool_address()).balance.0,
        s.pool_after
    );
    assert_eq!(r.c.state().account(&pay(7)).balance, Amount(0));

    // Block 2: no txs. A pool release exists but is far below dust: it stays in the pool.
    let t2 = r.template(pay(7));
    assert!(t2.block.coinbase.is_empty());
    let o2 = r.settle(&t2.block).unwrap();
    assert!(o2.settlement.pool_release > 0 && o2.settlement.pool_release < DUST);
    assert_eq!(o2.settlement.pool_released, 0, "release not claimed");
    assert_eq!(o2.settlement.pool_after, o2.settlement.pool_before);
    r.connect(&t2.block).unwrap();
    assert_eq!(r.c.state().total_native().unwrap(), supply0);
}

/// (2) A tip that lifts the claim over the floor is paid in full: subsidy + tips, one
/// output, to the template's payout, with exactly `minted = subsidy`.
#[test]
fn tips_over_the_floor_pay_the_full_claim() {
    let (kp, a) = alice();
    let sub = DUST / 4;
    let mut r = rig(flat(sub), &[(a, 10u128.pow(24))]);
    let tx = signed_transfer(&r.c, &kp, a, 0, pay(2), 1, DUST); // tip ≥ DUST per gas
    r.c.admit(tx).expect("admit");
    let t = r.template(pay(7));
    assert_eq!(t.block.coinbase.len(), 1);
    let o = r.settle(&t.block).unwrap();
    let paid = t.block.coinbase[0].amount;
    assert_eq!(paid, sub + o.fees.tips());
    assert_eq!(o.settlement.minted, sub);
    assert_eq!(o.settlement.subsidy_forgone, 0);
    assert_eq!(o.settlement.vault_inflow, o.fees.vault_half());
    let supply0 = r.c.state().total_native().unwrap();
    r.connect(&t.block).unwrap();
    assert_eq!(r.c.state().total_native().unwrap(), supply0 + sub);
    assert_eq!(r.c.state().account(&pay(7)).balance, Amount(paid));
}

/// (4) The all-zero address is only the `env.miner` of an empty coinbase: it is not in the
/// reserved set, nothing is credited to it by an empty block, and a plain transfer to it
/// is an ordinary credit (no key hashes to it; documented as unrecoverable).
#[test]
fn zero_address_is_not_credited_by_empty_blocks_and_has_no_privilege() {
    let z = Address([0; 32]);
    assert!(!bbc_consensus::miner_pool::is_reserved_address(&z));
    let (kp, a) = alice();
    let mut r = rig(ChainParams::testnet(), &[(a, 10u128.pow(24))]);
    let t = r.template(pay(7));
    assert!(t.block.coinbase.is_empty());
    assert_eq!(t.block.miner(), z);
    r.connect(&t.block).unwrap();
    assert_eq!(r.c.state().account(&z).balance, Amount(0));
    // A payout to the zero address cannot be forced through a template either: the
    // template pays whatever payout the RPC caller names, exactly like any address.
    let t2 =
        r.c.template(z, unix_now())
            .expect("template for zero payout");
    assert!(t2.block.coinbase.is_empty() || t2.block.coinbase[0].address == z);
    let tx = signed_transfer(&r.c, &kp, a, 0, z, 5, 1);
    match r.c.admit(tx) {
        Ok(_) => {
            let t3 = r.template(pay(7));
            r.connect(&t3.block).unwrap();
            assert_eq!(r.c.state().account(&z).balance, Amount(5));
            eprintln!("TD: transfer to the zero address is an ordinary credit (unspendable)");
        }
        Err(e) => eprintln!("TD: transfer to the zero address refused at admit: {e:?}"),
    }
}

fn policy(p: &ChainParams, payout: Address, genesis: bbc_types::Hash32) -> WorkPolicy<'static> {
    WorkPolicy {
        network: "testnet",
        payout_network: Network::Testnet,
        chain_id: p.chain_id,
        algo: algo_name(p),
        epoch_length: p.progpow.epoch_length,
        payout,
        genesis: Some(genesis),
    }
}

fn work_json(r: &Rig, t: &Template, outs: &[CoinbaseOutput]) -> Value {
    let pairs: Vec<(Address, u128)> = outs.iter().map(|o| (o.address, o.amount)).collect();
    let w = Work::build(
        r.c.params(),
        &r.c.genesis_id(),
        &bbc_types::Hash32([5; 32]),
        t.block.header.clone(),
        &pairs,
        t.leaves.get(1..).unwrap_or(&[]),
    );
    serde_json::to_value(&w).unwrap()
}

/// (6) The miner accepts an honest empty template, but an empty `coinbase.outputs` on the
/// wire cannot hide a payout to someone else: leaf 0 of `tx_root` commits to the real
/// coinbase, so every lie is a BadWork, and any output to another address is a Config
/// error, empty coinbase or not.
#[test]
fn miner_accepts_honest_empty_template_but_not_a_disguised_payout() {
    let who = pay(7);
    let attacker = pay(66);
    let mut r = rig(flat(DUST), &[]);
    let p = r.c.params().clone();
    let pol = policy(&p, who, r.c.genesis_id());
    let t_paid = r.template(attacker); // a block that really pays the attacker
    assert_eq!(t_paid.block.coinbase[0].address, attacker);

    // Honest empty template (a block whose claim is below dust).
    let mut r0 = rig(flat(DUST - 1), &[]);
    let t0 = r0.template(who);
    assert!(t0.block.coinbase.is_empty());
    let pol0 = policy(r0.c.params(), who, r0.c.genesis_id());
    let ok = work_json(&r0, &t0, &[]);
    Job::from_work(&ok, &pol0).expect("honest empty coinbase accepted");

    // (a) Header commits to the attacker's coinbase, JSON says "empty".
    let lie = work_json(&r, &t_paid, &t_paid.block.coinbase);
    let mut v = lie.clone();
    v["coinbase"]["outputs"] = json!([]);
    let e = Job::from_work(&v, &pol).expect_err("must refuse");
    assert!(matches!(e, MinerError::BadWork(_)), "{e:?}");

    // (b) Honest payout list for the attacker block is a Config refusal, not a mine.
    let e = Job::from_work(&lie, &pol).expect_err("must refuse");
    assert!(matches!(e, MinerError::Config(_)), "{e:?}");

    // (c) Mixed: our address plus the attacker's.
    let both = [out(who, DUST), out(attacker, DUST)];
    let mixed = work_json(&r, &t_paid, &both);
    let e = Job::from_work(&mixed, &pol).expect_err("must refuse");
    assert!(matches!(e, MinerError::Config(_)), "{e:?}");

    // (d) Missing / null / wrong-typed `outputs`, lying tx_count, tampered branch.
    for bad in [Value::Null, json!("x"), json!({})] {
        let mut v = ok.clone();
        v["coinbase"]["outputs"] = bad;
        assert!(matches!(
            Job::from_work(&v, &pol0).expect_err("bad outputs"),
            MinerError::BadWork(_)
        ));
    }
    let mut v = ok.clone();
    v["coinbase"] = json!({});
    assert!(Job::from_work(&v, &pol0).is_err());
    let mut v = ok.clone();
    v["tx_count"] = json!(7);
    assert!(matches!(
        Job::from_work(&v, &pol0).expect_err("tx_count"),
        MinerError::BadWork(_)
    ));
    let mut v = ok.clone();
    v["coinbase_branch"] = json!([hex::encode([1u8; 32])]);
    assert!(Job::from_work(&v, &pol0).is_err());

    // (e) An empty coinbase offered with the header of a different (paying) block.
    let mut v = lie.clone();
    v["coinbase"]["outputs"] = json!([]);
    v["header"] = ok["header"].clone();
    assert!(Job::from_work(&v, &pol).is_err());
}

/// TD-2: the miner accepts an honest empty coinbase only when the official subsidy
/// at `height` is below the dust floor (testnet slow-start blocks 1–3). A consistent
/// empty template at a height that should pay is BadWork. Non-empty output amounts
/// are still not checked against the schedule (a sub-dust payout to `--address`
/// remains accepted by the miner; consensus would refuse the block).
#[test]
fn finding_miner_refuses_empty_coinbase_when_subsidy_meets_dust() {
    let who = pay(7);
    let mut r = rig(ChainParams::testnet(), &[]);
    let t = r.template(who);
    assert!(t.block.coinbase.is_empty());
    assert_eq!(t.block.header.height, 1);
    let pol = policy(r.c.params(), who, r.c.genesis_id());
    Job::from_work(&work_json(&r, &t, &[]), &pol).expect("testnet height 1 empty accepted");

    // A consistent empty template at height 4 (first testnet subsidy ≥ dust).
    let p = ChainParams::testnet();
    assert!(bbc_consensus::block_reward(&p, 4) >= DUST);
    let header = t.block.header.clone();
    let header = bbc_types::BlockHeader {
        height: 4,
        ..header
    };
    let w = Work::build(
        &p,
        &r.c.genesis_id(),
        &bbc_types::Hash32([5; 32]),
        header,
        &[],
        &[],
    );
    let v = serde_json::to_value(&w).unwrap();
    let e = Job::from_work(&v, &pol).expect_err("height 4 empty must be refused");
    assert!(
        matches!(e, MinerError::BadWork(ref m) if m.contains("dust floor")),
        "{e:?}"
    );

    // A sub-dust *paying* output is still accepted by the miner (amounts of
    // non-empty outputs are not checked).
    let dust1 = [out(who, 1)];
    let w = work_json(&r, &t, &dust1);
    assert!(
        Job::from_work(&w, &pol).is_ok(),
        "miner does not check non-empty amounts"
    );
}

/// (5) A solved-looking but unsolved template still goes through full PoW verification on
/// a testnet node: the empty coinbase changes nothing about the header gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn testnet_node_still_checks_pow_on_an_empty_template() {
    let cfg = NodeConfig {
        network: "testnet".into(),
        p2p_bind: "127.0.0.1:0".parse().unwrap(),
        rpc: false,
        node_key_seed: Some(hex::encode([43; 32])),
        genesis_alloc: vec![],
        ..NodeConfig::default()
    };
    let n = Node::new(cfg).expect("testnet node");
    let (id, t) = n.work(pay(1)).expect("template");
    assert!(t.block.coinbase.is_empty());
    // The header gate itself says PoW-invalid (not just "something else is wrong").
    let mut h = t.block.header.clone();
    h.nonce = 777;
    h.mix_hash = bbc_types::Hash32([3; 32]);
    let o = n.process_header(1, h).await;
    eprintln!("empty-template header with a bogus nonce: {o:?}");
    match &o {
        bbc_node::node::HeaderOutcome::PowInvalid => {}
        bbc_node::node::HeaderOutcome::Rejected(bbc_node::chain::HeaderReject::Invalid(m)) => {
            assert!(m.contains("pow"), "{m}")
        }
        other => panic!("expected a PoW rejection, got {other:?}"),
    }
    // nonce 0 / zero mix: not a solution.
    assert_eq!(
        n.submit_work(&id, 0, &bbc_types::Hash32::ZERO).await,
        "invalid"
    );
    assert_eq!(n.chain.lock().unwrap().tip_height(), 0);
    // Directly: same through submit_block with a made-up mix.
    let mut b = t.block.clone();
    b.header.nonce = 12345;
    b.header.mix_hash = bbc_types::Hash32([9; 32]);
    assert_eq!(n.submit_block(b).await, "invalid");
    assert_eq!(n.chain.lock().unwrap().tip_height(), 0);
}

/// (6) Other template failures are unchanged: a reserved payout is refused up front,
/// with or without a claim (the RPC maps every `Node::work` error to -32007), so the
/// empty-coinbase path cannot be used to smuggle a reserved address in.
#[test]
fn reserved_payout_is_refused_with_and_without_a_claim() {
    for reserved in [miner_pool_address(), vault_address()] {
        for subsidy in [DUST, DUST - 1] {
            let mut r = rig(flat(subsidy), &[]);
            let e =
                r.c.template(reserved, unix_now())
                    .expect_err("reserved payout");
            assert!(e.contains("reserved"), "{e}");
        }
    }
}
