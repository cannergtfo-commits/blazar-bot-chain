//! Post-merge check (wave3 03e28a6 merged into e2e-suite): does the coinbase maturity
//! lock cover BBC moved by native modules? Defense-in-depth only, no exploit payloads.
//! `finding_*` tests PASS while the documented gap exists; flip them when it is fixed.
//! Enabled after the merge; W3M-1 fixed (flipped by the builder).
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
use bbc_runtime::block::load_pool;
use bbc_runtime::genesis::apply_genesis;
use bbc_runtime::{
    BlockEnv, BlockError, TxError, TxStatus, apply_block, apply_tx, maturity, modules, next_env,
};
use bbc_state::{MemoryState, StateView};
use bbc_types::{Action, Address, Amount, ChainParams, SignedTx};

const SINK: Address = Address([9; 32]);
#[allow(dead_code)]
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
    #[allow(dead_code)]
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

fn native(u: &User, nonce: u64, module: u32, method: u32, args: Vec<u8>) -> SignedTx {
    sign(
        u,
        &body(
            u.addr,
            nonce,
            Action::Native {
                module,
                method,
                args,
            },
        ),
        nonce == 0,
    )
}

/// Swap with a BBC give-leg: the BBC leaves the *maker* inside the *taker's* tx. The
/// e2e backstop re-checks only the tx sender, and `native::Ctx::move_bbc` has no
/// `locked_at` check, so a maker's immature coinbase can be moved before maturity.
#[test]
fn nft_offer_bbc_leg_cannot_move_immature_coinbase() {
    let maker = user(71);
    let taker = user(72);
    let g = 10u128.pow(21);
    let mut ch = Chain::new(&[(maker.addr, g), (taker.addr, g)]);
    ch.block(maker.addr, &[]); // block 1 pays maker: locked until 11
    let locked = maturity::locked_at(&ch.s, &maker.addr, ch.env().height);
    assert!(locked > 0);
    let bal0 = ch.s.account(&maker.addr).balance.0;
    // Direct transfer of more than the unlocked part is refused (control).
    let direct = sign(
        &maker,
        &body(
            maker.addr,
            0,
            Action::Transfer {
                to: SINK,
                amount: Amount(bal0 - locked / 2),
            },
        ),
        true,
    );
    assert!(
        matches!(ch.probe(&direct), Err(TxError::ImmatureCoinbase { .. })),
        "control"
    );
    // taker mints item 1 in its default collection.
    let coll = bbc_runtime::native::nfts::collection_id(&taker.addr, &[0; 32]);
    let mut a = taker.addr.0.to_vec();
    a.extend_from_slice(&1u64.to_le_bytes());
    assert_eq!(
        ch.block(MINER, &[native(&taker, 0, modules::NFTS, 1, a)]),
        vec![TxStatus::Success]
    );
    // maker offers (give = bal0 - locked/2 BBC, want = taker's item 1).
    let give = bal0 - locked / 2 - 10u128.pow(18); // leave gas room for the offer tx
    let salt = [5u8; 32];
    let mut o = salt.to_vec();
    o.push(3);
    o.extend_from_slice(&give.to_le_bytes());
    o.push(2);
    o.extend_from_slice(&coll);
    o.extend_from_slice(&1u64.to_le_bytes());
    o.extend_from_slice(&1u128.to_le_bytes());
    o.extend_from_slice(&taker.addr.0);
    o.extend_from_slice(&1000u64.to_le_bytes());
    let st = ch.block(MINER, &[native(&maker, 0, modules::NFTS, 10, o)]);
    assert_eq!(st, vec![TxStatus::Success], "offer");
    let id = bbc_runtime::native::nfts::offer_id(&maker.addr, &salt);
    let h = ch.env().height;
    assert!(h < 11, "still before maturity: h={h}");
    let locked_now = maturity::locked_at(&ch.s, &maker.addr, h);
    let st = ch.block(MINER, &[native(&taker, 1, modules::NFTS, 12, id.to_vec())]);
    let after = ch.s.account(&maker.addr).balance.0;
    eprintln!("accept status={st:?} maker balance {after} locked {locked_now} at h={h}");
    // W3M-1 fixed: the accept is included as failed (state-dependent: the maker's BBC is
    // locked) and nothing moves.
    assert!(matches!(st.as_slice(), [TxStatus::Failed(_)]), "{st:?}");
    assert!(
        after >= locked_now,
        "maker balance fell below its immature-coinbase lock"
    );
    let item = bbc_runtime::native::nfts::holding_key(&taker.addr, &coll, 1);
    assert!(
        ch.s.storage(
            &bbc_consensus::miner_pool::native_module_address(modules::NFTS),
            &item
        )
        .is_some(),
        "the taker keeps its item"
    );
}

/// Session EXECUTE spends go through the same precheck (`needed` from the inner action)
/// and sender backstop: a session key cannot spend the account's immature coinbase.
#[test]
fn session_execute_respects_maturity_after_merge() {
    use bbc_crypto::sig::contexts;
    use bbc_crypto::sig::signing::MlDsa65Keypair;
    use bbc_runtime::session;
    use bbc_types::encode::Canonical;
    let m = user(73);
    let mut ch = Chain::new(&[(m.addr, 10u128.pow(21))]);
    let key = MlDsa65Keypair::from_seed(&[0x61; 32]);
    let mut g = vec![1u8; 32];
    g.push(1);
    g.extend(u16::try_from(key.public_key().len()).unwrap().to_le_bytes());
    g.extend(key.public_key());
    g.extend(500u64.to_le_bytes());
    g.extend(10u32.to_le_bytes());
    g.extend(100u64.to_le_bytes());
    g.extend(u128::MAX.to_le_bytes());
    g.push(1);
    g.push(3);
    g.extend(SINK.0);
    let st = ch.block(
        m.addr,
        &[native(&m, 0, modules::AUTH, session::methods::GRANT, g)],
    );
    assert_eq!(st, vec![TxStatus::Success]);
    let h = ch.env().height;
    let locked = maturity::locked_at(&ch.s, &m.addr, h);
    let bal = ch.s.account(&m.addr).balance.0;
    assert!(locked > 0 && h < 11);
    let sid = session::session_id(&m.addr, &[1; 32]);
    let mut p = sid.to_vec();
    p.extend(
        Action::Transfer {
            to: SINK,
            amount: Amount(bal - locked / 2),
        }
        .to_canonical_bytes(),
    );
    let b = body(
        m.addr,
        1,
        Action::Native {
            module: modules::AUTH,
            method: session::methods::EXECUTE,
            args: p,
        },
    );
    let signature = key
        .sign_deterministic(b.signing_message(&GENESIS).as_bytes(), contexts::SESSION_TX)
        .unwrap_or_default();
    let t = SignedTx {
        body: b,
        witness: bbc_types::Witness {
            scheme: 1,
            public_key: None,
            signature,
        },
    };
    let r = ch.probe(&t);
    assert!(matches!(r, Err(TxError::ImmatureCoinbase { .. })), "{r:?}");
}
