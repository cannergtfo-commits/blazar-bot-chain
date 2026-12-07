//! Re-review d1a1606 (W3M-1 fix): every path that debits BBC respects the coinbase
//! maturity lock: host transfer from a contract, native swap legs with contract makers and
//! takers, channel deposits, token storage deposits, sessions. Defense-in-depth only.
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

const WAT: &str = r#"(module
  (import "bbc" "input_len" (func $ilen (result i32)))
  (import "bbc" "input_read" (func $iread (param i32)))
  (import "bbc" "transfer" (func $xfer (param i32 i32) (result i32)))
  (import "bbc" "native" (func $nat (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1)
  (func (export "deposit"))
  (func (export "pay")
    (call $iread (i32.const 0))
    (if (call $xfer (i32.const 0) (i32.const 32)) (then unreachable)))
  (func (export "nat") (local $n i32)
    (local.set $n (call $ilen))
    (call $iread (i32.const 0))
    (if (call $nat (i32.load (i32.const 0)) (i32.load (i32.const 4)) (i32.const 8)
                   (i32.sub (local.get $n) (i32.const 8)))
      (then unreachable))))"#;

fn gas_body(u: &User, nonce: u64, a: Action) -> bbc_types::TxBody {
    let mut b = body(u.addr, nonce, a);
    b.gas_limit = 3_000_000;
    b
}

fn deploy(ch: &mut Chain, u: &User, nonce: u64) -> Address {
    let code = wat::parse_str(WAT).expect("wat");
    let t = sign(
        u,
        &gas_body(
            u,
            nonce,
            Action::DeployContract {
                code,
                init_args: vec![],
                salt: [4; 32],
            },
        ),
        nonce == 0,
    );
    let r = ch.probe(&t).expect("deploy");
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let c = r.contract_address.unwrap();
    assert_eq!(ch.block(MINER, &[t]), vec![TxStatus::Success]);
    c
}

fn call(u: &User, nonce: u64, c: Address, value: u128, entry: &str, args: Vec<u8>) -> SignedTx {
    sign(
        u,
        &gas_body(
            u,
            nonce,
            Action::CallContract {
                contract: c,
                value: Amount(value),
                entry: entry.as_bytes().to_vec(),
                args,
            },
        ),
        nonce == 0,
    )
}

fn pay_args(to: &Address, amt: u128) -> Vec<u8> {
    let mut v = to.0.to_vec();
    v.extend(amt.to_le_bytes());
    v
}

fn nat_args(module: u32, method: u32, args: &[u8]) -> Vec<u8> {
    let mut v = module.to_le_bytes().to_vec();
    v.extend(method.to_le_bytes());
    v.extend(args);
    v
}

fn spendable(ch: &Chain, a: &Address) -> u128 {
    let h = ch.env().height;
    ch.s.account(a).balance.0 - maturity::locked_at(&ch.s, a, h)
}

/// Contract C holds 1e18 of mature BBC plus an immature coinbase output.
fn contract_with_coinbase() -> (Chain, User, Address) {
    let d = user(81);
    let mut ch = Chain::new(&[(d.addr, 10u128.pow(22))]);
    let c = deploy(&mut ch, &d, 0);
    assert_eq!(
        ch.block(MINER, &[call(&d, 1, c, 10u128.pow(18), "deposit", vec![])]),
        vec![TxStatus::Success]
    );
    ch.block(c, &[]); // coinbase to the contract
    let h = ch.env().height;
    assert!(maturity::locked_at(&ch.s, &c, h) > 0);
    assert_eq!(spendable(&ch, &c), 10u128.pow(18));
    (ch, d, c)
}

#[test]
fn contract_host_transfer_stops_at_the_lock() {
    let (mut ch, d, c) = contract_with_coinbase();
    let free = spendable(&ch, &c);
    let over = ch
        .probe(&call(&d, 2, c, 0, "pay", pay_args(&SINK, free + 1)))
        .unwrap();
    assert!(matches!(over.status, TxStatus::Failed(_)), "{over:?}");
    let exact = ch
        .probe(&call(&d, 2, c, 0, "pay", pay_args(&SINK, free)))
        .unwrap();
    assert_eq!(
        exact.status,
        TxStatus::Success,
        "the mature part stays spendable"
    );
    // Combination: BBC sent in with the call is spendable in the same tx, but not one unit
    // of the lock beyond it.
    let v = 5u128 * 10u128.pow(17);
    let r = ch
        .probe(&call(&d, 2, c, v, "pay", pay_args(&SINK, free + v)))
        .unwrap();
    assert_eq!(r.status, TxStatus::Success);
    let r = ch
        .probe(&call(&d, 2, c, v, "pay", pay_args(&SINK, free + v + 1)))
        .unwrap();
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
}

#[test]
fn contract_maker_offer_bbc_leg_stops_at_the_lock() {
    let (mut ch, d, c) = contract_with_coinbase();
    let taker = user(82);
    assert_eq!(
        ch.block(
            MINER,
            &[sign(
                &d,
                &body(
                    d.addr,
                    2,
                    Action::Transfer {
                        to: taker.addr,
                        amount: Amount(10u128.pow(20))
                    }
                ),
                false
            )]
        ),
        vec![TxStatus::Success]
    );
    let coll = bbc_runtime::native::nfts::collection_id(&taker.addr, &[0; 32]);
    let mut m = taker.addr.0.to_vec();
    m.extend(1u64.to_le_bytes());
    assert_eq!(
        ch.block(MINER, &[native(&taker, 0, modules::NFTS, 1, m)]),
        vec![TxStatus::Success]
    );
    let give = spendable(&ch, &c) + 1;
    let salt = [6u8; 32];
    let mut o = salt.to_vec();
    o.push(3);
    o.extend(give.to_le_bytes());
    o.push(2);
    o.extend(coll);
    o.extend(1u64.to_le_bytes());
    o.extend(1u128.to_le_bytes());
    o.extend(taker.addr.0);
    o.extend(1000u64.to_le_bytes());
    let st = ch.block(
        MINER,
        &[call(&d, 3, c, 0, "nat", nat_args(modules::NFTS, 10, &o))],
    );
    assert_eq!(st, vec![TxStatus::Success], "contract made the offer");
    let id = bbc_runtime::native::nfts::offer_id(&c, &salt);
    let before = ch.s.account(&c).balance.0;
    let st = ch.block(MINER, &[native(&taker, 1, modules::NFTS, 12, id.to_vec())]);
    assert!(matches!(st.as_slice(), [TxStatus::Failed(_)]), "{st:?}");
    assert_eq!(ch.s.account(&c).balance.0, before);
}

#[test]
fn contract_taker_bbc_leg_stops_at_the_lock() {
    let (mut ch, d, c) = contract_with_coinbase();
    // d mints item 1 and offers it for (free + 1) BBC to taker C.
    let coll = bbc_runtime::native::nfts::collection_id(&d.addr, &[0; 32]);
    let mut m = d.addr.0.to_vec();
    m.extend(1u64.to_le_bytes());
    assert_eq!(
        ch.block(MINER, &[native(&d, 2, modules::NFTS, 1, m)]),
        vec![TxStatus::Success]
    );
    let want = spendable(&ch, &c) + 1;
    let salt = [7u8; 32];
    let mut o = salt.to_vec();
    o.push(2);
    o.extend(coll);
    o.extend(1u64.to_le_bytes());
    o.extend(1u128.to_le_bytes());
    o.push(3);
    o.extend(want.to_le_bytes());
    o.extend(c.0);
    o.extend(1000u64.to_le_bytes());
    assert_eq!(
        ch.block(MINER, &[native(&d, 3, modules::NFTS, 10, o)]),
        vec![TxStatus::Success]
    );
    let id = bbc_runtime::native::nfts::offer_id(&d.addr, &salt);
    let before = ch.s.account(&c).balance.0;
    let st = ch.block(
        MINER,
        &[call(&d, 4, c, 0, "nat", nat_args(modules::NFTS, 12, &id))],
    );
    assert!(matches!(st.as_slice(), [TxStatus::Failed(_)]), "{st:?}");
    assert_eq!(ch.s.account(&c).balance.0, before);
}

#[test]
fn channel_deposit_and_token_deposit_stop_at_the_lock() {
    let m = user(83);
    let p = user(84);
    let mut ch = Chain::new(&[(m.addr, 2 * 10u128.pow(15)), (p.addr, 10u128.pow(21))]);
    // Register both keys, then pay m a coinbase.
    let st = ch.block(
        m.addr,
        &[
            sign(
                &m,
                &body(
                    m.addr,
                    0,
                    Action::Transfer {
                        to: SINK,
                        amount: Amount(1),
                    },
                ),
                true,
            ),
            sign(
                &p,
                &body(
                    p.addr,
                    0,
                    Action::Transfer {
                        to: SINK,
                        amount: Amount(1),
                    },
                ),
                true,
            ),
        ],
    );
    assert_eq!(st, vec![TxStatus::Success, TxStatus::Success]);
    let free = spendable(&ch, &m.addr);
    let dep = free + 1; // one unit of the lock
    let mut open = vec![1u8; 32];
    open.extend([0u8; 32]);
    open.extend(100u64.to_le_bytes());
    open.push(2);
    open.extend(m.addr.0);
    open.extend(dep.to_le_bytes());
    open.extend(p.addr.0);
    open.extend(1u128.to_le_bytes());
    let r = ch
        .probe(&native(&m, 1, modules::CHANNELS, 1, open))
        .expect("included");
    assert!(
        matches!(r.status, TxStatus::Failed(_)),
        "channel deposit from the lock: {r:?}"
    );
    // Token CREATE whose storage deposit needs the locked coinbase.
    let mut tc = vec![2u8; 32];
    tc.push(0);
    tc.extend(100u128.to_le_bytes());
    tc.extend(100u128.to_le_bytes());
    tc.push(0);
    tc.extend(0u64.to_le_bytes());
    tc.extend(0u128.to_le_bytes());
    tc.push(1);
    tc.extend(b"G");
    tc.push(1);
    tc.extend(b"G");
    let mut b = body(
        m.addr,
        1,
        Action::Native {
            module: modules::TOKENS,
            method: 1,
            args: tc,
        },
    );
    b.max_storage_deposit = 10u128.pow(22);
    let r = ch.probe(&sign(&m, &b, false)).expect("included");
    assert!(
        spendable(&ch, &m.addr) < 3_600_000_000_000_000,
        "deposit needs the lock"
    );
    assert!(
        matches!(r.status, TxStatus::Failed(_)),
        "token deposit from the lock: {r:?}"
    );
}
