//! Review of wave3-r2 @ d3d39c7 (R2-1/R2-2 item caps, R2-4 simulate cap, W3-14 RPC
//! fields): cap-bypass attempts across collections, period boundaries, offers and locks;
//! exact first-spend transfer gas; estimateFee behaviour next to the simulate cap.
//! Defense-in-depth only. `finding_*` tests pass while the gap exists.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    dead_code,
    unused_imports
)]

use bbc_adversarial::*;
use bbc_consensus::miner_pool::native_module_address;
use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_runtime::native::{NativeError, nfts, tokens};
use bbc_runtime::session::{self, SessionError};
use bbc_runtime::{Event, TxError, TxStatus, apply_tx, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Hash32, SignedTx, TxBody, Witness};
use std::time::Instant;

const EVE: Address = Address([0xee; 32]);
const BOB: Address = Address([0xb0; 32]);

fn native(module: u32, method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module,
        method,
        args,
    }
}

fn scope_module(m: u32, f: u32) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(m.to_le_bytes());
    v.extend(f.to_le_bytes());
    v
}

fn scope_recipient(a: &Address) -> Vec<u8> {
    let mut v = vec![3];
    v.extend(a.0);
    v
}

fn scope_token_cap(id: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![4];
    v.extend(id);
    v.extend(cap.to_le_bytes());
    v
}

fn scope_item_cap(coll: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![5];
    v.extend(coll);
    v.extend(cap.to_le_bytes());
    v
}

/// The [`stack`] collection id (alice, salt 3), known before it exists.
fn gear() -> [u8; 32] {
    nfts::collection_id(&user(1).addr, &[3; 32])
}

/// The fixture token id ([`fx`] creates it as alice with salt 9).
fn gld() -> [u8; 32] {
    tokens::token_id(&user(1).addr, &[9; 32])
}

fn grant_args(
    salt: u8,
    pk: &[u8],
    expires: u64,
    uses: u32,
    cap: u128,
    scopes: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(1);
    v.extend(u16::try_from(pk.len()).unwrap().to_le_bytes());
    v.extend(pk);
    v.extend(expires.to_le_bytes());
    v.extend(uses.to_le_bytes());
    v.extend(100u64.to_le_bytes()); // period
    v.extend(cap.to_le_bytes());
    v.push(u8::try_from(scopes.len()).unwrap());
    for s in scopes {
        v.extend(s);
    }
    v
}

/// Body with a small storage-deposit cap so the session's worst-case spend is ~gas only.
fn lean(sender: Address, nonce: u64, action: Action) -> TxBody {
    TxBody {
        max_storage_deposit: 10u128.pow(17),
        ..body(sender, nonce, action)
    }
}

fn session_tx(b: TxBody, key: &MlDsa65Keypair) -> SignedTx {
    let signature = key
        .sign_deterministic(b.signing_message(&GENESIS).as_bytes(), contexts::SESSION_TX)
        .unwrap_or_default();
    SignedTx {
        body: b,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature,
        },
    }
}

fn execute(
    owner: Address,
    nonce: u64,
    key: &MlDsa65Keypair,
    sid: &[u8; 32],
    inner: &Action,
) -> SignedTx {
    let mut p = sid.to_vec();
    p.extend(inner.to_canonical_bytes());
    session_tx(
        lean(
            owner,
            nonce,
            native(modules::AUTH, session::methods::EXECUTE, p),
        ),
        key,
    )
}

fn create_token_args(salt: u8, supply: u128) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(0); // decimals
    v.extend(supply.to_le_bytes()); // max
    v.extend(supply.to_le_bytes()); // initial
    v.push(0); // flags
    v.extend(0u64.to_le_bytes());
    v.extend(0u128.to_le_bytes());
    v.push(4);
    v.extend(b"Gold");
    v.push(3);
    v.extend(b"GLD");
    v
}

fn token_transfer(id: &[u8; 32], to: &Address, amount: u128) -> Action {
    let mut v = id.to_vec();
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    native(modules::TOKENS, tokens::methods::TRANSFER, v)
}

fn token_balance(s: &MemoryState, owner: &Address, id: &[u8; 32]) -> u128 {
    let mut k = vec![b'B'];
    k.extend(owner.0);
    k.extend(id);
    s.storage(&native_module_address(modules::TOKENS), &k)
        .map(|b| u128::from_le_bytes(b[..16].try_into().unwrap()))
        .unwrap_or(0)
}

fn ok(s: &mut MemoryState, h: u64, t: &SignedTx) -> bbc_runtime::Receipt {
    let r = apply_tx(s, &env(h), t).expect("included");
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    r
}

fn rejected(s: &mut MemoryState, h: u64, t: &SignedTx) -> TxError {
    let root = s.state_root();
    let e = apply_tx(s, &env(h), t).expect_err("must be invalid (not includable)");
    assert_eq!(
        s.state_root(),
        root,
        "an invalid tx changed state (fee/griefing)"
    );
    e
}

/// Alice holds 1e9 GLD and grants a session key with `scopes`.
struct Fx {
    a: User,
    key: MlDsa65Keypair,
    s: MemoryState,
    sid: [u8; 32],
    tok: [u8; 32],
}

fn fx(expires: u64, uses: u32, cap: u128, scopes: &[Vec<u8>]) -> Fx {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
    let mut s = funded(&[&a, &user(2)]);
    ok(
        &mut s,
        1,
        &sign(
            &a,
            &body(
                a.addr,
                0,
                native(
                    modules::TOKENS,
                    tokens::methods::CREATE,
                    create_token_args(9, 1_000_000_000),
                ),
            ),
            true,
        ),
    );
    let tok = tokens::token_id(&a.addr, &[9; 32]);
    assert_eq!(token_balance(&s, &a.addr, &tok), 1_000_000_000);
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(1, &key.public_key(), expires, uses, cap, scopes),
    );
    ok(&mut s, 1, &sign(&a, &body(a.addr, 1, g), false));
    let sid = session::session_id(&a.addr, &[1; 32]);
    Fx {
        a,
        key,
        s,
        sid,
        tok,
    }
}

/// One EXECUTE's worst-case BBC spend for a [`lean`] body.
fn lean_spend() -> u128 {
    let b = lean(Address([0; 32]), 0, transfer(BOB, 0));
    u128::from(b.gas_limit) * b.max_fee_per_gas + b.max_storage_deposit
}

fn nft(method: u32, args: Vec<u8>) -> Action {
    native(modules::NFTS, method, args)
}

fn direct(f: &mut Fx, h: u64, a: Action) {
    let n = f.s.account(&f.a.addr).nonce;
    ok(&mut f.s, h, &sign(&f.a, &body(f.a.addr, n, a), false));
}

fn ex_ok(f: &mut Fx, h: u64, a: &Action) {
    let t = exec_tx(f, a);
    ok(&mut f.s, h, &t);
}

fn ex_rej(f: &mut Fx, h: u64, a: &Action) -> TxError {
    let t = exec_tx(f, a);
    rejected(&mut f.s, h, &t)
}

fn exec_tx(f: &Fx, a: &Action) -> SignedTx {
    let n = f.s.account(&f.a.addr).nonce;
    execute(f.a.addr, n, &f.key, &f.sid, a)
}

/// Semi-fungible collection of alice (salt 3) holding 1000 units of item 7.
fn stack(f: &mut Fx) -> [u8; 32] {
    let mut c = vec![3u8; 32];
    c.push(nfts::FLAG_SEMI_FUNGIBLE);
    c.extend(0u16.to_le_bytes());
    c.extend([0u8; 32]);
    c.push(4);
    c.extend(b"Gear");
    direct(f, 1, nft(nfts::methods::CREATE_COLLECTION, c));
    let coll = nfts::collection_id(&f.a.addr, &[3; 32]);
    let mut m = coll.to_vec();
    m.extend(f.a.addr.0);
    m.extend(7u64.to_le_bytes());
    m.extend(1000u128.to_le_bytes());
    m.extend([0u8; 32]);
    direct(f, 1, nft(nfts::methods::MINT_TO, m));
    coll
}

fn item_transfer(coll: &[u8; 32], to: &Address, amount: u128) -> Action {
    let mut v = coll.to_vec();
    v.extend(7u64.to_le_bytes());
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    nft(nfts::methods::TRANSFER, v)
}

fn offer(salt: u8, give: &[u8], taker: &Address) -> Action {
    let mut v = vec![salt; 32];
    v.extend(give);
    v.push(3); // want 1 base unit of BBC
    v.extend(1u128.to_le_bytes());
    v.extend(taker.0);
    v.extend(900u64.to_le_bytes());
    nft(nfts::methods::OFFER, v)
}

fn give_item(coll: &[u8; 32], amount: u128) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(coll);
    v.extend(7u64.to_le_bytes());
    v.extend(amount.to_le_bytes());
    v
}

fn give_token(id: &[u8; 32], amount: u128) -> Vec<u8> {
    let mut v = vec![1];
    v.extend(id);
    v.extend(amount.to_le_bytes());
    v
}

fn item_balance(s: &MemoryState, owner: &Address, coll: &[u8; 32]) -> u128 {
    s.storage(
        &native_module_address(modules::NFTS),
        &nfts::holding_key(owner, coll, 7),
    )
    .map(|b| u128::from_le_bytes(b[..16].try_into().unwrap()))
    .unwrap_or(0)
}

/// Semi-fungible collection of alice (`salt`) holding `n` units each of items 7 and 8.
fn stack_salt(f: &mut Fx, salt: u8, n: u128) -> [u8; 32] {
    let mut c = vec![salt; 32];
    c.push(nfts::FLAG_SEMI_FUNGIBLE);
    c.extend(0u16.to_le_bytes());
    c.extend([0u8; 32]);
    c.push(4);
    c.extend(b"Gear");
    direct(f, 1, nft(nfts::methods::CREATE_COLLECTION, c));
    let coll = nfts::collection_id(&f.a.addr, &[salt; 32]);
    for id in [7u64, 8] {
        let mut m = coll.to_vec();
        m.extend(f.a.addr.0);
        m.extend(id.to_le_bytes());
        m.extend(n.to_le_bytes());
        m.extend([0u8; 32]);
        direct(f, 1, nft(nfts::methods::MINT_TO, m));
    }
    coll
}

fn item_transfer_id(coll: &[u8; 32], id: u64, to: &Address, amount: u128) -> Action {
    let mut v = coll.to_vec();
    v.extend(id.to_le_bytes());
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    nft(nfts::methods::TRANSFER, v)
}

fn coll_of(salt: u8) -> [u8; 32] {
    nfts::collection_id(&user(1).addr, &[salt; 32])
}

/// Two collections, two caps: spending one never consumes the other, ids within one
/// collection share its cap, and a third collection without a cap is untouchable.
#[test]
fn mixed_collections_have_independent_caps() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_recipient(&BOB),
        scope_item_cap(&coll_of(3), 5),
        scope_item_cap(&coll_of(4), 2),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let a = stack_salt(&mut f, 3, 100);
    let b = stack_salt(&mut f, 4, 100);
    let c = stack_salt(&mut f, 5, 100);
    ex_ok(&mut f, 2, &item_transfer_id(&a, 7, &BOB, 3));
    ex_ok(&mut f, 2, &item_transfer_id(&a, 8, &BOB, 2));
    let e = ex_rej(&mut f, 2, &item_transfer_id(&a, 8, &BOB, 1));
    assert_eq!(
        e,
        TxError::Session(SessionError::CapExceeded),
        "ids share a cap"
    );
    ex_ok(&mut f, 2, &item_transfer_id(&b, 7, &BOB, 2));
    let e = ex_rej(&mut f, 2, &item_transfer_id(&b, 8, &BOB, 1));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    let e = ex_rej(&mut f, 2, &item_transfer_id(&c, 7, &BOB, 1));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
}

/// A second ItemCap for the same collection (to double the allowance) is refused at
/// GRANT, as is a zero cap.
#[test]
fn duplicate_or_zero_item_caps_are_refused_at_grant() {
    for scopes in [
        vec![
            scope_module(modules::NFTS, nfts::methods::TRANSFER),
            scope_item_cap(&gear(), 5),
            scope_item_cap(&gear(), 6),
        ],
        vec![
            scope_module(modules::NFTS, nfts::methods::TRANSFER),
            scope_item_cap(&gear(), 0),
        ],
    ] {
        let a = user(1);
        let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
        let mut s = funded(&[&a]);
        let g = native(
            modules::AUTH,
            session::methods::GRANT,
            grant_args(1, &key.public_key(), 500, 5, u128::MAX, &scopes),
        );
        let r = apply_tx(&mut s, &env(1), &sign(&a, &body(a.addr, 0, g), true));
        assert!(
            r.as_ref()
                .map(|r| r.status != TxStatus::Success)
                .unwrap_or(true),
            "grant accepted: {r:?}"
        );
    }
}

/// INFO (design): caps are fixed windows of `period_blocks`, so a key can move 2x cap
/// in two consecutive blocks straddling a boundary, never more.
#[test]
fn period_boundary_allows_at_most_two_caps_back_to_back() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_recipient(&BOB),
        scope_item_cap(&coll_of(3), 5),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let a = stack_salt(&mut f, 3, 100);
    ex_ok(&mut f, 99, &item_transfer_id(&a, 7, &BOB, 5));
    ex_ok(&mut f, 100, &item_transfer_id(&a, 7, &BOB, 5));
    let e = ex_rej(&mut f, 100, &item_transfer_id(&a, 7, &BOB, 1));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    assert_eq!(item_balance(&f.s, &BOB, &a), 10);
}

/// OFFER charges its give side when made; cancelling does not refund the cap, so
/// offer/cancel/re-offer cannot launder more than the cap in a period.
#[test]
fn offer_cancel_reoffer_is_charged_each_time() {
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::OFFER),
        scope_module(modules::NFTS, nfts::methods::CANCEL_OFFER),
        scope_recipient(&BOB),
        scope_item_cap(&coll_of(3), 1),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let a = stack_salt(&mut f, 3, 100);
    ex_ok(&mut f, 2, &offer(1, &give_item(&a, 1), &BOB));
    let oid = nfts::offer_id(&f.a.addr, &[1; 32]);
    ex_ok(&mut f, 2, &nft(nfts::methods::CANCEL_OFFER, oid.to_vec()));
    let e = ex_rej(&mut f, 2, &offer(2, &give_item(&a, 1), &BOB));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    // Next period it is available again.
    ex_ok(&mut f, 100, &offer(2, &give_item(&a, 1), &BOB));
}

/// LOCK needs an ItemCap for the collection but charges 0 units against it.
#[test]
fn lock_needs_item_cap_and_charges_nothing() {
    let lock = |coll: &[u8; 32], id: u64| {
        let mut l = coll.to_vec();
        l.extend(id.to_le_bytes());
        l.extend(BOB.0);
        l.extend(400u64.to_le_bytes());
        nft(nfts::methods::LOCK, l)
    };
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::LOCK),
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_recipient(&BOB),
        scope_item_cap(&coll_of(3), 1),
    ];
    let mut f = fx(500, 50, u128::MAX, &scopes);
    let a = stack_salt(&mut f, 3, 100);
    let other = stack_salt(&mut f, 4, 100);
    let e = ex_rej(&mut f, 2, &lock(&other, 7));
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
    ex_ok(&mut f, 2, &lock(&a, 7));
    // The full cap (1) is still available after the lock.
    ex_ok(&mut f, 2, &item_transfer_id(&a, 8, &BOB, 1));
    let e = ex_rej(&mut f, 2, &item_transfer_id(&a, 8, &BOB, 1));
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
}

/// ACCEPT_OFFER (which would move the session account's want-side BBC/tokens) cannot
/// be granted.
#[test]
fn accept_offer_cannot_be_granted() {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
    let mut s = funded(&[&a]);
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(
            1,
            &key.public_key(),
            500,
            5,
            u128::MAX,
            &[scope_module(modules::NFTS, nfts::methods::ACCEPT_OFFER)],
        ),
    );
    let r = apply_tx(&mut s, &env(1), &sign(&a, &body(a.addr, 0, g), true));
    assert!(
        r.as_ref()
            .map(|r| r.status != TxStatus::Success)
            .unwrap_or(true),
        "{r:?}"
    );
}

/// W3-14: `transfer_gas` is the exact executed gas of a real ML-DSA-65 transfer, first
/// spend (177,848) and later (106,552), independent of field values and of whether
/// the recipient exists.
#[test]
fn estimate_transfer_gas_is_exact() {
    let first = bbc_rpc::fees::transfer_gas(&params(), true);
    let later = bbc_rpc::fees::transfer_gas(&params(), false);
    assert_eq!((first, later), (177_848, 106_552));
    let u3 = user(3);
    let mut s = funded(&[&u3]);
    let b0 = TxBody {
        valid_until: u64::MAX,
        ..body(
            u3.addr,
            0,
            transfer(Address([0x3c; 32]), 123_456_789_012_345),
        )
    };
    let r = ok(&mut s, 1, &sign(&u3, &b0, true));
    assert_eq!(r.gas_used, first);
    let b1 = body(u3.addr, 1, transfer(Address([0x3c; 32]), 1));
    let r = ok(&mut s, 1, &sign(&u3, &b1, false));
    assert_eq!(r.gas_used, later);
    let b2 = body(u3.addr, 2, transfer(BOB, u128::from(u64::MAX)));
    let r = ok(&mut s, 1, &sign(&u3, &b2, false));
    assert_eq!(r.gas_used, later);
}

/// Positive control for the GRANT-refusal tests: the same setup with valid scopes works.
#[test]
fn grant_control_valid_scopes_succeed() {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
    let mut s = funded(&[&a]);
    let scopes = [
        scope_module(modules::NFTS, nfts::methods::TRANSFER),
        scope_item_cap(&gear(), 5),
    ];
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(1, &key.public_key(), 500, 5, u128::MAX, &scopes),
    );
    ok(&mut s, 1, &sign(&a, &body(a.addr, 0, g), true));
}

mod node_rpc {
    use bbc_crypto::sig::{SigScheme, contexts, signing::MlDsa65Keypair};
    use bbc_node::NodeConfig;
    use bbc_node::node::Node;
    use bbc_node::rpc::NodeBackend;
    use bbc_rpc::api::{Api, ApiConfig, Caller};
    use bbc_rpc::jsonrpc;
    use bbc_types::encode::Canonical;
    use bbc_types::{Action, Address, Network, SignedTx, TxBody, Witness};
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn signed(n: &Node, kp: &MlDsa65Keypair, from: Address, gas: u64, action: Action) -> SignedTx {
        let (p, g) = {
            let c = n.chain.lock().unwrap();
            (c.params().clone(), c.genesis_id())
        };
        let body = TxBody {
            chain_id: p.chain_id,
            sender: from,
            nonce: 0,
            valid_until: 1_000_000,
            gas_limit: gas,
            max_fee_per_gas: p.min_base_fee * 4 + 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            action,
            max_storage_deposit: 10u128.pow(22),
        };
        let sig = kp
            .sign_deterministic(body.signing_message(&g).as_bytes(), contexts::TX)
            .unwrap();
        SignedTx {
            body,
            witness: Witness {
                scheme: 1,
                public_key: Some(kp.public_key()),
                signature: sig,
            },
        }
    }

    fn rpc(a: &Api, method: &str, params: Value) -> Value {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let r = jsonrpc::handle(a, body.to_string().as_bytes(), Caller::default()).unwrap();
        r.get("result").unwrap_or_else(|| panic!("{r}")).clone()
    }

    /// W3R3-c (fixed; was a LOW finding): `bbc_estimateFee` with a `tx` above
    /// `rpc_simulate_gas_cap` returns the refusal (`storage_deposit_error`, no
    /// `storage_deposit_needed`) instead of a silent `"0"`; under the cap it still
    /// reports a non-zero deposit and no error.
    #[tokio::test]
    async fn estimate_fee_over_cap_returns_the_refusal_not_zero_deposit() {
        let kp = MlDsa65Keypair::from_seed(&[41; 32]);
        let addr = Address::from_public_key(SigScheme::MlDsa65, &kp.public_key());
        let cfg = NodeConfig {
            p2p_bind: "127.0.0.1:0".parse().unwrap(),
            rpc: false,
            node_key_seed: Some(hex::encode([98u8; 32])), // public test constant
            genesis_alloc: vec![(
                addr.encode(Network::Regtest),
                "1000000000000000000000000".into(),
            )],
            rpc_simulate_gas_cap: 1_000_000,
            ..NodeConfig::default()
        };
        let n = Node::new(cfg).unwrap();
        let api = Api::new(Arc::new(NodeBackend::new(n.clone())), ApiConfig::default());
        let create = super::native(
            bbc_runtime::modules::TOKENS,
            bbc_runtime::native::tokens::methods::CREATE,
            super::create_token_args(9, 1_000),
        );
        let under = signed(&n, &kp, addr, 900_000, create.clone());
        let over = signed(&n, &kp, addr, 2_000_000, create);
        let hex_of = |t: &SignedTx| hex::encode(t.to_canonical_bytes());
        let e_under = rpc(&api, "bbc_estimateFee", json!({"tx": hex_of(&under)}));
        let d_under: u128 = e_under["storage_deposit_needed"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(d_under > 0, "{e_under}");
        let s_over = rpc(&api, "bbc_simulate", json!({"tx": hex_of(&over)}));
        assert_eq!(s_over["error"]["reason"], "GasAboveSimulateCap", "{s_over}");
        let e_over = rpc(&api, "bbc_estimateFee", json!({"tx": hex_of(&over)}));
        assert!(e_over.get("storage_deposit_needed").is_none(), "{e_over}");
        assert_eq!(
            e_over["storage_deposit_error"]["reason"], "GasAboveSimulateCap",
            "{e_over}"
        );
        assert!(e_under.get("storage_deposit_error").is_none(), "{e_under}");
    }

    /// W3R3-b (fixed; was a LOW-MED finding): `bbc_estimateFee` with a `tx` runs the same
    /// dry run as `bbc_simulate`, so it is charged the same 10 rate tokens (a request
    /// without `tx` stays 1). Named and positional params, REST-style batches.
    #[test]
    fn estimate_fee_with_tx_costs_like_simulate() {
        let est = bbc_rpc::method("bbc_estimateFee").unwrap().cost;
        let sim = bbc_rpc::method("bbc_simulate").unwrap().cost;
        assert_eq!((est, sim), (1, 10));
        let cost = |v: Value| {
            let body = v.to_string();
            jsonrpc::cost(&jsonrpc::parse(body.as_bytes()).unwrap())
        };
        let req = |params: Value| json!({"jsonrpc":"2.0","id":1,"method":"bbc_estimateFee","params":params});
        assert_eq!(cost(req(json!({}))), 1);
        assert_eq!(cost(req(json!({"gas_limit": 21000}))), 1);
        assert_eq!(cost(req(json!({"tx": "00"}))), sim);
        assert_eq!(cost(req(json!([null, "00"]))), sim);
        assert_eq!(cost(req(json!([21000]))), 1);
        assert_eq!(
            cost(json!([req(json!({"tx": "00"})), req(json!({}))])),
            sim + 1
        );
    }
}
