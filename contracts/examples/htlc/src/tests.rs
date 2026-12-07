//! Native unit tests on a mock chain: escrow accounting, every rejection path,
//! reentrancy through the payout hook, and a property test over random operation
//! sequences (balances conserve; escrow always equals the sum of active swaps).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_contract_sdk::abi::status;
use bbc_contract_sdk::mock::MockHost;
use std::collections::BTreeMap;

const C: Addr = [0xC0; 32];
const ALICE: Addr = [1; 32];
const BOB: Addr = [2; 32];
const EVE: Addr = [3; 32];
const TOK: [u8; 32] = [0x70; 32];
const FROZ: [u8; 32] = [0x71; 32];
const SECRET: [u8; 32] = [0x5e; 32];

type Entry = fn(&mut Chain) -> Result<()>;

/// What the payout hook does when the contract sends BBC: re-enter `entry` as `caller`.
#[derive(Clone)]
struct Reenter {
    caller: Addr,
    input: Vec<u8>,
    entry: Entry,
}

/// Mock chain: the contract's storage/events in `m`, plus BBC and native-token ledgers
/// for every account (the contract is `C`), with all-or-nothing runs.
#[derive(Clone, Default)]
struct Chain {
    m: MockHost,
    bbc: BTreeMap<Addr, u128>,
    tok: BTreeMap<([u8; 32], Addr), u128>,
    allow: BTreeMap<([u8; 32], Addr, Addr), u128>,
    freezable: Vec<[u8; 32]>,
    reenter: Option<Reenter>,
    reentry_results: Vec<Result<()>>,
    native_ret: Vec<u8>,
}

impl Chain {
    fn new() -> Chain {
        let mut c = Chain::default();
        c.m.this = C;
        c.m.height = 100;
        c.m.timestamp = 1_000_000;
        for a in [ALICE, BOB, EVE] {
            c.bbc.insert(a, 1_000_000);
            c.tok.insert((TOK, a), 1_000);
            c.tok.insert((FROZ, a), 1_000);
        }
        c.freezable.push(FROZ);
        c
    }
    fn run(&mut self, caller: Addr, value: u128, input: &[u8], f: Entry) -> Result<Vec<u8>> {
        let snap = self.clone();
        self.m.caller = caller;
        self.m.input = input.to_vec();
        self.m.value = value;
        self.m.ret.clear();
        let res = (|| {
            let b = self.bbc.entry(caller).or_default();
            *b = b
                .checked_sub(value)
                .ok_or(Error::Host(status::INSUFFICIENT_FUNDS))?;
            *self.bbc.entry(C).or_default() += value;
            f(self)
        })();
        match res {
            Ok(()) => Ok(core::mem::take(&mut self.m.ret)),
            Err(e) => {
                *self = snap;
                Err(e)
            }
        }
    }
    fn bal(&self, a: &Addr) -> u128 {
        self.bbc.get(a).copied().unwrap_or(0)
    }
    fn tbal(&self, t: &[u8; 32], a: &Addr) -> u128 {
        self.tok.get(&(*t, *a)).copied().unwrap_or(0)
    }
    fn approve(&mut self, t: [u8; 32], owner: Addr, amount: u128) {
        self.allow.insert((t, owner, C), amount);
    }
    fn active(&self) -> Vec<Swap> {
        self.m
            .storage
            .iter()
            .filter(|(k, _)| k.first() == Some(&b'S'))
            .map(|(_, v)| Swap::decode(v).unwrap())
            .collect()
    }
    /// Escrow equals the sum of active swaps; total BBC and token supply conserve.
    fn check_invariants(&self, total_bbc: u128, total_tok: u128) {
        let act = self.active();
        assert_eq!(self.bal(&C), act.iter().map(|s| s.bbc_amount).sum::<u128>());
        let tok_escrow: u128 = act
            .iter()
            .filter(|s| s.token == TOK)
            .map(|s| s.token_amount)
            .sum();
        assert_eq!(self.tbal(&TOK, &C), tok_escrow);
        assert_eq!(self.bbc.values().sum::<u128>(), total_bbc);
        let t: u128 = self
            .tok
            .iter()
            .filter(|((t, _), _)| *t == TOK)
            .map(|(_, v)| *v)
            .sum();
        assert_eq!(t, total_tok);
    }
}

fn mv(
    map: &mut BTreeMap<([u8; 32], Addr), u128>,
    t: [u8; 32],
    from: Addr,
    to: Addr,
    a: u128,
) -> Result<()> {
    let f = map.entry((t, from)).or_default();
    *f = f.checked_sub(a).ok_or(Error::Host(status::NATIVE_FAILED))?;
    *map.entry((t, to)).or_default() += a;
    Ok(())
}

impl Host for Chain {
    fn input_len(&self) -> usize {
        self.m.input_len()
    }
    fn input(&self, buf: &mut [u8]) -> Result<usize> {
        self.m.input(buf)
    }
    fn set_return(&mut self, data: &[u8]) {
        self.m.set_return(data)
    }
    fn caller(&self) -> Addr {
        self.m.caller
    }
    fn self_address(&self) -> Addr {
        C
    }
    fn value(&self) -> u128 {
        self.m.value
    }
    fn block_height(&self) -> u64 {
        self.m.height
    }
    fn block_timestamp(&self) -> u64 {
        self.m.timestamp
    }
    fn storage_read(&self, key: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        self.m.storage_read(key, out)
    }
    fn storage_write(&mut self, key: &[u8], value: &[u8]) {
        self.m.storage_write(key, value)
    }
    fn storage_remove(&mut self, key: &[u8]) {
        self.m.storage_remove(key)
    }
    fn emit(&mut self, topic: &Topic, data: &[u8]) {
        self.m.emit(topic, data)
    }
    fn transfer(&mut self, to: &Addr, amount: u128) -> Result<()> {
        let c = self.bbc.entry(C).or_default();
        *c = c
            .checked_sub(amount)
            .ok_or(Error::Host(status::INSUFFICIENT_FUNDS))?;
        *self.bbc.entry(*to).or_default() += amount;
        // A hostile recipient re-enters while the payout is in flight.
        if let Some(r) = self.reenter.take() {
            let (caller, input, value) = (self.m.caller, self.m.input.clone(), self.m.value);
            self.m.caller = r.caller;
            self.m.input = r.input.clone();
            self.m.value = 0;
            let res = (r.entry)(self);
            self.reentry_results.push(res);
            (self.m.caller, self.m.input, self.m.value) = (caller, input, value);
        }
        Ok(())
    }
    fn call(&mut self, to: &Addr, v: u128, e: &[u8], a: &[u8], g: u64) -> Result<()> {
        self.m.call(to, v, e, a, g)
    }
    fn native(&mut self, module: u32, method: u32, args: &[u8]) -> Result<()> {
        assert_eq!(module, native::TOKENS);
        let t: [u8; 32] = args[..32].try_into().unwrap();
        self.native_ret.clear();
        let fail = Err(Error::Host(status::NATIVE_FAILED));
        match method {
            TOK_INFO => {
                if t != TOK && t != FROZ {
                    return fail;
                }
                let mut info = vec![0u8; 140];
                info[TOK_INFO_FLAGS_AT] = if self.freezable.contains(&t) { 3 } else { 1 };
                self.native_ret = info;
                Ok(())
            }
            TOK_TRANSFER => {
                let to: Addr = args[32..64].try_into().unwrap();
                let a = u128::from_le_bytes(args[64..80].try_into().unwrap());
                mv(&mut self.tok, t, C, to, a)
            }
            TOK_TRANSFER_FROM => {
                let owner: Addr = args[32..64].try_into().unwrap();
                let to: Addr = args[64..96].try_into().unwrap();
                let a = u128::from_le_bytes(args[96..112].try_into().unwrap());
                let al = self.allow.entry((t, owner, C)).or_default();
                if *al < a {
                    return fail;
                }
                *al -= a;
                mv(&mut self.tok, t, owner, to, a)
            }
            _ => fail,
        }
    }
    fn return_data(&self, buf: &mut [u8]) -> Result<usize> {
        let n = self.native_ret.len();
        buf.get_mut(..n)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(&self.native_ret);
        Ok(n)
    }
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        self.m.hash(data)
    }
}

struct L {
    recipient: Addr,
    hashlock: [u8; 32],
    alg: u8,
    kind: u8,
    timeout: u64,
    bbc: u128,
    token: [u8; 32],
    tamount: u128,
}

impl L {
    fn bbc(amount: u128) -> L {
        L {
            recipient: BOB,
            hashlock: digest(ALG_SHA3_256, &SECRET).unwrap(),
            alg: ALG_SHA3_256,
            kind: TIMEOUT_HEIGHT,
            timeout: 200,
            bbc: amount,
            token: [0; 32],
            tamount: 0,
        }
    }
    fn args(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(self.recipient);
        v.extend(self.hashlock);
        v.push(self.alg);
        v.push(self.kind);
        v.extend(self.timeout.to_le_bytes());
        v.extend(self.bbc.to_le_bytes());
        v.extend(self.token);
        v.extend(self.tamount.to_le_bytes());
        v
    }
}

fn do_lock(c: &mut Chain, from: Addr, l: &L) -> Result<[u8; 32]> {
    let out = c.run(from, l.bbc, &l.args(), lock)?;
    Ok(out.try_into().unwrap())
}

fn claim_args(id: &[u8; 32], pre: &[u8; 32]) -> Vec<u8> {
    [&id[..], &pre[..]].concat()
}

fn topics(c: &Chain) -> Vec<Topic> {
    c.m.events.iter().map(|(t, _)| *t).collect()
}

#[test]
fn digest_matches_reference_vectors() {
    // Independent implementations: Python hashlib.sha3_256 and EVM keccak256(bytes32(0)).
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(digest(ALG_SHA3_256, &[0; 32]).unwrap()),
        "9e6291970cb44dd94008c79bcaf9d86f18b4b49ba5b2a04781db7199ed3b9e4e"
    );
    let mut seq = [0u8; 32];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(
        hex(digest(ALG_SHA3_256, &seq).unwrap()),
        "050a48733bd5c2756ba95c5828cc83ee16fabcd3c086885b7744f84a0f9e0d94"
    );
    assert_eq!(
        hex(digest(ALG_KECCAK_256, &[0; 32]).unwrap()),
        "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
    );
    assert_eq!(digest(2, &[0; 32]), Err(Error::InvalidArgument));
}

#[test]
fn happy_path_claim_pays_recipient_and_publishes_preimage() {
    let mut c = Chain::new();
    let total = c.bbc.values().sum::<u128>();
    let id = do_lock(&mut c, ALICE, &L::bbc(500)).unwrap();
    assert_eq!(c.bal(&C), 500);
    assert_eq!(c.bal(&ALICE), 1_000_000 - 500);
    let rec = c.run(EVE, 0, &id, get).unwrap();
    let s = Swap::decode(&rec).unwrap();
    assert_eq!((s.sender, s.recipient, s.bbc_amount), (ALICE, BOB, 500));
    assert_eq!(c.m.events[0].0, LOCKED);
    assert_eq!(&c.m.events[0].1[..32], &id);
    assert_eq!(&c.m.events[0].1[32..], &rec[..]);
    c.run(BOB, 0, &claim_args(&id, &SECRET), claim).unwrap();
    assert_eq!(c.bal(&BOB), 1_000_000 + 500);
    assert_eq!(c.bal(&C), 0);
    let (t, d) = c.m.events.last().unwrap();
    assert_eq!(*t, CLAIMED);
    assert_eq!(d[..], [&id[..], &BOB[..], &SECRET[..]].concat()[..]);
    // Record gone (its deposit refunds to the recorded payer on chain).
    assert!(c.active().is_empty());
    assert_eq!(c.run(EVE, 0, &id, get), Err(Error::NotFound));
    c.check_invariants(total, 3_000);
}

#[test]
fn happy_path_keccak_with_bbc_and_token_legs() {
    let mut c = Chain::new();
    let mut l = L::bbc(7);
    l.alg = ALG_KECCAK_256;
    l.hashlock = digest(ALG_KECCAK_256, &SECRET).unwrap();
    l.token = TOK;
    l.tamount = 250;
    c.approve(TOK, ALICE, 250);
    let id = do_lock(&mut c, ALICE, &l).unwrap();
    assert_eq!((c.tbal(&TOK, &ALICE), c.tbal(&TOK, &C)), (750, 250));
    c.check_invariants(3_000_000, 3_000);
    // The SHA3 preimage relation does not hold for a Keccak lock.
    let sha = digest(ALG_SHA3_256, &SECRET).unwrap();
    assert_ne!(sha, l.hashlock);
    c.run(BOB, 0, &claim_args(&id, &SECRET), claim).unwrap();
    assert_eq!((c.tbal(&TOK, &BOB), c.tbal(&TOK, &C)), (1_250, 0));
    assert_eq!(c.bal(&BOB), 1_000_007);
    c.check_invariants(3_000_000, 3_000);
}

#[test]
fn token_only_lock_and_refund() {
    let mut c = Chain::new();
    let mut l = L::bbc(0);
    l.token = TOK;
    l.tamount = 10;
    c.approve(TOK, ALICE, 10);
    let id = do_lock(&mut c, ALICE, &l).unwrap();
    c.m.height = 200;
    c.run(ALICE, 0, &id, refund).unwrap();
    assert_eq!(c.tbal(&TOK, &ALICE), 1_000);
    assert_eq!(topics(&c).last(), Some(&REFUNDED));
    c.check_invariants(3_000_000, 3_000);
}

#[test]
fn wrong_preimage_is_rejected_and_changes_nothing() {
    let mut c = Chain::new();
    let id = do_lock(&mut c, ALICE, &L::bbc(500)).unwrap();
    let before = (c.bbc.clone(), c.m.storage.clone(), c.m.events.len());
    for bad in [
        [0u8; 32],
        [0x5f; 32],
        digest(ALG_SHA3_256, &SECRET).unwrap(),
    ] {
        assert_eq!(
            c.run(BOB, 0, &claim_args(&id, &bad), claim),
            Err(Error::InvalidArgument)
        );
    }
    // Short / long input.
    assert_eq!(c.run(BOB, 0, &id, claim), Err(Error::Decode));
    let mut long = claim_args(&id, &SECRET);
    long.push(0);
    assert_eq!(c.run(BOB, 0, &long, claim), Err(Error::BufferTooSmall));
    assert_eq!(
        (c.bbc.clone(), c.m.storage.clone(), c.m.events.len()),
        before
    );
}

#[test]
fn double_claim_and_claim_after_refund_fail() {
    let mut c = Chain::new();
    let id = do_lock(&mut c, ALICE, &L::bbc(500)).unwrap();
    c.run(BOB, 0, &claim_args(&id, &SECRET), claim).unwrap();
    assert_eq!(
        c.run(BOB, 0, &claim_args(&id, &SECRET), claim),
        Err(Error::NotFound)
    );
    c.m.height = 500;
    assert_eq!(c.run(ALICE, 0, &id, refund), Err(Error::NotFound));
    // The other order.
    let id2 = do_lock(&mut c, ALICE, &{
        let mut l = L::bbc(9);
        l.timeout = 600;
        l
    })
    .unwrap();
    c.m.height = 600;
    c.run(ALICE, 0, &id2, refund).unwrap();
    assert_eq!(c.run(ALICE, 0, &id2, refund), Err(Error::NotFound));
    c.m.height = 0; // even if the clock could go back
    assert_eq!(
        c.run(BOB, 0, &claim_args(&id2, &SECRET), claim),
        Err(Error::NotFound)
    );
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn claim_window_ends_exactly_at_the_timeout() {
    for kind in [TIMEOUT_HEIGHT, TIMEOUT_TIMESTAMP] {
        let mut c = Chain::new();
        let mut l = L::bbc(5);
        l.kind = kind;
        l.timeout = if kind == TIMEOUT_HEIGHT {
            200
        } else {
            1_000_600
        };
        let id = do_lock(&mut c, ALICE, &l).unwrap();
        let set = |c: &mut Chain, t: u64| {
            if kind == TIMEOUT_HEIGHT {
                c.m.height = t
            } else {
                c.m.timestamp = t
            }
        };
        set(&mut c, l.timeout);
        assert_eq!(
            c.run(BOB, 0, &claim_args(&id, &SECRET), claim),
            Err(Error::InvalidState),
            "kind {kind}"
        );
        set(&mut c, l.timeout + 1_000);
        assert_eq!(
            c.run(BOB, 0, &claim_args(&id, &SECRET), claim),
            Err(Error::InvalidState)
        );
        set(&mut c, l.timeout - 1);
        c.run(BOB, 0, &claim_args(&id, &SECRET), claim).unwrap();
    }
}

#[test]
fn refund_only_from_the_timeout_and_only_by_the_sender() {
    for kind in [TIMEOUT_HEIGHT, TIMEOUT_TIMESTAMP] {
        let mut c = Chain::new();
        let mut l = L::bbc(5);
        l.kind = kind;
        l.timeout = if kind == TIMEOUT_HEIGHT {
            200
        } else {
            1_000_600
        };
        let id = do_lock(&mut c, ALICE, &l).unwrap();
        let set = |c: &mut Chain, t: u64| {
            if kind == TIMEOUT_HEIGHT {
                c.m.height = t
            } else {
                c.m.timestamp = t
            }
        };
        set(&mut c, l.timeout - 1);
        assert_eq!(c.run(ALICE, 0, &id, refund), Err(Error::InvalidState));
        set(&mut c, l.timeout);
        for other in [BOB, EVE, C] {
            assert_eq!(c.run(other, 0, &id, refund), Err(Error::Unauthorized));
        }
        c.run(ALICE, 0, &id, refund).unwrap();
        assert_eq!(c.bal(&ALICE), 1_000_000);
    }
}

#[test]
fn only_the_recipient_can_claim_even_with_the_secret() {
    let mut c = Chain::new();
    let id = do_lock(&mut c, ALICE, &L::bbc(5)).unwrap();
    // A front-runner who copied the preimage from the mempool gains nothing.
    for other in [ALICE, EVE, C] {
        assert_eq!(
            c.run(other, 0, &claim_args(&id, &SECRET), claim),
            Err(Error::Unauthorized)
        );
    }
    c.run(BOB, 0, &claim_args(&id, &SECRET), claim).unwrap();
}

#[test]
fn reentrant_claim_and_refund_during_payout_find_nothing() {
    for (is_claim, entry, caller) in [(true, claim as Entry, BOB), (false, refund as Entry, ALICE)]
    {
        let mut c = Chain::new();
        let id = do_lock(&mut c, ALICE, &L::bbc(500)).unwrap();
        let _ = do_lock(&mut c, EVE, &L::bbc(1_000)).unwrap(); // other escrow in the pot
        let total = c.bbc.values().sum::<u128>();
        let input = if is_claim {
            claim_args(&id, &SECRET)
        } else {
            c.m.height = 200;
            id.to_vec()
        };
        c.reenter = Some(Reenter {
            caller,
            input: input.clone(),
            entry,
        });
        c.run(caller, 0, &input, entry).unwrap();
        assert_eq!(c.reentry_results, vec![Err(Error::NotFound)]);
        // Paid exactly once; EVE's escrow untouched.
        assert_eq!(c.bal(&C), 1_000);
        c.check_invariants(total, 3_000);
    }
}

#[test]
fn lock_rejects_bad_parameters_atomically() {
    let mut c = Chain::new();
    let before = c.clone();
    let cases: Vec<(L, u128, Error)> = vec![
        (
            {
                let mut l = L::bbc(5);
                l.hashlock = [0; 32];
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.alg = 2;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.kind = 2;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.recipient = C;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.recipient = [0; 32];
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.recipient = ALICE;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.timeout = 100;
                l
            },
            5,
            Error::InvalidArgument,
        ), // == now
        (
            {
                let mut l = L::bbc(5);
                l.timeout = 99;
                l
            },
            5,
            Error::InvalidArgument,
        ), // past
        (
            {
                let mut l = L::bbc(5);
                l.timeout = 0;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.timeout = 100 + MAX_LOCK_BLOCKS + 1;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.kind = TIMEOUT_TIMESTAMP;
                l.timeout = 1_000_000;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (
            {
                let mut l = L::bbc(5);
                l.kind = TIMEOUT_TIMESTAMP;
                l.timeout = 1_000_000 + MAX_LOCK_SECS + 1;
                l
            },
            5,
            Error::InvalidArgument,
        ),
        (L::bbc(0), 0, Error::InvalidArgument), // zero value
        (L::bbc(5), 4, Error::InvalidArgument), // value mismatch
        (L::bbc(5), 6, Error::InvalidArgument),
        (
            {
                let mut l = L::bbc(5);
                l.token = TOK;
                l
            },
            5,
            Error::InvalidArgument,
        ), // token, no amount
        (
            {
                let mut l = L::bbc(5);
                l.tamount = 5;
                l
            },
            5,
            Error::InvalidArgument,
        ), // amount, no token
        (
            {
                let mut l = L::bbc(0);
                l.token = FROZ;
                l.tamount = 5;
                l
            },
            0,
            Error::InvalidArgument,
        ), // freezable
        (
            {
                let mut l = L::bbc(0);
                l.token = TOK;
                l.tamount = 5;
                l
            },
            0,
            Error::Host(status::NATIVE_FAILED),
        ), // no allowance
        (
            {
                let mut l = L::bbc(0);
                l.token = [9; 32];
                l.tamount = 5;
                l
            },
            0,
            Error::Host(status::NATIVE_FAILED),
        ), // unknown token
    ];
    c.approve(FROZ, ALICE, 5);
    for (i, (l, value, want)) in cases.iter().enumerate() {
        assert_eq!(
            c.run(ALICE, *value, &l.args(), lock),
            Err(*want),
            "case {i}"
        );
    }
    c.allow.clear();
    assert_eq!(
        c.m.storage, before.m.storage,
        "nothing written, nonce unchanged"
    );
    assert_eq!(c.bbc, before.bbc);
    assert_eq!(c.tok, before.tok);
    assert!(c.m.events.is_empty());
    // Trailing / short input.
    let mut a = L::bbc(5).args();
    a.push(0);
    assert_eq!(c.run(ALICE, 5, &a, lock), Err(Error::BufferTooSmall));
    assert_eq!(c.run(ALICE, 5, &a[..100], lock), Err(Error::Decode));
    // Longest allowed lock is accepted.
    let mut l = L::bbc(5);
    l.timeout = 100 + MAX_LOCK_BLOCKS;
    do_lock(&mut c, ALICE, &l).unwrap();
}

#[test]
fn ids_are_unique_per_sender_and_predictable_by_helper() {
    let mut c = Chain::new();
    let mut seen = std::collections::BTreeSet::new();
    for who in [ALICE, EVE] {
        for n in 0..5u64 {
            let mut q = who.to_vec();
            q.extend(n.to_le_bytes());
            let predicted = c.run(BOB, 0, &q, swap_id).unwrap();
            let nn = c.run(BOB, 0, &who, next_nonce).unwrap();
            assert_eq!(nn, n.to_le_bytes());
            // Same parameters every time: ids still differ.
            let id = do_lock(&mut c, who, &L::bbc(1)).unwrap();
            assert_eq!(predicted, id);
            assert!(seen.insert(id));
        }
    }
    assert_eq!(c.active().len(), 10);
    // Ids do not depend on the parameters, so an observer cannot pre-occupy one.
    assert_ne!(
        compute_id(&c, &ALICE, 0).unwrap(),
        compute_id(&c, &EVE, 0).unwrap()
    );
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Lock {
            who: u8,
            to: u8,
            bbc: u16,
            tok: u8,
            span: u8,
            ts: bool,
        },
        Claim {
            who: u8,
            idx: u8,
            good: bool,
        },
        Refund {
            who: u8,
            idx: u8,
        },
        Tick(u8),
    }

    fn addr(i: u8) -> Addr {
        [ALICE, BOB, EVE][usize::from(i % 3)]
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (
                any::<u8>(),
                any::<u8>(),
                any::<u16>(),
                any::<u8>(),
                any::<u8>(),
                any::<bool>()
            )
                .prop_map(|(who, to, bbc, tok, span, ts)| Op::Lock {
                    who,
                    to,
                    bbc,
                    tok,
                    span,
                    ts
                }),
            (any::<u8>(), any::<u8>(), any::<bool>()).prop_map(|(who, idx, good)| Op::Claim {
                who,
                idx,
                good
            }),
            (any::<u8>(), any::<u8>()).prop_map(|(who, idx)| Op::Refund { who, idx }),
            any::<u8>().prop_map(Op::Tick),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]
        #[test]
        fn escrow_conserves_and_matches_active_swaps(ops in proptest::collection::vec(op(), 1..40)) {
            let mut c = Chain::new();
            for a in [ALICE, BOB, EVE] {
                c.approve(TOK, a, u128::MAX);
            }
            let (tb, tt) = (c.bbc.values().sum::<u128>(), 3_000u128);
            let mut ids: Vec<([u8; 32], Swap)> = Vec::new();
            let mut settled = std::collections::BTreeSet::new();
            for o in ops {
                match o {
                    Op::Lock { who, to, bbc, tok, span, ts } => {
                        let mut l = L::bbc(u128::from(bbc));
                        l.recipient = addr(to);
                        l.kind = if ts { TIMEOUT_TIMESTAMP } else { TIMEOUT_HEIGHT };
                        let now = if ts { c.m.timestamp } else { c.m.height };
                        l.timeout = now + u64::from(span);
                        if tok % 2 == 1 {
                            l.token = TOK;
                            l.tamount = u128::from(tok);
                        }
                        let from = addr(who);
                        let valid = span > 0 && l.recipient != from && (bbc > 0 || l.tamount > 0)
                            && c.bal(&from) >= l.bbc && c.tbal(&TOK, &from) >= l.tamount;
                        let r = do_lock(&mut c, from, &l);
                        prop_assert_eq!(r.is_ok(), valid);
                        if let Ok(id) = r {
                            ids.push((id, Swap::decode(&c.run(EVE, 0, &id, get).unwrap()).unwrap()));
                        }
                    }
                    Op::Claim { who, idx, good } if !ids.is_empty() => {
                        let (id, s) = ids[usize::from(idx) % ids.len()];
                        let pre = if good { SECRET } else { [idx; 32] };
                        let r = c.run(addr(who), 0, &claim_args(&id, &pre), claim);
                        let now = if s.timeout_kind == TIMEOUT_HEIGHT { c.m.height } else { c.m.timestamp };
                        let ok = !settled.contains(&id) && addr(who) == s.recipient
                            && now < s.timeout && pre == SECRET;
                        prop_assert_eq!(r.is_ok(), ok);
                        if ok { settled.insert(id); }
                    }
                    Op::Refund { who, idx } if !ids.is_empty() => {
                        let (id, s) = ids[usize::from(idx) % ids.len()];
                        let r = c.run(addr(who), 0, &id, refund);
                        let now = if s.timeout_kind == TIMEOUT_HEIGHT { c.m.height } else { c.m.timestamp };
                        let ok = !settled.contains(&id) && addr(who) == s.sender && now >= s.timeout;
                        prop_assert_eq!(r.is_ok(), ok);
                        if ok { settled.insert(id); }
                    }
                    Op::Tick(d) => {
                        c.m.height += u64::from(d % 8);
                        c.m.timestamp += u64::from(d);
                    }
                    _ => {}
                }
                c.check_invariants(tb, tt);
                prop_assert_eq!(c.active().len(), ids.len() - settled.len());
            }
        }
    }
}
