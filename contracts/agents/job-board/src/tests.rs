//! Native tests: escrow accounting, every rejection path, named adversarial cases,
//! reentrancy on payout, and a property test that BBC/token supply is conserved.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::{Chain, Reenter};
use bbc_contract_sdk::Error;

const C: Addr = [0xC0; 32];
const POSTER: Addr = [1; 32];
const WORKER: Addr = [2; 32];
const ARB: Addr = [3; 32];
const EVE: Addr = [4; 32];
const TOK: [u8; 32] = [0x70; 32];
const FROZ: [u8; 32] = [0x71; 32];
const SPEC: [u8; 32] = [0xAA; 32];
const DELIV: [u8; 32] = [0xBB; 32];

fn setup() -> Chain {
    let mut c = Chain::new(C);
    for a in [POSTER, WORKER, ARB, EVE] {
        c.fund(a, 1_000_000);
        c.fund_tok(TOK, a, 1_000);
        c.fund_tok(FROZ, a, 1_000);
    }
    c.freezable.push(FROZ);
    c.run(POSTER, 0, &c::ZERO, init).unwrap();
    c
}

struct Post {
    worker: Addr,
    arbiter: Addr,
    deadline: u64,
    review: u64,
    bbc: u128,
    token: [u8; 32],
    tok: u128,
}

impl Post {
    fn bbc(bbc: u128) -> Self {
        Self {
            worker: c::ZERO,
            arbiter: c::ZERO,
            deadline: 200,
            review: 10,
            bbc,
            token: c::ZERO,
            tok: 0,
        }
    }
    fn args(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(SPEC);
        v.extend(self.worker);
        v.extend(self.arbiter);
        v.extend(self.deadline.to_le_bytes());
        v.extend(self.review.to_le_bytes());
        v.extend(self.bbc.to_le_bytes());
        v.extend(self.token);
        v.extend(self.tok.to_le_bytes());
        v
    }
}

fn do_post(c: &mut Chain, p: &Post) -> [u8; 32] {
    if p.tok != 0 {
        c.approve(p.token, POSTER, C, p.tok);
    }
    let id = c.run(POSTER, p.bbc, &p.args(), post).unwrap();
    id.try_into().unwrap()
}

fn id_arg(id: &[u8; 32]) -> Vec<u8> {
    id.to_vec()
}

#[test]
fn happy_path_approve_pays_worker() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(500));
    assert_eq!(c.bal(&C), 500);
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.run(POSTER, 0, &id_arg(&id), approve).unwrap();
    assert_eq!(c.bal(&WORKER), 1_000_500);
    assert_eq!(c.bal(&C), 0);
    assert_eq!(c.run(POSTER, 0, &id_arg(&id), get), Err(Error::NotFound));
}

#[test]
fn token_and_bbc_escrow() {
    let mut c = setup();
    let mut p = Post::bbc(100);
    p.token = TOK;
    p.tok = 40;
    let id = do_post(&mut c, &p);
    assert_eq!(c.tbal(&TOK, &C), 40);
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.run(POSTER, 0, &id_arg(&id), approve).unwrap();
    assert_eq!(c.tbal(&TOK, &WORKER), 1_040);
    assert_eq!(c.tbal(&TOK, &C), 0);
}

#[test]
fn auto_release_after_review_window() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(50));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    assert_eq!(
        c.run(EVE, 0, &id_arg(&id), auto_release),
        Err(Error::InvalidState)
    );
    c.m.height = 110;
    c.run(EVE, 0, &id_arg(&id), auto_release).unwrap();
    assert_eq!(c.bal(&WORKER), 1_000_050);
}

#[test]
fn dispute_and_split() {
    let mut c = setup();
    let mut p = Post::bbc(1000);
    p.arbiter = ARB;
    let id = do_post(&mut c, &p);
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.run(POSTER, 0, &id_arg(&id), dispute).unwrap();
    let mut res = id.to_vec();
    res.extend(2500u16.to_le_bytes());
    c.run(ARB, 0, &res, resolve).unwrap();
    assert_eq!(c.bal(&WORKER), 1_000_250);
    assert_eq!(c.bal(&POSTER), 1_000_000 - 1000 + 750);
}

#[test]
fn cancel_abandon_expire() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(10));
    c.run(POSTER, 0, &id_arg(&id), cancel).unwrap();
    assert_eq!(c.bal(&POSTER), 1_000_000);

    let id = do_post(&mut c, &Post::bbc(10));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    c.run(WORKER, 0, &id_arg(&id), abandon).unwrap();
    assert_eq!(c.bal(&POSTER), 1_000_000);

    let id = do_post(&mut c, &Post::bbc(10));
    c.m.height = 200;
    c.run(EVE, 0, &id_arg(&id), expire).unwrap();
    assert_eq!(c.bal(&POSTER), 1_000_000);
}

// --- named adversarial tests, one per threat ---

#[test]
fn t_jb_1_reentrancy_on_payout_cannot_double_claim() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(80));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.reenter = Some(Reenter {
        caller: POSTER,
        input: id.to_vec(),
        entry: approve,
    });
    c.run(POSTER, 0, &id_arg(&id), approve).unwrap();
    assert_eq!(c.reentry_results, vec![Err(Error::NotFound)]);
    assert_eq!(c.bal(&WORKER), 1_000_080);
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_jb_2_poster_cannot_cancel_after_submit() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(20));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    assert_eq!(
        c.run(POSTER, 0, &id_arg(&id), cancel),
        Err(Error::InvalidState)
    );
    assert_eq!(c.bal(&C), 20);
}

#[test]
fn t_jb_3_poster_reclaims_if_worker_never_submits() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(20));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    c.m.height = 200;
    assert_eq!(
        c.run(
            WORKER,
            0,
            &{
                let mut s = id.to_vec();
                s.extend(DELIV);
                s
            },
            submit
        ),
        Err(Error::InvalidState)
    );
    c.run(POSTER, 0, &id_arg(&id), expire).unwrap();
    assert_eq!(c.bal(&POSTER), 1_000_000);
}

#[test]
fn t_jb_4_second_approve_is_not_found() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(20));
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.run(POSTER, 0, &id_arg(&id), approve).unwrap();
    assert_eq!(
        c.run(POSTER, 0, &id_arg(&id), approve),
        Err(Error::NotFound)
    );
}

#[test]
fn t_jb_5_freezable_token_refused() {
    let mut c = setup();
    let mut p = Post::bbc(0);
    p.token = FROZ;
    p.tok = 5;
    c.approve(FROZ, POSTER, C, 5);
    assert_eq!(
        c.run(POSTER, 0, &p.args(), post),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn t_jb_6_arbiter_cannot_pay_self() {
    let mut c = setup();
    let mut p = Post::bbc(100);
    p.arbiter = ARB;
    let id = do_post(&mut c, &p);
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
    let mut sub = id.to_vec();
    sub.extend(DELIV);
    c.run(WORKER, 0, &sub, submit).unwrap();
    c.run(WORKER, 0, &id_arg(&id), dispute).unwrap();
    let mut res = id.to_vec();
    res.extend(10_000u16.to_le_bytes());
    assert_eq!(c.run(EVE, 0, &res, resolve), Err(Error::Unauthorized));
    c.run(ARB, 0, &res, resolve).unwrap();
    assert_eq!(c.bal(&ARB), 1_000_000);
    assert_eq!(c.bal(&WORKER), 1_000_100);
}

#[test]
fn t_jb_7_stranger_cannot_cancel_open_job() {
    let mut c = setup();
    let id = do_post(&mut c, &Post::bbc(15));
    assert_eq!(
        c.run(EVE, 0, &id_arg(&id), cancel),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_jb_8_designated_worker_only() {
    let mut c = setup();
    let mut p = Post::bbc(15);
    p.worker = WORKER;
    let id = do_post(&mut c, &p);
    assert_eq!(
        c.run(EVE, 0, &id_arg(&id), accept),
        Err(Error::Unauthorized)
    );
    c.run(WORKER, 0, &id_arg(&id), accept).unwrap();
}

#[test]
fn rejects_bad_value_and_self_deal() {
    let mut c = setup();
    let p = Post::bbc(10);
    assert_eq!(
        c.run(POSTER, 9, &p.args(), post),
        Err(Error::InvalidArgument)
    );
    let mut p = Post::bbc(10);
    p.worker = POSTER;
    assert_eq!(
        c.run(POSTER, 10, &p.args(), post),
        Err(Error::InvalidArgument)
    );
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Post { bbc: u16 },
        Accept { who: u8, idx: u8 },
        Submit { idx: u8 },
        Approve { idx: u8 },
        Cancel { idx: u8 },
        Tick(u8),
    }

    fn who(i: u8) -> Addr {
        match i % 3 {
            0 => POSTER,
            1 => WORKER,
            _ => EVE,
        }
    }

    proptest! {
        #[test]
        fn escrow_conserves_bbc(ops in proptest::collection::vec(
            prop_oneof![
                (1u16..50).prop_map(|bbc| Op::Post { bbc }),
                (0u8..3, 0u8..8).prop_map(|(who, idx)| Op::Accept { who, idx }),
                (0u8..8).prop_map(|idx| Op::Submit { idx }),
                (0u8..8).prop_map(|idx| Op::Approve { idx }),
                (0u8..8).prop_map(|idx| Op::Cancel { idx }),
                (1u8..20).prop_map(Op::Tick),
            ],
            1..40,
        )) {
            let mut c = setup();
            let total: u128 = c.bbc.values().sum();
            let mut ids: Vec<[u8; 32]> = Vec::new();
            for op in ops {
                match op {
                    Op::Post { bbc } => {
                        let p = Post::bbc(u128::from(bbc));
                        if let Ok(id) = c.run(POSTER, p.bbc, &p.args(), post) {
                            ids.push(id.try_into().unwrap());
                        }
                    }
                    Op::Accept { who: w, idx } => {
                        if let Some(id) = ids.get(idx as usize) {
                            let _ = c.run(who(w), 0, id, accept);
                        }
                    }
                    Op::Submit { idx } => {
                        if let Some(id) = ids.get(idx as usize) {
                            let mut s = id.to_vec();
                            s.extend(DELIV);
                            let _ = c.run(WORKER, 0, &s, submit);
                        }
                    }
                    Op::Approve { idx } => {
                        if let Some(id) = ids.get(idx as usize) {
                            let _ = c.run(POSTER, 0, id, approve);
                        }
                    }
                    Op::Cancel { idx } => {
                        if let Some(id) = ids.get(idx as usize) {
                            let _ = c.run(POSTER, 0, id, cancel);
                        }
                    }
                    Op::Tick(n) => {
                        c.m.height = c.m.height.saturating_add(u64::from(n));
                    }
                }
                let sum: u128 = c.bbc.values().sum();
                prop_assert_eq!(sum, total);
                let live: u128 = c
                    .m
                    .storage
                    .iter()
                    .filter(|(k, _)| k.first() == Some(&b'J'))
                    .map(|(_, v)| Job::decode(v).unwrap().bbc)
                    .sum();
                prop_assert_eq!(c.bal(&C), live);
            }
        }
    }
}
fn failing_rep(_h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    Err(Error::InvalidArgument)
}

#[test]
fn jb_1_reputation_failure_does_not_lock_escrow() {
    let rep_addr: Addr = [0xD1; 32];
    let mut c = Chain::new(C);
    c.fund(POSTER, 1_000_000);
    c.fund(WORKER, 1_000_000);
    c.callees.insert(rep_addr, failing_rep);
    c.run(POSTER, 0, &rep_addr, init).unwrap();
    let p = Post::bbc(500);
    let id: [u8; 32] = c
        .run(POSTER, 500, &p.args(), post)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(WORKER, 0, &id, accept).unwrap();
    let mut s = id.to_vec();
    s.extend(DELIV);
    c.run(WORKER, 0, &s, submit).unwrap();
    c.run(POSTER, 0, &id, approve).unwrap();
    assert_eq!(c.bal(&WORKER), 1_000_500);
    assert_eq!(c.bal(&C), 0);
    assert!(
        c.m.events
            .iter()
            .any(|(t, d)| *t == REP_FAILED && d.as_slice() == id)
    );
}

#[test]
fn jb_2_arbiter_cannot_accept_open_job() {
    let mut c = setup();
    let mut p = Post::bbc(500);
    p.arbiter = ARB;
    let id: [u8; 32] = c
        .run(POSTER, 500, &p.args(), post)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(ARB, 0, &id, accept), Err(Error::Unauthorized));
}

#[test]
fn jb_3_dispute_timeout_pays_worker() {
    let mut c = setup();
    let mut p = Post::bbc(500);
    p.arbiter = ARB;
    let id: [u8; 32] = c
        .run(POSTER, 500, &p.args(), post)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(WORKER, 0, &id, accept).unwrap();
    let mut s = id.to_vec();
    s.extend(DELIV);
    c.run(WORKER, 0, &s, submit).unwrap();
    c.run(POSTER, 0, &id, dispute).unwrap();
    // Before MAX_DISPUTE_BLOCKS, expire must fail.
    c.m.height += MAX_DISPUTE_BLOCKS - 1;
    assert_eq!(c.run(EVE, 0, &id, expire), Err(Error::InvalidState));
    // At MAX_DISPUTE_BLOCKS, anyone may expire and the worker is paid (R2-JB-1).
    c.m.height += 1;
    c.run(EVE, 0, &id, expire).unwrap();
    assert_eq!(c.bal(&WORKER), 1_000_500);
    assert_eq!(c.bal(&POSTER), 1_000_000 - 500);
    assert_eq!(c.bal(&C), 0);
    // Terminal: a second expire finds nothing.
    assert!(c.run(EVE, 0, &id, expire).is_err());
}

#[test]
fn r2_jb_1_passive_arbiter_dispute_timeout_still_pays_worker() {
    // Abuse case: the poster names an arbiter it controls but never uses, the worker
    // delivers, the poster disputes, and nobody resolves. After the timeout the
    // poster must not get the bounty back; the worker is paid in BBC and tokens.
    let mut c = setup();
    let passive: Addr = EVE; // poster-chosen address that never calls resolve
    let mut p = Post::bbc(300);
    p.arbiter = passive;
    p.token = TOK;
    p.tok = 40;
    let id = do_post(&mut c, &p);
    c.run(WORKER, 0, &id, accept).unwrap();
    let mut s = id.to_vec();
    s.extend(DELIV);
    c.run(WORKER, 0, &s, submit).unwrap();
    c.run(POSTER, 0, &id, dispute).unwrap();
    let poster_after_post = c.bal(&POSTER);
    let poster_tok_after_post = c.tbal(&TOK, &POSTER);
    c.m.height += MAX_DISPUTE_BLOCKS;
    // The poster itself calls expire, hoping for a refund.
    c.run(POSTER, 0, &id, expire).unwrap();
    assert_eq!(c.bal(&POSTER), poster_after_post);
    assert_eq!(c.tbal(&TOK, &POSTER), poster_tok_after_post);
    assert_eq!(c.bal(&WORKER), 1_000_300);
    assert_eq!(c.tbal(&TOK, &WORKER), 1_040);
    assert_eq!(c.bal(&C), 0);
    assert_eq!(c.tbal(&TOK, &C), 0);
    assert!(
        c.m.events
            .iter()
            .any(|(t, d)| *t == RELEASED && d.get(..32) == Some(&id[..]))
    );
}

#[test]
fn jb_4_split_does_not_overflow_large_amounts() {
    let huge = u128::MAX;
    let (w, p) = split(huge, 5_000).unwrap();
    assert_eq!(w + p, huge);
    assert_eq!(w, huge / 2);
}

fn capture_rep(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    let input = h.m.input.clone();
    h.m.storage
        .insert(b"test-captured-reputation".to_vec(), input);
    Ok(())
}

#[test]
fn r3_jb_1_dispute_timeout_records_disputed_reputation() {
    // (path, expected disputed flag): 0 approve, 1 auto_release, 2 resolve, 3 dispute timeout.
    for (mode, expected) in [(0u8, 0u8), (1, 0), (2, 1), (3, 1)] {
        let rep_addr: Addr = [0xD1; 32];
        let mut c = Chain::new(C);
        c.fund(POSTER, 1_000_000);
        c.callees.insert(rep_addr, capture_rep);
        c.run(POSTER, 0, &rep_addr, init).unwrap();
        let mut p = Post::bbc(500);
        p.arbiter = ARB;
        let id = do_post(&mut c, &p);
        c.run(WORKER, 0, &id, accept).unwrap();
        let mut s = id.to_vec();
        s.extend(DELIV);
        c.run(WORKER, 0, &s, submit).unwrap();
        match mode {
            0 => {
                c.run(POSTER, 0, &id, approve).unwrap();
            }
            1 => {
                c.m.height += p.review;
                c.run(EVE, 0, &id, auto_release).unwrap();
            }
            2 => {
                c.run(POSTER, 0, &id, dispute).unwrap();
                let mut res = id.to_vec();
                res.extend(10_000u16.to_le_bytes());
                c.run(ARB, 0, &res, resolve).unwrap();
            }
            _ => {
                c.run(POSTER, 0, &id, dispute).unwrap();
                c.m.height += MAX_DISPUTE_BLOCKS;
                c.run(EVE, 0, &id, expire).unwrap();
            }
        }
        let rec = &c.m.storage[b"test-captured-reputation".as_slice()];
        assert_eq!(rec.len(), 129);
        assert_eq!(&rec[..32], &id[..]);
        assert_eq!(rec[128], expected, "mode {mode}");
        assert_eq!(c.bal(&WORKER), 500);
        assert_eq!(c.bal(&C), 0);
    }
}
