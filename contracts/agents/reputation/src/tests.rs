//! Native reputation tests, including one adversarial case per threat.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;

const C: Addr = [0xC1; 32];
const BOARD: Addr = [0xB0; 32];
const POSTER: Addr = [1; 32];
const WORKER: Addr = [2; 32];
const EVE: Addr = [4; 32];
const JOB: [u8; 32] = [0x11; 32];

fn init_args(req: u8, min: u128) -> Vec<u8> {
    let mut v = BOARD.to_vec();
    v.push(req);
    v.extend(min.to_le_bytes());
    v
}

fn init_default_args(min: u128) -> Vec<u8> {
    let mut v = BOARD.to_vec();
    v.extend(min.to_le_bytes());
    v
}

fn rec_args(id: [u8; 32], bbc: u128, disputed: u8) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(id);
    v.extend(POSTER);
    v.extend(WORKER);
    v.extend(bbc.to_le_bytes());
    v.extend(0u128.to_le_bytes());
    v.push(disputed);
    v
}

fn setup(req: u8, min: u128) -> Chain {
    let mut c = Chain::new(C);
    c.register_agent(POSTER);
    c.register_agent(WORKER);
    c.run(EVE, 0, &init_args(req, min), init_with_registry)
        .unwrap();
    c
}

fn stats(c: &mut Chain, who: Addr) -> Stats {
    Stats::decode(&c.run(EVE, 0, &who, get).unwrap()).unwrap()
}

#[test]
fn records_and_rates() {
    let mut c = setup(1, 10);
    c.run(BOARD, 0, &rec_args(JOB, 50, 0), record_job).unwrap();
    let s = stats(&mut c, WORKER);
    assert_eq!(s.completed, 1);
    let mut r = JOB.to_vec();
    r.push(5);
    c.run(POSTER, 0, &r, rate).unwrap();
    let s = stats(&mut c, WORKER);
    assert_eq!((s.rating_sum, s.rating_n), (5, 1));
}

#[test]
fn t_rp_1_rating_without_escrowed_job_fails() {
    let mut c = setup(0, 0);
    let mut r = JOB.to_vec();
    r.push(5);
    assert_eq!(c.run(POSTER, 0, &r, rate), Err(Error::NotFound));
}

#[test]
fn t_rp_2_only_poster_can_rate() {
    let mut c = setup(0, 0);
    c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job).unwrap();
    let mut r = JOB.to_vec();
    r.push(4);
    assert_eq!(c.run(WORKER, 0, &r, rate), Err(Error::Unauthorized));
    assert_eq!(c.run(EVE, 0, &r, rate), Err(Error::Unauthorized));
}

#[test]
fn t_rp_3_double_rating_refused() {
    let mut c = setup(0, 0);
    c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job).unwrap();
    let mut r = JOB.to_vec();
    r.push(3);
    c.run(POSTER, 0, &r, rate).unwrap();
    assert_eq!(c.run(POSTER, 0, &r, rate), Err(Error::AlreadyExists));
}

#[test]
fn t_rp_4_stranger_cannot_record() {
    let mut c = setup(0, 0);
    assert_eq!(
        c.run(EVE, 0, &rec_args(JOB, 1, 0), record_job),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_rp_5_dust_job_below_min_bounty() {
    let mut c = setup(0, 100);
    assert_eq!(
        c.run(BOARD, 0, &rec_args(JOB, 99, 0), record_job),
        Err(Error::InvalidArgument)
    );
}

#[test]
fn t_rp_6_unregistered_or_revoked_blocked_when_required() {
    let mut c = setup(1, 0);
    c.agents.remove(&WORKER);
    assert_eq!(
        c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job),
        Err(Error::Unauthorized)
    );
    c.register_agent(WORKER);
    c.agents.insert(WORKER, true); // revoked
    assert_eq!(
        c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job),
        Err(Error::Unauthorized)
    );
}

#[test]
fn t_rp_8_default_init_requires_module_4() {
    let mut c = Chain::new(C);
    c.run(EVE, 0, &init_default_args(0), init).unwrap();
    // Neither party is registered.
    assert_eq!(
        c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job),
        Err(Error::Unauthorized)
    );
    c.register_agent(POSTER);
    c.register_agent(WORKER);
    c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job).unwrap();
}

#[test]
fn t_rp_7_same_job_id_cannot_be_recorded_twice() {
    let mut c = setup(0, 0);
    c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job).unwrap();
    assert_eq!(
        c.run(BOARD, 0, &rec_args(JOB, 1, 0), record_job),
        Err(Error::AlreadyExists)
    );
}
