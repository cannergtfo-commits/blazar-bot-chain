//! Every telemetry event variant serialises to a line that validates against
//! `telemetry.schema.json`, and the validator rejects malformed lines (TRACKS T6:
//! "Telemetry JSON schema is validated in tests").
#![allow(
    clippy::panic,
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use bbc_miner::telemetry::{Check, Event, to_line};
use common::{schema, validate};
use serde_json::Value;

fn all_events() -> Vec<Event> {
    let h = "ab".repeat(32);
    vec![
        Event::Start {
            version: "0.0.1".into(),
            backend: "cpu".into(),
            threads: 8,
            network: "testnet".into(),
            algo: "progpow-0.9.4-bbc".into(),
            payout: "tbbc1...".into(),
            rpc: "http://127.0.0.1:8645/rpc".into(),
        },
        Event::Job {
            template: h.clone(),
            height: 7,
            epoch: Some(0),
            period: Some(1),
            target: h.clone(),
        },
        Event::Job {
            template: h.clone(),
            height: 7,
            epoch: None,
            period: None,
            target: h.clone(),
        },
        Event::Hashrate {
            hashes: 10,
            seconds: 1.5,
            hashrate: 6.6,
            gpu_usage: None,
            paused: None,
        },
        Event::Hashrate {
            hashes: 10,
            seconds: 1.5,
            hashrate: 6.6,
            gpu_usage: Some(65),
            paused: Some(false),
        },
        Event::Found {
            template: h.clone(),
            height: 7,
            nonce: u64::MAX.to_string(),
            mix: h.clone(),
        },
        Event::Submit {
            template: h.clone(),
            nonce: "1".into(),
            status: "accepted".into(),
        },
        Event::Error {
            kind: "transport".into(),
            message: "x".into(),
            retry_ms: Some(500),
            fatal: false,
            exit_code: None,
        },
        Event::Error {
            kind: "rpc".into(),
            message: "x".into(),
            retry_ms: None,
            fatal: true,
            exit_code: Some(5),
        },
        Event::Bench {
            algo: "dev-sha3".into(),
            backend: "cpu".into(),
            device: "cpu".into(),
            threads: 1,
            height: 0,
            params: "dev".into(),
            setup_seconds: 0.0,
            hashes: 1,
            seconds: 1.0,
            hashrate: 1.0,
            period_switch_seconds: Some(0.5),
        },
        Event::Check(Check {
            name: "a".into(),
            ok: true,
            detail: "b".into(),
        }),
        Event::Summary {
            command: "selftest".into(),
            ok: true,
            passed: 5,
            failed: 0,
        },
        Event::Stop {
            reason: "max_blocks".into(),
            hashes: 1,
            found: 1,
            accepted: 1,
        },
    ]
}

#[test]
fn every_event_validates() {
    let s = schema();
    for e in all_events() {
        let v: Value = serde_json::from_str(&to_line(&e)).unwrap();
        validate(&s, &v).unwrap_or_else(|err| panic!("{err}: {v}"));
        assert_eq!(v["v"], 1);
    }
}

#[test]
fn malformed_lines_are_rejected() {
    let s = schema();
    let good: Value = serde_json::from_str(&to_line(&all_events()[5])).unwrap();
    let mut extra = good.clone();
    extra["private_key"] = Value::from("nope");
    assert!(validate(&s, &extra).is_err());
    let mut bad_status = good.clone();
    bad_status["status"] = Value::from("maybe");
    assert!(validate(&s, &bad_status).is_err());
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("nonce");
    assert!(validate(&s, &missing).is_err());
    let mut num_nonce = good;
    num_nonce["nonce"] = Value::from(5);
    assert!(validate(&s, &num_nonce).is_err());
    assert!(
        validate(
            &s,
            &serde_json::json!({"v": 1, "ts_ms": 0, "event": "unknown"})
        )
        .is_err()
    );
}
