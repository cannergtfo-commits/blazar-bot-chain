//! Execute compiled agent-contract wasm through the real VM and MemoryHost.
//! Native modules other than the mock NFT module are unavailable here; BBC paths
//! are covered. Token / agents-registry behaviour is covered by native ledger tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use bbc_crypto::hash::tagged_hash;
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, Vm, VmError, VmLimits, WasmiVm, validate};

const JOB: &[u8] = include_bytes!("../../contracts/agents/fixtures/job_board.wasm");
const REP: &[u8] = include_bytes!("../../contracts/agents/fixtures/reputation.wasm");
const PAY: &[u8] = include_bytes!("../../contracts/agents/fixtures/pay_request.wasm");
const KEEP: &[u8] = include_bytes!("../../contracts/agents/fixtures/keeper.wasm");
const POL: &[u8] = include_bytes!("../../contracts/agents/fixtures/policy_account.wasm");
const META: &[u8] = include_bytes!("../../contracts/agents/fixtures/metadata.wasm");
const MAIL: &[u8] = include_bytes!("../../contracts/agents/fixtures/mailbox.wasm");
const MEM: &[u8] = include_bytes!("../../contracts/agents/fixtures/memory_store.wasm");
const MULTI: &[u8] = include_bytes!("../../contracts/agents/fixtures/multicall.wasm");

const C: Address = Address([0xC0; 32]);
const ALICE: Address = Address([1; 32]);
const BOB: Address = Address([2; 32]);

fn run(
    host: &mut MemoryHost,
    code: &[u8],
    caller: Address,
    entry: &str,
    args: &[u8],
    value: u128,
    height: u64,
) -> Result<(Vec<u8>, u64), VmError> {
    let vm = WasmiVm::new(VmLimits::default()).unwrap();
    let ctx = CallContext {
        caller,
        contract: C,
        value: Amount(value),
        height,
        timestamp: 1,
        depth: 0,
    };
    let mut gas = GasMeter::new(5_000_000);
    vm.call(
        &CallRequest { code, entry, args },
        &ctx,
        host,
        &mut gas,
        &VmLimits::default(),
    )
    .map(|o| (o.output, o.gas_used))
}

fn code_hash(code: &[u8]) -> String {
    tagged_hash("BBC/v1/contract-code", &[code]).to_hex()
}

#[test]
fn fixtures_validate_and_pin_code_hashes() {
    let cases: &[(&str, &[u8], &[&str], &str)] = &[
        (
            "job_board",
            JOB,
            &[
                "init",
                "post",
                "accept",
                "submit",
                "approve",
                "auto_release",
                "dispute",
                "resolve",
                "cancel",
                "abandon",
                "expire",
                "get",
                "next_nonce",
            ],
            "PIN_JOB",
        ),
        (
            "reputation",
            REP,
            &["init", "init_with_registry", "record_job", "rate", "get"],
            "PIN_REP",
        ),
        (
            "pay_request",
            PAY,
            &[
                "init",
                "deposit",
                "bind_key",
                "withdraw",
                "settle",
                "redeem",
                "credit_of",
                "nonce_of",
                "fingerprint_of",
            ],
            "PIN_PAY",
        ),
        (
            "keeper",
            KEEP,
            &[
                "register",
                "execute",
                "cancel",
                "expire",
                "get",
                "list_due",
                "reschedule",
            ],
            "PIN_KEEP",
        ),
        (
            "policy_account",
            POL,
            &[
                "init",
                "deposit",
                "set_agent",
                "allow",
                "deny",
                "revoke",
                "pay",
                "exec",
                "owner_withdraw",
                "agent_of",
            ],
            "PIN_POL",
        ),
        ("metadata", META, &["publish", "update", "get"], "PIN_META"),
        (
            "mailbox",
            MAIL,
            &["post", "ack", "prune", "get"],
            "PIN_MAIL",
        ),
        (
            "memory_store",
            MEM,
            &["append", "attest", "prune", "get"],
            "PIN_MEM",
        ),
        ("multicall", MULTI, &["batch"], "PIN_MULTI"),
    ];
    for (name, code, entries, _pin) in cases {
        let info = validate(code, &VmLimits::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        for e in *entries {
            assert!(
                info.entries.iter().any(|x| x == e),
                "{name} missing entry {e}"
            );
        }
        let hash = code_hash(code);
        println!("{name} bytes={} code_hash={hash}", code.len());
        assert!(code.len() <= 192 * 1024, "{name} exceeds MAX_CODE_BYTES");
        let pinned = match *name {
            "job_board" => "20c9f2cd5e07e6e6c937a36c24bc20490bf7504a837db4e9f9d7ba34dfa9a05d",
            "reputation" => "20bbe1f43fb303d35767a9a0369f4381939d05d8339552d2b4541abf21c96203",
            "pay_request" => "9cf21610c0c4cb72074df4c66b9fe4fe6e7d74b3298729a9f3f6c93925797178",
            "keeper" => "e6375d580a88a179cd4a1163d0617634a5fc3995c901268555a59878ea06847c",
            "policy_account" => "f88a8d8383de7388059a939d403a3e4a335af72c4c75c837065a181bff7f6160",
            "metadata" => "7d0ea945160b071e3efe0dea2688219009d40bd8f4d8c38ed479e7c39e3469bd",
            "mailbox" => "2c2bf106c0f1c0f68fd830c12931d6e8ce2c5e72cffa99dc3c73a96a8d862c54",
            "memory_store" => "3cba2f7c4e5fae0830f802fb1317b027fd3553148603bca95b27097c734471f9",
            "multicall" => "71d6447ab52a2d9a9383ab11402769c94c95afb04721f23b42974a765e9fe24a",
            other => panic!("unknown fixture {other}"),
        };
        assert_eq!(hash, pinned, "{name} code hash drifted");
        let _ = _pin;
    }
}

#[test]
fn job_board_bbc_escrow_on_vm() {
    let mut h = MemoryHost::new();
    h.set_balance(ALICE, 1_000_000);
    h.set_balance(C, 0);
    run(&mut h, JOB, ALICE, "init", &[0u8; 32], 0, 100).unwrap();
    let mut post = Vec::new();
    post.extend([0xAAu8; 32]); // spec
    post.extend([0u8; 32]); // anyone
    post.extend([0u8; 32]); // no arbiter
    post.extend(200u64.to_le_bytes());
    post.extend(10u64.to_le_bytes());
    post.extend(500u128.to_le_bytes());
    post.extend([0u8; 32]);
    post.extend(0u128.to_le_bytes());
    // MemoryHost does not debit `value` from the caller automatically; seed the contract.
    h.set_balance(C, 500);
    let (id, gas_post) = run(&mut h, JOB, ALICE, "post", &post, 500, 100).unwrap();
    println!("job_board.post gas={gas_post}");
    let (_, gas_acc) = run(&mut h, JOB, BOB, "accept", &id, 0, 100).unwrap();
    println!("job_board.accept gas={gas_acc}");
    let mut sub = id.clone();
    sub.extend([0xBBu8; 32]);
    run(&mut h, JOB, BOB, "submit", &sub, 0, 100).unwrap();
    h.set_balance(BOB, 0);
    let (_, gas_ap) = run(&mut h, JOB, ALICE, "approve", &id, 0, 100).unwrap();
    println!("job_board.approve gas={gas_ap}");
    assert_eq!(h.balance(&BOB), 500);
    assert_eq!(h.balance(&C), 0);
}

#[test]
fn mailbox_and_memory_and_metadata_on_vm() {
    let mut h = MemoryHost::new();
    h.set_balance(C, 10);
    let mut post = Vec::new();
    post.extend(BOB.0);
    post.push(4);
    post.extend([9u8; 4]);
    post.extend(6u16.to_le_bytes());
    post.extend(b"cipher");
    let (id, gas) = run(&mut h, MAIL, ALICE, "post", &post, 10, 100).unwrap();
    println!("mailbox.post gas={gas}");
    run(&mut h, MAIL, BOB, "ack", &id, 0, 100).unwrap();

    let mut h = MemoryHost::new();
    let mut fact = [0x11u8; 32].to_vec();
    fact.extend([0x22u8; 32]);
    let (fid, gas) = run(&mut h, MEM, ALICE, "append", &fact, 0, 100).unwrap();
    println!("memory.append gas={gas}");
    run(&mut h, MEM, BOB, "attest", &fid, 0, 100).unwrap();

    let mut h = MemoryHost::new();
    let mut body = Vec::new();
    body.extend([0x11u8; 32]);
    body.extend([0x22u8; 32]);
    body.extend([0x33u8; 32]);
    let url = b"https://example.invalid/src";
    body.extend(u16::try_from(url.len()).unwrap().to_le_bytes());
    body.extend(url);
    let (_, gas) = run(&mut h, META, ALICE, "publish", &body, 0, 100).unwrap();
    println!("metadata.publish gas={gas}");
}

#[test]
fn policy_pay_and_multicall_validate_on_vm() {
    let mut h = MemoryHost::new();
    h.set_balance(C, 10_000);
    run(&mut h, POL, ALICE, "init", &ALICE.0, 0, 100).unwrap();
    let (_, gas) = run(&mut h, POL, ALICE, "deposit", &[], 100, 100).unwrap();
    println!("policy.deposit gas={gas}");
    let mut set = BOB.0.to_vec();
    set.extend(1000u128.to_le_bytes());
    set.extend(5000u128.to_le_bytes());
    set.extend(10u64.to_le_bytes());
    set.extend(500u64.to_le_bytes());
    set.push(1); // allow any
    run(&mut h, POL, ALICE, "set_agent", &set, 0, 100).unwrap();
    let mut pay = Address([3; 32]).0.to_vec();
    pay.extend(40u128.to_le_bytes());
    let (_, gas) = run(&mut h, POL, BOB, "pay", &pay, 0, 100).unwrap();
    println!("policy.pay gas={gas}");
    assert_eq!(h.balance(&Address([3; 32])), 40);

    let info = validate(MULTI, &VmLimits::default()).unwrap();
    assert!(info.entries.iter().any(|e| e == "batch"));
    let info = validate(PAY, &VmLimits::default()).unwrap();
    assert!(info.entries.iter().any(|e| e == "redeem"));
    let info = validate(KEEP, &VmLimits::default()).unwrap();
    assert!(info.entries.iter().any(|e| e == "execute"));
    let info = validate(REP, &VmLimits::default()).unwrap();
    assert!(info.entries.iter().any(|e| e == "record_job"));
}

#[test]
fn pay_request_deposit_on_vm() {
    let mut h = MemoryHost::new();
    h.set_balance(C, 500);
    let mut init = 42u32.to_le_bytes().to_vec();
    init.extend([0x77u8; 32]);
    run(&mut h, PAY, ALICE, "init", &init, 0, 100).unwrap();
    let (_, gas) = run(&mut h, PAY, ALICE, "deposit", &[], 500, 100).unwrap();
    println!("pay_request.deposit gas={gas}");
    let (cred, _) = run(&mut h, PAY, BOB, "credit_of", &ALICE.0, 0, 100).unwrap();
    assert_eq!(u128::from_le_bytes(cred.try_into().unwrap()), 500);
}
