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
            &["init", "record_job", "rate", "get"],
            "PIN_REP",
        ),
        (
            "pay_request",
            PAY,
            &[
                "init",
                "deposit",
                "request_bind_key",
                "bind_key",
                "request_withdraw",
                "withdraw",
                "settle",
                "redeem",
                "credit_of",
                "nonce_of",
                "fingerprint_of",
                "pending_withdraw",
                "pending_key",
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
                "owner_withdraw_token",
                "agent_of",
            ],
            "PIN_POL",
        ),
        (
            "metadata",
            META,
            &["publish", "update", "remove", "get"],
            "PIN_META",
        ),
        (
            "mailbox",
            MAIL,
            &["post", "ack", "prune", "get"],
            "PIN_MAIL",
        ),
        (
            "memory_store",
            MEM,
            &["append", "attest", "prune", "prune_attest", "get"],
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
            "job_board" => "0f4170dfd6301d59bdc6d7d8e43d1a775db723ad46f3191e0764722c19f64d4e",
            "reputation" => "fe1c8693dbeba9ad1ad941486b319b5ef51320f077ae2dcd55d631a33d84973b",
            "pay_request" => "1cfc3e5a5781668ba971449e5def2aa7dadc79ceddd3486a9a8a1acf39873c19",
            "keeper" => "5a8c969c7271e54dd394cf4db500fbd7c7d20aaac9831a1c30d87a5e961ce820",
            "policy_account" => "bdf69c7dd1b693ccdbc0cff7e82ab3fc7c656f8c6df03b43ba4f4f5892747c1a",
            "metadata" => "198fbf6ea919677d93d3a4ae65b5343b634302723ef4f23b5bc3b8b4fd413c6c",
            "mailbox" => "a004f536beabf494131acdd979707312fa017649ac235a3991052fb4bdbf8c89",
            "memory_store" => "46d3de550fcc3e425e00908b110a3c36f717394c4de3c6438d970e3fe614b4de",
            "multicall" => "89f99084bbe5ddec5ba700d89cf5a4a18af04a89d98777e06ae7f4e445db96a8",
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
    let dep: u128 = 1_000_000_000_000_000;
    h.set_balance(C, dep);
    let mut post = Vec::new();
    post.extend(BOB.0);
    post.extend(4u16.to_le_bytes());
    post.extend([9u8; 4]);
    post.extend(6u16.to_le_bytes());
    post.extend(b"cipher");
    let (id, gas) = run(&mut h, MAIL, ALICE, "post", &post, dep, 100).unwrap();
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

#[allow(clippy::too_many_arguments)]
fn run_at(
    host: &mut MemoryHost,
    contract: Address,
    code: &[u8],
    caller: Address,
    entry: &str,
    args: &[u8],
    value: u128,
    height: u64,
    gas_limit: u64,
) -> Result<(Vec<u8>, u64), VmError> {
    let vm = WasmiVm::new(VmLimits::default()).unwrap();
    let ctx = CallContext {
        caller,
        contract,
        value: Amount(value),
        height,
        timestamp: 1,
        depth: 0,
    };
    let mut gas = GasMeter::new(gas_limit);
    vm.call(
        &CallRequest { code, entry, args },
        &ctx,
        host,
        &mut gas,
        &VmLimits::default(),
    )
    .map(|o| (o.output, o.gas_used))
}

#[test]
fn regression_jb_1_reputation_reject_does_not_lock_escrow() {
    let jb_addr = Address([0xC1; 32]);
    let rep_addr = Address([0xC2; 32]);
    let mut h = MemoryHost::new();
    h.deploy(jb_addr, JOB.to_vec());
    h.deploy(rep_addr, REP.to_vec());
    // Init reputation with min_bounty = 1000 (48-byte init, require_registry = 1).
    let mut rep_init = jb_addr.0.to_vec();
    rep_init.extend(1000u128.to_le_bytes());
    run_at(
        &mut h, rep_addr, REP, ALICE, "init", &rep_init, 0, 100, 5_000_000,
    )
    .unwrap();
    // Init job_board pointing at reputation.
    run_at(
        &mut h,
        jb_addr,
        JOB,
        ALICE,
        "init",
        &rep_addr.0,
        0,
        100,
        5_000_000,
    )
    .unwrap();

    // Post job with bbc = 500 (< min_bounty = 1000).
    let mut post = Vec::new();
    post.extend([0xAAu8; 32]);
    post.extend([0u8; 32]);
    post.extend([0u8; 32]);
    post.extend(200u64.to_le_bytes());
    post.extend(10u64.to_le_bytes());
    post.extend(500u128.to_le_bytes());
    post.extend([0u8; 32]);
    post.extend(0u128.to_le_bytes());
    h.set_balance(jb_addr, 500);
    let (id, _) = run_at(
        &mut h, jb_addr, JOB, ALICE, "post", &post, 500, 100, 5_000_000,
    )
    .unwrap();
    run_at(&mut h, jb_addr, JOB, BOB, "accept", &id, 0, 100, 5_000_000).unwrap();
    let mut sub = id.clone();
    sub.extend([0xBBu8; 32]);
    run_at(&mut h, jb_addr, JOB, BOB, "submit", &sub, 0, 100, 5_000_000).unwrap();

    // Approve MUST succeed and pay BOB even when reputation rejects or skips the job.
    h.set_balance(BOB, 0);
    run_at(
        &mut h, jb_addr, JOB, ALICE, "approve", &id, 0, 100, 5_000_000,
    )
    .expect("JB-1: approve must not revert when reputation callback fails");
    assert_eq!(h.balance(&BOB), 500);
    assert_eq!(h.balance(&jb_addr), 0);
}

#[test]
fn regression_jb_2_arbiter_cannot_self_accept_open_job() {
    let charlie = Address([3; 32]);
    let mut h = MemoryHost::new();
    run(&mut h, JOB, ALICE, "init", &[0u8; 32], 0, 100).unwrap();
    let mut post = Vec::new();
    post.extend([0xAAu8; 32]);
    post.extend([0u8; 32]); // open job (designated = ZERO)
    post.extend(charlie.0); // arbiter = charlie
    post.extend(200u64.to_le_bytes());
    post.extend(10u64.to_le_bytes());
    post.extend(500u128.to_le_bytes());
    post.extend([0u8; 32]);
    post.extend(0u128.to_le_bytes());
    h.set_balance(C, 500);
    let (id, _) = run(&mut h, JOB, ALICE, "post", &post, 500, 100).unwrap();
    let res = run(&mut h, JOB, charlie, "accept", &id, 0, 100);
    assert!(
        res.is_err(),
        "JB-2: arbiter must not be able to self-accept an open job"
    );
}

#[test]
fn regression_kp_1_keeper_not_dosable_by_64_jobs() {
    let mut h = MemoryHost::new();
    let target = Address([0x44; 32]);
    let mut args = Vec::new();
    args.extend(target.0);
    args.extend(200u64.to_le_bytes());
    args.extend(86_000u64.to_le_bytes());
    args.push(3);
    args.extend(b"run");
    args.extend(0u16.to_le_bytes());
    args.extend([0u8; 32]);
    args.push(0);
    args.extend(0u16.to_le_bytes());

    // 1 base unit dust bounty must be rejected.
    h.set_balance(C, 1_000_000_000_000_000_000);
    assert!(
        run(&mut h, KEEP, ALICE, "register", &args, 1, 100).is_err(),
        "KP-1: 1-base-unit dust bounty must be rejected"
    );

    // Even after 64 valid registrations, the 65th must still succeed.
    let min_bounty: u128 = 1_000_000_000_000_000;
    for _ in 0..65 {
        run(&mut h, KEEP, ALICE, "register", &args, min_bounty, 100)
            .expect("KP-1: 65th registration must not be blocked by global cap");
    }
}

#[test]
fn regression_kp_2_gas_starvation_does_not_pay_keeper() {
    let keep_addr = Address([0xC3; 32]);
    let target_addr = Address([0xC4; 32]);
    let mut h = MemoryHost::new();
    h.deploy(keep_addr, KEEP.to_vec());
    h.deploy(target_addr, MEM.to_vec());

    // Register a job targeting memory_store.append with valid 64-byte args.
    let mut call_args = [0x11u8; 32].to_vec();
    call_args.extend([0x22u8; 32]);
    let mut reg = Vec::new();
    reg.extend(target_addr.0);
    reg.extend(100u64.to_le_bytes());
    reg.extend(500u64.to_le_bytes());
    reg.push(6);
    reg.extend(b"append");
    reg.extend(u16::try_from(call_args.len()).unwrap().to_le_bytes());
    reg.extend(&call_args);
    reg.extend([0u8; 32]);
    reg.push(0);
    reg.extend(0u16.to_le_bytes());

    let bounty: u128 = 1_000_000_000_000_000;
    h.set_balance(keep_addr, bounty);
    let (id, _) = run_at(
        &mut h, keep_addr, KEEP, ALICE, "register", &reg, bounty, 100, 5_000_000,
    )
    .unwrap();

    // Try executing with tight gas (too low for CALL_GAS + reserve).
    // Must revert and pay BOB 0.
    h.set_balance(BOB, 0);
    let res = run_at(
        &mut h, keep_addr, KEEP, BOB, "execute", &id, 0, 100, 200_000,
    );
    assert!(
        res.is_err(),
        "KP-2: gas-starved execute must revert instead of paying 50% bounty"
    );
    assert_eq!(h.balance(&BOB), 0);
}

#[test]
fn regression_pa_1_and_pa_2_zero_caps_and_revoke_allowlist() {
    let pol_addr = Address([0xC5; 32]);
    let target_addr = Address([0xC6; 32]);
    let mut h = MemoryHost::new();
    h.deploy(pol_addr, POL.to_vec());
    h.deploy(target_addr, MEM.to_vec());
    h.set_balance(pol_addr, 10_000);
    run_at(
        &mut h, pol_addr, POL, ALICE, "init", &ALICE.0, 0, 100, 5_000_000,
    )
    .unwrap();

    // PA-1: per_tx == 0 && period_cap == 0 must block zero-value exec.
    let mut set0 = BOB.0.to_vec();
    set0.extend(0u128.to_le_bytes());
    set0.extend(0u128.to_le_bytes());
    set0.extend(10u64.to_le_bytes());
    set0.extend(500u64.to_le_bytes());
    set0.push(1);
    run_at(
        &mut h,
        pol_addr,
        POL,
        ALICE,
        "set_agent",
        &set0,
        0,
        100,
        5_000_000,
    )
    .unwrap();

    let mut fact = [0x11u8; 32].to_vec();
    fact.extend([0x22u8; 32]);
    let mut exec = Vec::new();
    exec.extend(target_addr.0);
    exec.extend(0u128.to_le_bytes());
    exec.push(6);
    exec.extend(b"append");
    exec.extend(u16::try_from(fact.len()).unwrap().to_le_bytes());
    exec.extend(&fact);
    assert!(
        run_at(&mut h, pol_addr, POL, BOB, "exec", &exec, 0, 100, 5_000_000).is_err(),
        "PA-1: zero caps must fail closed for value=0 exec"
    );

    // PA-2: allow(BOB, target) -> revoke(BOB) -> set_agent(BOB, allow_any=0) must NOT keep allowlist.
    let mut set1 = BOB.0.to_vec();
    set1.extend(100u128.to_le_bytes());
    set1.extend(500u128.to_le_bytes());
    set1.extend(10u64.to_le_bytes());
    set1.extend(500u64.to_le_bytes());
    set1.push(0);
    run_at(
        &mut h,
        pol_addr,
        POL,
        ALICE,
        "set_agent",
        &set1,
        0,
        100,
        5_000_000,
    )
    .unwrap();
    let mut al = BOB.0.to_vec();
    al.extend(target_addr.0);
    run_at(
        &mut h, pol_addr, POL, ALICE, "allow", &al, 0, 100, 5_000_000,
    )
    .unwrap();
    run_at(
        &mut h, pol_addr, POL, ALICE, "revoke", &BOB.0, 0, 100, 5_000_000,
    )
    .unwrap();
    run_at(
        &mut h,
        pol_addr,
        POL,
        ALICE,
        "set_agent",
        &set1,
        0,
        100,
        5_000_000,
    )
    .unwrap();
    let mut pay = target_addr.0.to_vec();
    pay.extend(10u128.to_le_bytes());
    assert!(
        run_at(&mut h, pol_addr, POL, BOB, "pay", &pay, 0, 100, 5_000_000).is_err(),
        "PA-2: revoke must invalidate prior allowlist entries"
    );
}
