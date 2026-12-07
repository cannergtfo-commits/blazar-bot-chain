//! Wave 3 native modules 1-4: arbitrary call sequences never panic; a failed call leaves
//! the state root unchanged; integrity errors never occur on a state the modules built;
//! BBC is conserved; module deposit ledgers stay exact.
#![no_main]
use bbc_runtime::BlockEnv;
use bbc_runtime::deposit::{self, DepositMeter};
use bbc_runtime::native::{Ctx, Op, module_address};
use bbc_state::{Account, Journaled, MemoryState, StateView, StateWrite};
use bbc_types::{Address, Amount, Hash32};
use libfuzzer_sys::fuzz_target;

const USERS: [Address; 3] = [Address([0xa1; 32]), Address([0xb2; 32]), Address([0xc3; 32])];

fn deposits_ok(s: &MemoryState, module: u32) {
    let m = module_address(module);
    let mut bytes = 0u128;
    for (k, v) in s.storage_of(&m) {
        bytes += deposit::slot_bytes(k.len(), v.len()).unwrap();
        assert!(deposit::slot_record(s, &m, k).unwrap().is_some());
    }
    assert_eq!(s.account(&m).storage_deposit.0, bytes * deposit::PER_BYTE);
}

fuzz_target!(|data: &[u8]| {
    let mut s = MemoryState::default();
    for u in USERS {
        s.set_account(u, Account { balance: Amount(10u128.pow(22)), ..Default::default() });
    }
    let total = s.total_native().unwrap();
    let mut rest = data;
    let mut height = 10u64;
    for _ in 0..16 {
        let [m, method, who, dh, l0, l1, tail @ ..] = rest else { break };
        let len = usize::from(u16::from_le_bytes([*l0, *l1])).min(tail.len());
        let (args, next) = tail.split_at(len);
        rest = next;
        height = height.saturating_add(u64::from(*dh % 8));
        let module = u32::from(*m % 5);
        let Ok(op) = Op::parse(module, u32::from(*method % 17), args) else { continue };
        assert!(op.gas() > 0);
        let env = BlockEnv {
            chain_id: 1,
            genesis_id: Hash32([0; 32]),
            height,
            timestamp: 1,
            base_fee: 1,
            miner: Address([0xee; 32]),
            vault_warmup_blocks: 1,
            vault_unbonding_blocks: 1,
        };
        let caller = USERS[usize::from(*who % 3)];
        let root = s.state_root();
        let mut j = Journaled::new(&mut s);
        let mark = j.checkpoint();
        let mut dm = DepositMeter::new(u128::MAX);
        let r = op.exec(&mut Ctx { state: &mut j, deposits: &mut dm, payer: caller, caller, env: &env });
        if let Err(e) = &r {
            assert!(e.is_state_dependent(), "integrity error {e:?}");
            j.rollback(mark);
        }
        drop(j);
        if r.is_err() {
            assert_eq!(s.state_root(), root);
        }
        assert_eq!(s.total_native().unwrap(), total);
        for module in 1..=4 {
            deposits_ok(&s, module);
        }
    }
});
