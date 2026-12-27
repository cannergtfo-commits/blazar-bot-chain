//! `bbc-miner-ui send`: send BBC from a wallet the app created (LP-16).
//!
//! * The key comes from the app's own keystore (`<data dir>/wallets/<address>.keystore`,
//!   [`crate::wallet`]). The password is read with no echo from a terminal (Linux), or
//!   from a pipe with `--password-stdin` (the only way on Windows, whose console mode
//!   cannot be changed without `unsafe`, which this crate forbids). It is never taken
//!   from argv or the environment, never printed and never logged; the decrypted seed
//!   lives in zeroizing buffers for the length of the command.
//! * The transaction format is the chain's own (`bbc_sdk::transfer` + `sign::sign`): a
//!   plain `Transfer`, ML-DSA-65, hedged signature, the public key only on the account's
//!   first spend. Nothing here changes the format.
//! * Flow: read the node (network, genesis, nonce, fee) → check funds → decrypt the key →
//!   sign → verify the signature locally → `bbc_simulate` → show a summary → ask for
//!   confirmation → `bbc_sendRawTransaction`. A refusal at any step sends nothing.
//! * Mainnet is only available when `mainnet_launched()` (a pinned genesis, as everywhere
//!   else in the app); then the node's genesis must equal the pinned one, and the user
//!   must type the network name as well as `yes`.
//! * The node must be on this machine (plain HTTP, [`bbc_miner::rpc::parse_url`]) and
//!   started with `rpc_allow_writes = true`.

use crate::wallet;
use bbc_crypto::keystore::decrypt_seed;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::{Address, Hash32, Network};
use bbc_miner::rpc::{RpcClient, parse_url, sanitize};
use bbc_sdk::{FeeParams, sign, transfer};
use bbc_types::encode::Canonical;
use bbc_types::{Amount, SignedTx};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

/// Blocks a transaction stays valid after the node's current height (about a day).
pub const VALID_FOR_BLOCKS: u64 = 2_880;

const UNIT: u128 = bbc_types::BASE_UNITS_PER_BBC;

// ---------------------------------------------------------------- amounts

/// Parse a decimal BBC amount ("1", "0.25", "1.000000000000000001") into base units.
/// At most 18 decimals, digits only (no sign, exponent, separators or spaces).
pub fn parse_bbc(s: &str) -> Result<u128, String> {
    let bad = || format!("'{}' is not an amount (use digits, like 1.5)", sanitize(s));
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() && frac.is_empty() || !digits(whole) || !digits(frac) {
        return Err(bad());
    }
    if s.contains('.') && frac.is_empty() {
        return Err(bad());
    }
    if frac.len() > 18 {
        return Err("an amount has at most 18 decimal places".into());
    }
    let w: u128 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| "that amount is too large".to_string())?
    };
    let mut f: u128 = if frac.is_empty() {
        0
    } else {
        frac.parse().map_err(|_| bad())?
    };
    for _ in frac.len()..18 {
        f = f.checked_mul(10).ok_or_else(bad)?;
    }
    w.checked_mul(UNIT)
        .and_then(|x| x.checked_add(f))
        .ok_or_else(|| "that amount is too large".to_string())
}

/// Exact decimal BBC text (all significant decimals, trailing zeros trimmed).
pub fn fmt_bbc(units: u128) -> String {
    let whole = units.checked_div(UNIT).unwrap_or(0);
    let frac = units.checked_rem(UNIT).unwrap_or(0);
    if frac == 0 {
        return whole.to_string();
    }
    let f = format!("{frac:018}");
    format!("{whole}.{}", f.trim_end_matches('0'))
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- node access

/// What `send` needs from a node (JSON-RPC). Implemented for the real client; tests use
/// a fake.
pub trait NodeRpc {
    /// Call `method` with named `params`; the node's `result` or an error text.
    fn call(&self, method: &str, params: Value) -> Result<Value, String>;
}

impl NodeRpc for RpcClient {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        RpcClient::call(self, method, params).map_err(|e| match &e {
            bbc_miner::MinerError::Rpc { code, .. } if *code == -32006 => format!(
                "{e}. The node refuses transactions: set rpc_allow_writes = true in its settings \
                 (docs/NODE.md)"
            ),
            _ => e.to_string(),
        })
    }
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the node's answer has no '{k}'"))
}

fn u128_field(v: &Value, k: &str) -> Result<u128, String> {
    str_field(v, k)?
        .parse()
        .map_err(|_| format!("the node's '{k}' is not a number"))
}

fn u64_field(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("the node's answer has no '{k}'"))
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

// ---------------------------------------------------------------- the plan

/// What the user asked for.
#[derive(Clone, Debug)]
pub struct Request {
    /// Network of the wallet and the node.
    pub network: Network,
    /// Sender (a wallet address on `network`).
    pub from: Address,
    /// Recipient.
    pub to: Address,
    /// Amount, base units (> 0).
    pub amount: u128,
    /// Most the network fee may be, base units (default: the node's suggestion).
    pub fee_cap: Option<u128>,
}

/// Everything decided before the key is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Network.
    pub network: Network,
    /// Chain id (checked against the network's).
    pub chain_id: u32,
    /// Genesis id the signature is bound to.
    pub genesis_id: Hash32,
    /// Sender.
    pub from: Address,
    /// Recipient.
    pub to: Address,
    /// Amount, base units.
    pub amount: u128,
    /// Sender nonce (pending included).
    pub nonce: u64,
    /// The nonce in the chain state; below `nonce` when this wallet has transactions
    /// still waiting in the node's queue.
    pub state_nonce: u64,
    /// Last height the tx is valid at.
    pub valid_until: u64,
    /// Gas limit (a plain transfer's exact gas).
    pub gas_limit: u64,
    /// Max fee per gas.
    pub max_fee_per_gas: u128,
    /// Max tip per gas.
    pub max_priority_fee_per_gas: u128,
    /// Next block's base fee per gas.
    pub base_fee: u128,
    /// First spend: the public key goes into the witness (and is stored on chain).
    pub include_pk: bool,
    /// Spendable balance now, base units.
    pub spendable: u128,
}

impl Plan {
    /// Most the fee can be (`gas_limit × max_fee_per_gas`); this is what must be covered.
    pub fn max_fee(&self) -> Option<u128> {
        u128::from(self.gas_limit).checked_mul(self.max_fee_per_gas)
    }

    /// The fee at the next block's price (`gas_limit × (base fee + tip)`); a plain
    /// transfer uses exactly its gas limit.
    pub fn expected_fee(&self) -> Option<u128> {
        let tip = self
            .max_priority_fee_per_gas
            .min(self.max_fee_per_gas.saturating_sub(self.base_fee));
        u128::from(self.gas_limit).checked_mul(self.base_fee.checked_add(tip)?)
    }

    /// Most that can leave the wallet (`amount + max fee`).
    pub fn max_total(&self) -> Option<u128> {
        self.amount.checked_add(self.max_fee()?)
    }
}

/// Funds check: `amount + max fee` must be spendable (immature coinbase cannot pay).
pub fn check_funds(plan: &Plan) -> Result<(), String> {
    let need = plan.max_total().ok_or("that amount is too large")?;
    if plan.spendable < need {
        return Err(format!(
            "insufficient funds: this needs up to {} BBC (amount {} + fee {}), but only {} BBC \
             is spendable now (coins mined in the last blocks unlock after the maturity period)",
            fmt_bbc(need),
            fmt_bbc(plan.amount),
            fmt_bbc(plan.max_fee().unwrap_or(0)),
            fmt_bbc(plan.spendable),
        ));
    }
    Ok(())
}

/// Read the node and decide the transaction (no key needed).
pub fn make_plan(node: &dyn NodeRpc, req: &Request) -> Result<Plan, String> {
    if req.amount == 0 {
        return Err("the amount must be more than zero".into());
    }
    // Network, chain id and genesis: the signature is bound to the genesis, so a node on
    // another chain (or network) is refused before anything is asked of the user.
    let info = node.call("bbc_chainInfo", json!({}))?;
    let net = str_field(&info, "network")?;
    if net != network_name(req.network) {
        return Err(format!(
            "the node is on '{}', but you asked for '{}'; nothing was sent",
            sanitize(net),
            network_name(req.network)
        ));
    }
    let chain_id = u32::try_from(u64_field(&info, "chain_id")?)
        .map_err(|_| "the node's chain id is out of range".to_string())?;
    let expect_id = crate::chain::params_for(req.network).chain_id;
    if chain_id != expect_id {
        return Err("the node's chain id does not match this network".into());
    }
    let genesis_id = bbc_types::params::parse_genesis_id(str_field(&info, "genesis_id")?)
        .ok_or("the node's genesis id is malformed")?;
    if req.network == Network::Mainnet {
        match bbc_types::params::mainnet_genesis_id() {
            Some(g) if g == genesis_id => {}
            _ => return Err("the node's genesis is not the pinned mainnet genesis".into()),
        }
    }
    let height = u64_field(&info, "best_height")?;

    let from_text = req.from.encode(req.network);
    let acct = node.call("bbc_getAccount", json!({ "address": from_text }))?;
    let nonce = u64_field(&acct, "next_nonce")?;
    let state_nonce = u64_field(&acct, "nonce")?;
    let spendable = u128_field(&acct, "spendable")?;
    let include_pk = acct.get("key_scheme").is_none_or(Value::is_null);

    let est = node.call("bbc_estimateFee", json!({}))?;
    let base_fee = u128_field(&est, "next_base_fee")?;
    let tip = u128_field(&est, "tip_normal")?;
    let suggested = u128_field(&est, "max_fee_per_gas")?;
    let gas_limit = if include_pk {
        u64_field(&est, "transfer_gas_first_spend")?
    } else {
        u64_field(&est, "transfer_gas")?
    };
    let max_fee_per_gas = match req.fee_cap {
        None => suggested,
        Some(cap) => {
            let per_gas = cap
                .checked_div(u128::from(gas_limit))
                .ok_or("the node's gas figure is zero")?;
            if per_gas < base_fee {
                let min = u128::from(gas_limit).saturating_mul(base_fee);
                return Err(format!(
                    "that fee is too low: the next block needs at least {} BBC for this \
                     transaction ({gas_limit} gas)",
                    fmt_bbc(min)
                ));
            }
            per_gas
        }
    };
    let plan = Plan {
        network: req.network,
        chain_id,
        genesis_id,
        from: req.from,
        to: req.to,
        amount: req.amount,
        nonce,
        state_nonce,
        valid_until: height.saturating_add(VALID_FOR_BLOCKS),
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas: tip.min(max_fee_per_gas.saturating_sub(base_fee)),
        base_fee,
        include_pk,
        spendable,
    };
    check_funds(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------- signing

/// Sign `plan` with `kp`, and check the signature verifies against the key before it can
/// go anywhere. The key pair must belong to `plan.from`.
pub fn sign_plan(kp: &MlDsa65Keypair, plan: &Plan) -> Result<SignedTx, String> {
    if sign::address(kp) != plan.from {
        return Err("this key does not belong to the sending address".into());
    }
    let body = transfer(
        plan.chain_id,
        plan.from,
        plan.nonce,
        plan.valid_until,
        plan.to,
        Amount(plan.amount),
        FeeParams {
            max_fee_per_gas: plan.max_fee_per_gas,
            max_priority_fee_per_gas: plan.max_priority_fee_per_gas,
            gas_limit: plan.gas_limit,
        },
    );
    let tx = sign::sign(kp, body, &plan.genesis_id, plan.include_pk)
        .map_err(|_| "signing failed".to_string())?;
    tx.verify_with_key(
        plan.chain_id,
        &plan.genesis_id,
        bbc_crypto::SigScheme::MlDsa65,
        &kp.public_key(),
    )
    .map_err(|_| "the signature did not verify; nothing was sent".to_string())?;
    Ok(tx)
}

/// Dry-run `tx` on the node; `Ok(gas_used)` only if it would succeed in the next block.
pub fn simulate(node: &dyn NodeRpc, tx: &SignedTx, plan: &Plan) -> Result<u64, String> {
    let r = node.call(
        "bbc_simulate",
        json!({ "tx": hex_of(&tx.to_canonical_bytes()) }),
    )?;
    let ok = r.get("ok").and_then(Value::as_bool) == Some(true);
    let status = r.get("status").and_then(Value::as_str);
    if !ok || status != Some("success") {
        let why = r
            .pointer("/error/reason")
            .and_then(Value::as_str)
            .or(status)
            .unwrap_or("unknown");
        if why == "BadNonce" && plan.nonce > plan.state_nonce {
            return Err(
                "this wallet already has a transaction waiting to be mined; wait for the next \
                 block and try again (nothing was sent)"
                    .into(),
            );
        }
        return Err(format!(
            "the node says this transfer would fail ({}); nothing was sent",
            sanitize(why)
        ));
    }
    r.get("gas_used")
        .and_then(Value::as_u64)
        .ok_or_else(|| "the simulation has no gas figure".into())
}

/// Submit `tx`; returns the txid the node reports (checked against the local one).
pub fn submit(node: &dyn NodeRpc, tx: &SignedTx) -> Result<String, String> {
    let r = node.call(
        "bbc_sendRawTransaction",
        json!({ "tx": hex_of(&tx.to_canonical_bytes()) }),
    )?;
    let id = str_field(&r, "txid")?.to_string();
    if id != tx.body.txid().to_hex() {
        return Err(format!(
            "the node returned txid {} but the transaction's id is {}",
            sanitize(&id),
            tx.body.txid().to_hex()
        ));
    }
    Ok(id)
}

// ---------------------------------------------------------------- summary and confirmation

/// The text shown before anything is sent.
pub fn summary(plan: &Plan, gas_used: u64) -> String {
    let max_fee = plan.max_fee().unwrap_or(0);
    let expected = plan.expected_fee().unwrap_or(0);
    let total = plan.max_total().unwrap_or(0);
    let expected_total = plan.amount.saturating_add(expected);
    format!(
        "\nSend BBC\n\
         \x20 Network:      {net}\n\
         \x20 From:         {from}\n\
         \x20 To:           {to}\n\
         \x20 Amount:       {amount} BBC\n\
         \x20 Network fee:  {expected} BBC expected, at most {max_fee} BBC\n\
         \x20 Total:        {expected_total} BBC expected, at most {total} BBC leaves the wallet\n\
         \x20 Nonce:        {nonce}{first}\n\
         \x20 Checked:      the node simulated it: it would succeed in the next block ({gas_used} gas)\n\
         \x20 Valid until:  height {valid_until}\n",
        net = network_name(plan.network),
        from = plan.from.encode(plan.network),
        to = plan.to.encode(plan.network),
        amount = fmt_bbc(plan.amount),
        expected = fmt_bbc(expected),
        max_fee = fmt_bbc(max_fee),
        expected_total = fmt_bbc(expected_total),
        total = fmt_bbc(total),
        nonce = plan.nonce,
        first = if plan.include_pk {
            " (first spend: your public key is stored on chain with this transaction)"
        } else {
            ""
        },
        valid_until = plan.valid_until,
    )
}

/// Outcome of the confirmation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmed {
    /// Go ahead.
    Yes,
    /// The user did not confirm.
    No,
}

/// Ask for confirmation. With `--yes` nothing is asked, except that on mainnet
/// `--confirm-network mainnet` must also be given (checked by [`validate_flags`]).
/// Otherwise the user types `yes`; on mainnet, also the network name. Anything else (or
/// end of input) is a no.
pub fn confirm(
    network: Network,
    yes_flag: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Confirmed {
    if yes_flag {
        return Confirmed::Yes;
    }
    let mut ask = |prompt: &str, want: &str| -> bool {
        let _ = write!(out, "{prompt}");
        let _ = out.flush();
        let mut line = String::new();
        matches!(input.read_line(&mut line), Ok(n) if n > 0) && line.trim() == want
    };
    if !ask("Type yes to send: ", "yes") {
        return Confirmed::No;
    }
    if network == Network::Mainnet && !ask("This is MAINNET. Type mainnet to confirm: ", "mainnet")
    {
        return Confirmed::No;
    }
    Confirmed::Yes
}

/// Flag combinations that must be refused before anything runs.
pub fn validate_flags(
    network: Network,
    yes: bool,
    confirm_network: Option<&str>,
) -> Result<(), String> {
    if let Some(c) = confirm_network
        && c != network_name(network)
    {
        return Err(format!(
            "--confirm-network says '{}', but the network is {}",
            sanitize(c),
            network_name(network)
        ));
    }
    if network == Network::Mainnet && yes && confirm_network.is_none() {
        return Err(
            "on mainnet, --yes also needs --confirm-network mainnet (or leave --yes out and \
             type the confirmations)"
                .into(),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- password

fn trim_newline(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

/// One password line from `input`, without the terminal check (tests and `--password-stdin`).
fn read_password_line(input: &mut dyn BufRead) -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    input
        .read_line(&mut line)
        .map_err(|e| format!("could not read the password: {e}"))?;
    trim_newline(&mut line);
    if line.is_empty() {
        return Err("no password given".into());
    }
    Ok(line)
}

/// Read the password: one line from a pipe (`--password-stdin`), or typed with no echo.
pub fn read_password(
    from_stdin: bool,
    input: &mut dyn BufRead,
) -> Result<Zeroizing<String>, String> {
    if from_stdin {
        if std::io::stdin().is_terminal() {
            return Err("--password-stdin needs the password piped in, not typed".into());
        }
        return read_password_line(input);
    }
    let mut line = Zeroizing::new(String::new());
    prompt_hidden(&mut line, input)?;
    trim_newline(&mut line);
    if line.is_empty() {
        return Err("no password given".into());
    }
    Ok(line)
}

#[cfg(target_os = "linux")]
fn prompt_hidden(line: &mut String, input: &mut dyn BufRead) -> Result<(), String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    if !std::io::stdin().is_terminal() {
        return Err("stdin is not a terminal; pipe the password with --password-stdin".into());
    }
    let fd = rustix::stdio::stdin();
    let saved = tcgetattr(fd).map_err(|e| format!("cannot read the terminal settings: {e}"))?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    // Echo off, and the newline still shown after Enter.
    quiet.local_modes.insert(LocalModes::ECHONL);
    tcsetattr(fd, OptionalActions::Flush, &quiet)
        .map_err(|e| format!("cannot turn off echo: {e}"))?;
    // Restored on every path out of this function.
    struct Restore(rustix::termios::Termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = tcsetattr(rustix::stdio::stdin(), OptionalActions::Flush, &self.0);
        }
    }
    let _guard = Restore(saved);
    eprint!("Wallet password (typing is hidden): ");
    let _ = std::io::stderr().flush();
    let r = input.read_line(line);
    r.map(|_| ())
        .map_err(|e| format!("could not read the password: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn prompt_hidden(_line: &mut String, _input: &mut dyn BufRead) -> Result<(), String> {
    Err(
        "this build cannot hide typing on this system. Pipe the password in with \
         --password-stdin (docs/MINER-APP.md shows a PowerShell example)"
            .into(),
    )
}

// ---------------------------------------------------------------- command line

const HELP: &str = "\
bbc-miner-ui send: send BBC from a wallet this app created

USAGE:
  bbc-miner-ui send --network NAME --to ADDRESS --amount BBC [options]

  --network NAME        testnet, regtest (or mainnet once the mainnet genesis is pinned)
  --to ADDRESS          recipient (an address of that network)
  --amount BBC          decimal amount, e.g. 1.5 (up to 18 decimals)
  --from ADDRESS        sending wallet (default: the only wallet of that network)
  --fee BBC             most the network fee may be (default: the node's suggestion;
                        you pay the actual fee, normally less)
  --node-url URL        node (default: the app's saved node, http://127.0.0.1:8645/rpc);
                        must be on this computer, with rpc_allow_writes = true
  --data-dir PATH       where the wallets live (default: the app's data folder)
  --dry-run             sign and simulate, show the summary, send nothing
  --yes                 do not ask for confirmation (mainnet: also --confirm-network mainnet)
  --confirm-network N   with --yes on mainnet: the network name again
  --password-stdin      read the wallet password from the first line of stdin

The password is asked for with typing hidden (Linux terminal), or read from a pipe with
--password-stdin. It is never taken from arguments or environment variables.
Before anything is sent you see the network, recipient, amount, fee and total, and must
type yes (on mainnet, also the network name).";

#[derive(Debug, Default)]
struct Args {
    data: Option<PathBuf>,
    network: Option<String>,
    from: Option<String>,
    to: Option<String>,
    amount: Option<String>,
    fee: Option<String>,
    node_url: Option<String>,
    confirm_network: Option<String>,
    yes: bool,
    dry_run: bool,
    password_stdin: bool,
    help: bool,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let mut val = |name: &str| -> Result<String, String> {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match k.as_str() {
            "--help" | "-h" => a.help = true,
            "--yes" => a.yes = true,
            "--dry-run" => a.dry_run = true,
            "--password-stdin" => a.password_stdin = true,
            "--data-dir" => a.data = Some(PathBuf::from(val("--data-dir")?)),
            "--network" => a.network = Some(val("--network")?),
            "--from" => a.from = Some(val("--from")?),
            "--to" => a.to = Some(val("--to")?),
            "--amount" => a.amount = Some(val("--amount")?),
            "--fee" => a.fee = Some(val("--fee")?),
            "--node-url" => a.node_url = Some(val("--node-url")?),
            "--confirm-network" => a.confirm_network = Some(val("--confirm-network")?),
            other => return Err(format!("unknown option {}", sanitize(other))),
        }
    }
    Ok(a)
}

/// The wallet to send from: `--from` (must have a keystore here) or the only one.
fn pick_wallet(
    data: &std::path::Path,
    network: Network,
    from: Option<&str>,
) -> Result<wallet::WalletInfo, String> {
    let all = wallet::list(data, network);
    match from {
        Some(f) => {
            let addr = f.trim();
            all.into_iter()
                .find(|w| w.address == addr)
                .ok_or_else(|| "no wallet with that address in the data folder".into())
        }
        None => {
            let mut it = all.into_iter();
            match (it.next(), it.next()) {
                (Some(w), None) => Ok(w),
                (None, _) => Err("no wallet for that network in the data folder".into()),
                _ => Err("more than one wallet: choose one with --from ADDRESS".into()),
            }
        }
    }
}

/// Decrypt a keystore file; the same message for a wrong password and a damaged file.
pub fn load_key(file: &std::path::Path, password: &str) -> Result<MlDsa65Keypair, String> {
    let blob = std::fs::read(file).map_err(|e| format!("cannot read the key file: {e}"))?;
    let seed = decrypt_seed(&blob, password.as_bytes())
        .map_err(|_| "wrong password (or the key file is damaged)".to_string())?;
    Ok(MlDsa65Keypair::from_secret_seed(&seed))
}

/// Entry of `bbc-miner-ui send ...`: returns the process exit code
/// (0 sent / dry run done, 1 error, 3 not confirmed).
pub fn run(args: &[String]) -> i32 {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    match run_inner(args, &mut input) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn run_inner(args: &[String], input: &mut dyn BufRead) -> Result<i32, String> {
    let a = parse_args(args)?;
    if a.help {
        println!("{HELP}");
        return Ok(0);
    }
    let network = crate::settings::parse_network(
        a.network
            .as_deref()
            .ok_or("missing --network (testnet, regtest)")?,
    )?;
    let to_text = a.to.as_deref().ok_or("missing --to ADDRESS")?;
    let to = crate::settings::parse_address(to_text, network)?;
    let amount = parse_bbc(a.amount.as_deref().ok_or("missing --amount BBC")?)?;
    let fee_cap = a.fee.as_deref().map(parse_bbc).transpose()?;
    validate_flags(network, a.yes, a.confirm_network.as_deref())?;

    let data = a
        .data
        .clone()
        .or_else(crate::settings::default_data_dir)
        .ok_or("cannot find the data folder; pass --data-dir PATH")?;
    let w = pick_wallet(&data, network, a.from.as_deref())?;
    let from = crate::settings::parse_address(&w.address, network)?;
    let url = a
        .node_url
        .clone()
        .unwrap_or_else(|| crate::settings::load(&data).node_url);
    let client = RpcClient::new(
        parse_url(&url).map_err(|e| e.to_string())?,
        Duration::from_secs(30),
    );

    let req = Request {
        network,
        from,
        to,
        amount,
        fee_cap,
    };
    let plan = make_plan(&client, &req)?;

    let password = read_password(a.password_stdin, input)?;
    let kp = load_key(&w.file, &password)?;
    drop(password);
    let tx = sign_plan(&kp, &plan)?;
    drop(kp);
    let gas_used = simulate(&client, &tx, &plan)?;
    println!("{}", summary(&plan, gas_used));
    if a.dry_run {
        println!("Dry run: nothing was sent.");
        return Ok(0);
    }
    let mut out = std::io::stdout();
    if confirm(network, a.yes, input, &mut out) != Confirmed::Yes {
        println!("Not confirmed: nothing was sent.");
        return Ok(3);
    }
    let txid = submit(&client, &tx)?;
    println!(
        "Sent. Transaction id: {txid}\nIt is in the node's queue; it is final after the \
         confirmations your node recommends (bbc_chainInfo finality)."
    );
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;

    #[test]
    fn amounts_parse_and_print_exactly() {
        assert_eq!(parse_bbc("1").unwrap(), UNIT);
        assert_eq!(parse_bbc("0.5").unwrap(), UNIT / 2);
        assert_eq!(parse_bbc(".5").unwrap(), UNIT / 2);
        assert_eq!(parse_bbc("0.000000000000000001").unwrap(), 1);
        assert_eq!(parse_bbc("123.456").unwrap(), 123_456_000_000_000_000_000);
        for bad in [
            "",
            ".",
            "1.",
            "-1",
            "+1",
            "1e3",
            "1,5",
            " 1",
            "1 ",
            "0x10",
            "1.0000000000000000001",
            "abc",
            "1..2",
        ] {
            assert!(parse_bbc(bad).is_err(), "{bad:?}");
        }
        assert!(parse_bbc(&format!("{}", u128::MAX)).is_err(), "overflow");
        for v in [
            0u128,
            1,
            UNIT,
            UNIT + 1,
            1_500_000_000_000_000_000,
            7 * UNIT / 3,
        ] {
            assert_eq!(parse_bbc(&fmt_bbc(v)).unwrap(), v, "{v}");
        }
        assert_eq!(fmt_bbc(UNIT + 1), "1.000000000000000001");
        assert_eq!(fmt_bbc(UNIT / 2), "0.5");
    }

    // ---- a fake node

    struct Fake {
        network: &'static str,
        chain_id: u64,
        genesis: String,
        spendable: &'static str,
        key_scheme: Value,
        calls: RefCell<Vec<String>>,
        sim_ok: bool,
    }

    impl Fake {
        fn regtest(spendable: &'static str) -> Self {
            Fake {
                network: "regtest",
                chain_id: u64::from(bbc_types::params::ChainParams::regtest().chain_id),
                genesis: "22".repeat(32),
                spendable,
                key_scheme: Value::Null,
                calls: RefCell::default(),
                sim_ok: true,
            }
        }
    }

    impl NodeRpc for Fake {
        fn call(&self, method: &str, _params: Value) -> Result<Value, String> {
            self.calls.borrow_mut().push(method.into());
            Ok(match method {
                "bbc_chainInfo" => json!({
                    "network": self.network, "chain_id": self.chain_id,
                    "genesis_id": self.genesis, "best_height": 100,
                }),
                "bbc_getAccount" => json!({
                    "next_nonce": 4, "nonce": 4, "spendable": self.spendable,
                    "key_scheme": self.key_scheme,
                }),
                "bbc_estimateFee" => json!({
                    "next_base_fee": "1000", "tip_normal": "200",
                    "max_fee_per_gas": "2200",
                    "transfer_gas_first_spend": 177_848, "transfer_gas": 106_552,
                }),
                "bbc_simulate" if self.sim_ok => {
                    json!({"ok": true, "status": "success", "gas_used": 177_848})
                }
                "bbc_simulate" => {
                    json!({"ok": false, "status": null, "error": {"reason": "BadNonce"}})
                }
                other => return Err(format!("unexpected {other}")),
            })
        }
    }

    fn kp() -> MlDsa65Keypair {
        MlDsa65Keypair::from_seed(&[7; 32])
    }

    fn req(amount: u128) -> Request {
        Request {
            network: Network::Regtest,
            from: sign::address(&kp()),
            to: Address([9; 32]),
            amount,
            fee_cap: None,
        }
    }

    #[test]
    fn plan_uses_node_figures_and_first_spend_gas() {
        let n = Fake::regtest("1000000000000000000000000");
        let p = make_plan(&n, &req(5)).unwrap();
        assert_eq!((p.nonce, p.gas_limit, p.include_pk), (4, 177_848, true));
        assert_eq!(p.max_fee_per_gas, 2200);
        assert_eq!(p.max_fee(), Some(177_848 * 2200));
        // expected: base 1000 + tip 200 per gas
        assert_eq!(p.expected_fee(), Some(177_848 * 1200));
        assert_eq!(p.valid_until, 100 + VALID_FOR_BLOCKS);
        // a registered key: no public key in the witness, the cheaper gas
        let mut n2 = Fake::regtest("1000000000000000000000000");
        n2.key_scheme = json!(1);
        let p2 = make_plan(&n2, &req(5)).unwrap();
        assert_eq!((p2.gas_limit, p2.include_pk), (106_552, false));
    }

    #[test]
    fn signature_verifies_and_matches_the_plan() {
        let n = Fake::regtest("1000000000000000000000000");
        let plan = make_plan(&n, &req(5)).unwrap();
        let tx = sign_plan(&kp(), &plan).unwrap();
        let k = kp();
        tx.verify_with_key(
            plan.chain_id,
            &plan.genesis_id,
            bbc_crypto::SigScheme::MlDsa65,
            &k.public_key(),
        )
        .unwrap();
        // a different genesis or chain id does not verify
        assert!(
            tx.verify_with_key(
                plan.chain_id,
                &Hash32([1; 32]),
                bbc_crypto::SigScheme::MlDsa65,
                &k.public_key()
            )
            .is_err()
        );
        assert_eq!(tx.body.nonce, 4);
        assert_eq!(tx.body.gas_limit, plan.gas_limit);
        assert!(tx.witness.public_key.is_some());
        match &tx.body.action {
            bbc_types::Action::Transfer { to, amount } => {
                assert_eq!((*to, amount.0), (Address([9; 32]), 5));
            }
            other => panic!("{other:?}"),
        }
        // the canonical bytes round-trip, so the node will accept the format
        let bytes = tx.to_canonical_bytes();
        let back = SignedTx::decode_untrusted(&bytes).unwrap();
        assert_eq!(back.body.txid(), tx.body.txid());
        // a key of another wallet is refused
        let other = MlDsa65Keypair::from_seed(&[8; 32]);
        assert!(sign_plan(&other, &plan).is_err());
    }

    #[test]
    fn insufficient_funds_is_refused_before_any_key_use() {
        // needs amount + 177_848 * 2200 = 391_265_600 + amount
        let n = Fake::regtest("391265600");
        let e = make_plan(&n, &req(1)).unwrap_err();
        assert!(e.contains("insufficient funds"), "{e}");
        // exactly enough passes
        let n = Fake::regtest("391265601");
        assert!(make_plan(&n, &req(1)).is_ok());
        // a zero amount is refused
        assert!(make_plan(&n, &req(0)).is_err());
        // no signing or simulate call was needed to refuse
        let n = Fake::regtest("1");
        assert!(make_plan(&n, &req(5)).is_err());
        assert!(!n.calls.borrow().iter().any(|c| c == "bbc_simulate"));
    }

    #[test]
    fn wrong_network_chain_or_genesis_is_refused() {
        let mut n = Fake::regtest("1000000000000000000000000");
        n.network = "testnet";
        assert!(make_plan(&n, &req(5)).unwrap_err().contains("testnet"));
        let mut n = Fake::regtest("1000000000000000000000000");
        n.chain_id = 12345;
        assert!(make_plan(&n, &req(5)).is_err());
        let mut n = Fake::regtest("1000000000000000000000000");
        n.genesis = "xyz".into();
        assert!(make_plan(&n, &req(5)).is_err());
    }

    #[test]
    fn fee_cap_is_a_ceiling_and_a_floor_is_enforced() {
        let n = Fake::regtest("1000000000000000000000000");
        let mut r = req(5);
        // cap = 1500 per gas × gas
        r.fee_cap = Some(177_848 * 1500);
        let p = make_plan(&n, &r).unwrap();
        assert_eq!(p.max_fee_per_gas, 1500);
        assert_eq!(p.max_priority_fee_per_gas, 200);
        // cap below the base fee: refused with the minimum
        r.fee_cap = Some(177_848 * 999);
        let e = make_plan(&n, &r).unwrap_err();
        assert!(e.contains("too low"), "{e}");
        // cap leaving less than the tip: the tip shrinks to what fits
        r.fee_cap = Some(177_848 * 1100);
        let p = make_plan(&n, &r).unwrap();
        assert_eq!(p.max_priority_fee_per_gas, 100);
        // the fee shown never exceeds the cap
        assert!(p.expected_fee().unwrap() <= p.max_fee().unwrap());
    }

    #[test]
    fn bad_addresses_are_rejected() {
        use crate::settings::parse_address;
        let good = Address([3; 32]).encode(Network::Regtest);
        assert!(parse_address(&good, Network::Regtest).is_ok());
        // wrong network, bad checksum, garbage, empty
        assert!(parse_address(&good, Network::Testnet).is_err());
        let mut bad = good.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'q' { 'p' } else { 'q' });
        assert!(parse_address(&bad, Network::Regtest).is_err());
        assert!(parse_address("not an address", Network::Regtest).is_err());
        assert!(parse_address("", Network::Regtest).is_err());
        // a mainnet address is refused while mainnet is not launched
        let m = Address([3; 32]).encode(Network::Mainnet);
        assert!(parse_address(&m, Network::Regtest).is_err());
    }

    #[test]
    fn simulation_failure_blocks_the_send() {
        let mut n = Fake::regtest("1000000000000000000000000");
        n.sim_ok = false;
        let plan = make_plan(&n, &req(5)).unwrap();
        let tx = sign_plan(&kp(), &plan).unwrap();
        let e = simulate(&n, &tx, &plan).unwrap_err();
        assert!(
            e.contains("BadNonce") && e.contains("nothing was sent"),
            "{e}"
        );
    }

    #[test]
    fn a_pending_transaction_gets_a_plain_message() {
        let mut n = Fake::regtest("1000000000000000000000000");
        n.sim_ok = false;
        let mut plan = make_plan(&n, &req(5)).unwrap();
        plan.state_nonce = 3; // one still queued
        let tx = sign_plan(&kp(), &plan).unwrap();
        let e = simulate(&n, &tx, &plan).unwrap_err();
        assert!(e.contains("waiting to be mined"), "{e}");
    }

    fn ask(network: Network, yes: bool, typed: &str) -> (Confirmed, String) {
        let mut input = Cursor::new(typed.as_bytes().to_vec());
        let mut out = Vec::new();
        let c = confirm(network, yes, &mut input, &mut out);
        (c, String::from_utf8(out).unwrap())
    }

    #[test]
    fn confirmation_rules() {
        assert_eq!(ask(Network::Regtest, false, "yes\n").0, Confirmed::Yes);
        assert_eq!(ask(Network::Regtest, false, "y\n").0, Confirmed::No);
        assert_eq!(ask(Network::Regtest, false, "YES\n").0, Confirmed::No);
        assert_eq!(
            ask(Network::Regtest, false, "").0,
            Confirmed::No,
            "EOF is a no"
        );
        assert_eq!(ask(Network::Regtest, true, "").0, Confirmed::Yes);
        // mainnet: yes, then the network name
        assert_eq!(
            ask(Network::Mainnet, false, "yes\nmainnet\n").0,
            Confirmed::Yes
        );
        assert_eq!(ask(Network::Mainnet, false, "yes\n").0, Confirmed::No);
        assert_eq!(
            ask(Network::Mainnet, false, "yes\ntestnet\n").0,
            Confirmed::No
        );
        assert_eq!(
            ask(Network::Mainnet, false, "mainnet\nyes\n").0,
            Confirmed::No
        );
        let (_, shown) = ask(Network::Mainnet, false, "yes\nmainnet\n");
        assert!(shown.contains("MAINNET"));
        // --yes on mainnet needs --confirm-network mainnet
        assert!(validate_flags(Network::Mainnet, true, None).is_err());
        assert!(validate_flags(Network::Mainnet, true, Some("testnet")).is_err());
        assert!(validate_flags(Network::Mainnet, true, Some("mainnet")).is_ok());
        assert!(validate_flags(Network::Mainnet, false, None).is_ok());
        assert!(validate_flags(Network::Regtest, true, None).is_ok());
        assert!(validate_flags(Network::Regtest, true, Some("mainnet")).is_err());
    }

    #[test]
    fn summary_shows_every_figure_and_no_secret() {
        let n = Fake::regtest("1000000000000000000000000");
        let plan = make_plan(&n, &req(UNIT + 1)).unwrap();
        let s = summary(&plan, 177_848);
        for want in [
            "regtest",
            &plan.from.encode(Network::Regtest),
            &plan.to.encode(Network::Regtest),
            "1.000000000000000001 BBC",
            &fmt_bbc(plan.max_fee().unwrap()),
            &fmt_bbc(plan.max_total().unwrap()),
            "first spend",
        ] {
            assert!(s.contains(want), "{want}\n{s}");
        }
    }

    #[test]
    fn password_from_a_pipe_is_one_line_and_never_empty() {
        // Drive the pipe reader directly: a test process stdin may be a TTY here.
        let mut i = Cursor::new(b"correct horse battery\r\nyes\n".to_vec());
        let p = read_password_line(&mut i).unwrap();
        assert_eq!(p.as_str(), "correct horse battery");
        let mut rest = String::new();
        i.read_line(&mut rest).unwrap();
        assert_eq!(rest, "yes\n", "the confirmation line stays unread");
        let mut e = Cursor::new(b"\n".to_vec());
        assert!(read_password_line(&mut e).is_err());
        // without --password-stdin a non-terminal stdin is refused, not read
        if !std::io::stdin().is_terminal() {
            let mut i = Cursor::new(b"correct horse battery\n".to_vec());
            assert!(read_password(false, &mut i).is_err());
        }
    }

    #[test]
    fn keystore_roundtrip_and_wrong_password() {
        let d = std::env::temp_dir().join(format!("bbc-send-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let fast = bbc_crypto::keystore::KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let w = wallet::create_with(&d, Network::Regtest, "correct horse battery", fast).unwrap();
        let k = load_key(&w.file, "correct horse battery").unwrap();
        assert_eq!(sign::address(&k).encode(Network::Regtest), w.address);
        let e = load_key(&w.file, "wrong password here").err().unwrap();
        assert!(e.contains("wrong password") && !e.contains("here"), "{e}");
        let picked = pick_wallet(&d, Network::Regtest, None).unwrap();
        assert_eq!(picked.address, w.address);
        assert!(pick_wallet(&d, Network::Regtest, Some("rbbc1nope")).is_err());
        assert!(pick_wallet(&d, Network::Testnet, None).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn args_are_strict() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(a(&["--bogus"]).is_err());
        assert!(a(&["--to"]).is_err());
        let ok = a(&[
            "--network",
            "regtest",
            "--to",
            "x",
            "--amount",
            "1",
            "--yes",
        ])
        .unwrap();
        assert!(ok.yes && !ok.dry_run && ok.network.as_deref() == Some("regtest"));
    }
}
