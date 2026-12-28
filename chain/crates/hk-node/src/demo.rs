//! The P0 storyline as a live on-chain demo (0.7 / gate G0).
//!
//! Genesis (`demo::genesis_accounts` + `demo::alloc`) seeds five L-ratchet accounts —
//! org (funded $50), agents A/B/C, and a merchant. `demo::run` then drives the exact
//! storyline from the verified test, but as real transactions over the RPC of a live
//! validator: org builds an oversubscribed mandate tree, two agents pay, the third's
//! overspend is REJECTED BY CONSENSUS (shown via its receipt), the org revokes it,
//! then agent B streams 1,000 PayWord micropayments settled in one shot.
//!
//! Run against a live devnet:  hk-node demo http://127.0.0.1:26000

use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use hk_crypto::hash::{shake256_32, DOM_ACCOUNT_ID};
use hk_crypto::lamport;
use hk_crypto::payword::PaywordChain;
use hk_primitives::{Amount, ChannelId, H256};
use hk_state::tx::{signing_digest, SignedTx, Tx};
use hk_state::{Genesis, GenesisAccount, State};

const M: Amount = 1_000_000; // $1 in micro-units
const BIG_EXPIRY: u64 = 10_000_000;
const NAMES: [&str; 5] = ["org", "agent-a", "agent-b", "agent-c", "merchant"];

pub(crate) fn usd() -> H256 {
    H256([9u8; 32])
}

pub(crate) fn account_id(name: &str) -> H256 {
    H256(shake256_32(DOM_ACCOUNT_ID, &[name.as_bytes()]))
}

pub(crate) fn commit_at(seed: &[u8], nonce: u64) -> H256 {
    let (_, pk) = lamport::keygen(seed, nonce);
    H256(lamport::pk_commit(&pk))
}

/// Genesis accounts for the devnet (auth_commit at nonce 0).
pub fn genesis_accounts() -> Vec<GenesisAccount> {
    NAMES
        .iter()
        .map(|n| GenesisAccount { id: account_id(n), auth_commit: commit_at(n.as_bytes(), 0) })
        .collect()
}

/// org starts with $50; everyone else at zero (they receive/authorize, not fund).
pub fn alloc() -> Vec<(H256, H256, Amount)> {
    vec![(account_id("org"), usd(), 50 * M)]
}

/// Complete demo genesis (embedded in the devnet by `hk-node testnet`).
pub fn genesis(time: u64) -> Genesis {
    Genesis { time, accounts: genesis_accounts(), alloc: alloc(), fee: None, assets: vec![] }
}

// ---------------------------------------------------------------------------
// Demo wallet — local L-ratchet, exactly like the verified test's Keychain.
// ---------------------------------------------------------------------------

pub(crate) struct Wallet {
    seed: Vec<u8>,
    pub(crate) id: H256,
    pub(crate) next_nonce: u64,
}

impl Wallet {
    pub(crate) fn new(name: &str) -> Self {
        Self { seed: name.as_bytes().to_vec(), id: account_id(name), next_nonce: 0 }
    }

    /// U1/U2: a wallet over an ARBITRARY seed + id at a given ratchet position —
    /// the self-custodied account files (`account-new`) and the faucet use this.
    pub(crate) fn from_seed(seed: Vec<u8>, id: H256, next_nonce: u64) -> Self {
        Self { seed, id, next_nonce }
    }

    pub(crate) fn sign(&mut self, payload: Tx) -> SignedTx {
        let nonce = self.next_nonce;
        let (sk, pk) = lamport::keygen(&self.seed, nonce);
        let next_auth = commit_at(&self.seed, nonce + 1);
        let digest = signing_digest(&payload, &self.id, nonce, &next_auth).expect("digest");
        let sig = lamport::sign(&sk, &digest);
        self.next_nonce += 1;
        SignedTx { sender: self.id, nonce, payload, next_auth, lamport_pk: pk, sig }
    }

    /// After an on-chain REJECTION (chain didn't ratchet), roll the local key back.
    pub(crate) fn rollback(&mut self) {
        self.next_nonce -= 1;
    }
}

// ---------------------------------------------------------------------------
// Blocking JSON-RPC client (std only)
// ---------------------------------------------------------------------------

pub(crate) fn rpc(base: &str, method: &str, params: Value) -> Value {
    // K6 (v0.15.1): one https-capable client for every endpoint. The previous version
    // opened a raw TcpStream and only stripped "http://", so `https://rpc.hashkinetics.org`
    // (the public edge) and `https://prover.hashkinetics.org` were unreachable from the
    // stock binary — every README command against the public RPC silently failed.
    match post_json(base, &json!({ "method": method, "params": params }), 30) {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
}

/// Blocking JSON POST to `base` (scheme optional — a bare host:port means http://),
/// `timeout_secs` end to end. Non-2xx answers still carry the server's JSON body
/// (our RPC returns `{"error": …}` with a status), so the caller sees the reason.
pub(crate) fn post_json(base: &str, body: &Value, timeout_secs: u64) -> Result<Value, String> {
    let url = if base.starts_with("http://") || base.starts_with("https://") {
        base.to_string()
    } else {
        format!("http://{base}")
    };
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .build();
    match agent.post(&url).send_json(body.clone()) {
        Ok(resp) => resp.into_json::<Value>().map_err(|e| format!("{url}: unparseable response: {e}")),
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            serde_json::from_str::<Value>(&text).map_err(|_| format!("{url}: HTTP {code}: {}", text.chars().take(200).collect::<String>()))
        }
        Err(e) => Err(format!("{url}: {e}")),
    }
}

pub(crate) fn submit(base: &str, tx: &SignedTx) -> String {
    let v = rpc(base, "hk_submitTx", json!({ "tx": serde_json::to_value(tx).unwrap() }));
    v.get("result")
        .and_then(|r| r.get("txid"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            // LOUD: a tx that never entered the mempool can't fail later with a receipt.
            println!("   ✗ submit FAILED (tx never entered the mempool): {v}");
            format!("submit-failed: {v}")
        })
}

/// What a node answered to one `hk_submitTx` (`submit_answer`), for a caller that must tell
/// "the node did not take the transaction" from "no answer". `submit` above keeps answering
/// the txid or one `submit-failed` text for both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubmitAnswer {
    /// The node took the transaction into its pool: the txid.
    Accepted(String),
    /// The node answered that it did not accept the transaction, with its reason: the
    /// transaction is not in that node's pool.
    Refused(String),
    /// Neither: the call failed or timed out, or its body says neither. The transaction may
    /// be in the node's pool or not.
    Unknown(String),
}

/// One answer to `hk_submitTx` — the JSON body, or the client's error when no body came — as
/// a `SubmitAnswer`. `Refused` is read only from the node's own `accepted: false`, `Accepted`
/// only from a text `txid`; an error body and any other JSON are `Unknown`. Never panics.
pub(crate) fn read_submit_answer(answer: &Result<Value, String>) -> SubmitAnswer {
    let body = match answer {
        Ok(body) => body,
        Err(e) => return SubmitAnswer::Unknown(e.clone()),
    };
    let result = body.get("result");
    if result.and_then(|r| r.get("accepted")).and_then(|a| a.as_bool()) == Some(false) {
        let reason = result.and_then(|r| r.get("reason")).and_then(|x| x.as_str()).unwrap_or("no reason given");
        return SubmitAnswer::Refused(reason.to_string());
    }
    match result.and_then(|r| r.get("txid")).and_then(|t| t.as_str()) {
        Some(txid) => SubmitAnswer::Accepted(txid.to_string()),
        None => SubmitAnswer::Unknown(body.to_string()),
    }
}

/// `hk_submitTx` for `tx` at the node `base`, read by `read_submit_answer`.
pub(crate) fn submit_answer(base: &str, tx: &SignedTx) -> SubmitAnswer {
    let body = json!({ "method": "hk_submitTx", "params": { "tx": serde_json::to_value(tx).unwrap() } });
    read_submit_answer(&post_json(base, &body, 30))
}

/// `wait`, but bound to a specific tx: on timeout, pull the node's answer for it and say
/// WHICH failure this is — included-but-REJECTED (the receipt names the rule), left out of
/// the block by the node asked ("not proposed", with the reason) and never-included (no
/// answer at all) are different cases.
pub(crate) fn wait_tx<F: FnMut() -> bool>(
    base: &str,
    label: &str,
    txid: &str,
    mut pred: F,
) -> bool {
    if txid.starts_with("submit-failed") {
        return false; // already loud
    }
    // P6: a tx the chain has already REJECTED will never satisfy `pred` — say so at once
    // instead of waiting the full 30 s (gates run dozens of refusals). The same holds for a
    // tx the node asked answers "not proposed" for (`ends_the_wait`).
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_probe = Instant::now();
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        if last_probe.elapsed() >= Duration::from_millis(900) {
            last_probe = Instant::now();
            if let Some(line) = ends_the_wait(txid, &tx_answer(base, txid)) {
                println!("{line}");
                return false;
            }
        }
        sleep(Duration::from_millis(400));
    }
    println!("   ⚠ timed out waiting for: {label}");
    println!("{}", tx_line(txid, &tx_answer(base, txid)));
    false
}

pub(crate) fn balance(base: &str, id: &H256) -> Amount {
    balance_of(base, id, &usd())
}

/// P6: the transparent balance of `id` in `asset`.
pub(crate) fn balance_of(base: &str, id: &H256, asset: &H256) -> Amount {
    let v = rpc(base, "hk_balance", json!({ "id": hex::encode(id.0), "asset": hex::encode(asset.0) }));
    v.get("result")
        .and_then(|r| r.get("amount"))
        .and_then(|a| a.as_str())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn account_nonce(base: &str, id: &H256) -> Option<u64> {
    let v = rpc(base, "hk_getAccount", json!({ "id": hex::encode(id.0) }));
    let r = v.get("result")?;
    if r.get("found")?.as_bool()? {
        r.get("nonce")?.as_u64()
    } else {
        None
    }
}

/// The detail of the receipt of a committed block for `txid`, when the node holds one.
/// The tools of this crate read all three answers through `tx_answer` below.
#[allow(dead_code)] // for a caller that wants the receipt of a committed block alone
pub(crate) fn receipt(base: &str, txid: &str) -> Option<String> {
    let v = rpc(base, "hk_getReceipt", json!({ "txid": txid }));
    let r = v.get("result")?;
    if r.get("found")?.as_bool()? {
        r.get("detail")?.as_str().map(str::to_string)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// `hk_getReceipt`'s three answers — the one reader of this crate
// ---------------------------------------------------------------------------

/// What a node answers for one transaction (`hk_getReceipt`), as every tool of this crate
/// that must tell the three answers apart reads it (`tx_answer`). `receipt` above keeps
/// answering the first of them alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TxAnswer {
    /// The node holds a receipt of a committed block for the transaction: its detail (the
    /// detail of a refusal begins with `rejected`).
    OnChain(String),
    /// No receipt, and the node asked left the transaction out of a block it built, because
    /// applying it to the chain's state at that moment would have been refused: the reason
    /// in the chain's words, and the height of the block that node was building. The
    /// transaction is in no block and took no nonce and no fee. The answer is that one
    /// node's and it is NOT FINAL: another node's proposer may still include the
    /// transaction, and then a receipt (applied or rejected) is answered for the same txid.
    NotProposed { reason: String, height: u64 },
    /// Neither: no receipt, and nothing said about the transaction.
    Nothing,
}

/// One `hk_getReceipt` answer (the whole JSON body) as a `TxAnswer`. A receipt wins over
/// everything beside it; "not proposed" is read only from `found: false` with an object
/// that carries a text `reason` and a whole, non-negative `height`; any other JSON — an
/// error body, a missing, null or malformed `not_proposed`, the answer of a node that does
/// not know the field — is `Nothing`. Never panics.
pub(crate) fn read_tx_answer(v: &Value) -> TxAnswer {
    let Some(r) = v.get("result") else { return TxAnswer::Nothing };
    match r.get("found").and_then(|f| f.as_bool()) {
        Some(true) => match r.get("detail").and_then(|d| d.as_str()) {
            Some(detail) => TxAnswer::OnChain(detail.to_string()),
            None => TxAnswer::Nothing,
        },
        Some(false) => {
            let left_out = r.get("not_proposed");
            let reason = left_out.and_then(|n| n.get("reason")).and_then(|x| x.as_str());
            let height = left_out.and_then(|n| n.get("height")).and_then(|x| x.as_u64());
            match (reason, height) {
                (Some(reason), Some(height)) => TxAnswer::NotProposed { reason: reason.to_string(), height },
                _ => TxAnswer::Nothing,
            }
        }
        None => TxAnswer::Nothing,
    }
}

/// The answer of the node at `base` for `txid` (a failed call is `Nothing`).
pub(crate) fn tx_answer(base: &str, txid: &str) -> TxAnswer {
    read_tx_answer(&rpc(base, "hk_getReceipt", json!({ "txid": txid })))
}

/// Every text this crate prints or stores for a "not proposed" answer begins with these
/// words (the bridge attestor finds its own note by them).
pub(crate) const NOT_PROPOSED_WORDS: &str = "not proposed by the node asked";

/// The one text for a "not proposed" answer: who says it, the reason, and that it is no
/// receipt and not final.
pub(crate) fn not_proposed_text(reason: &str, height: u64) -> String {
    format!(
        "{NOT_PROPOSED_WORDS}: it left this transaction out of the block it built at height {height}, \
         because the chain would have refused it: {reason} — the transaction is in no block and took no \
         nonce and no fee; this is not final (another node may still include it)"
    )
}

/// One line about `txid` for each of the three answers.
fn tx_line(txid: &str, answer: &TxAnswer) -> String {
    match answer {
        TxAnswer::OnChain(r) => format!("   ⛔ consensus receipt for {txid}: {r}"),
        TxAnswer::NotProposed { reason, height } => {
            format!("   ∅ no receipt for {txid}: {}", not_proposed_text(reason, *height))
        }
        TxAnswer::Nothing => format!("   ∅ no receipt for {txid} — the tx was NEVER included in a block"),
    }
}

/// What ends a wait for a transaction's effect before its deadline (`wait_tx`): a receipt of
/// a committed block that refused it, or the node's "not proposed" — the line to print.
/// An applied receipt and no answer do not end it (the effect is what is waited for).
pub(crate) fn ends_the_wait(txid: &str, answer: &TxAnswer) -> Option<String> {
    match answer {
        TxAnswer::OnChain(r) if r.starts_with("rejected") => Some(tx_line(txid, answer)),
        TxAnswer::NotProposed { .. } => Some(tx_line(txid, answer)),
        TxAnswer::OnChain(_) | TxAnswer::Nothing => None,
    }
}

/// The two forms in which a step that EXPECTS the chain to refuse a transaction sees the
/// refusal: a node that builds a block leaves out what the chain would refuse and answers
/// "not proposed" for it; a block that carries the transaction all the same gives it a
/// `rejected` receipt. Either way the chain's nonce did not move for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A receipt of a committed block whose detail begins with `rejected`.
    OnChain(String),
    /// The node asked left the transaction out of the block it built (not final).
    NotProposed { reason: String, height: u64 },
}

impl Refusal {
    /// The refusal in the chain's words: the receipt's detail, or the reason.
    pub(crate) fn words(&self) -> &str {
        match self {
            Refusal::OnChain(detail) => detail.as_str(),
            Refusal::NotProposed { reason, .. } => reason.as_str(),
        }
    }

    /// One line that says which of the two forms this is.
    pub(crate) fn line(&self) -> String {
        match self {
            Refusal::OnChain(detail) => format!("consensus receipt (in a block): {detail}"),
            Refusal::NotProposed { reason, height } => not_proposed_text(reason, *height),
        }
    }
}

/// One answer, read by a step that expects a refusal: `None` — nothing yet, keep waiting;
/// `Some(Ok(_))` — refused, in one of the two forms; `Some(Err(detail))` — a receipt of a
/// committed block that APPLIED the transaction, which fails the step.
pub(crate) fn expected_refusal(answer: &TxAnswer) -> Option<Result<Refusal, String>> {
    match answer {
        TxAnswer::OnChain(detail) if detail.starts_with("rejected") => Some(Ok(Refusal::OnChain(detail.clone()))),
        TxAnswer::OnChain(detail) => Some(Err(detail.clone())),
        TxAnswer::NotProposed { reason, height } => {
            Some(Ok(Refusal::NotProposed { reason: reason.clone(), height: *height }))
        }
        TxAnswer::Nothing => None,
    }
}

/// A signer's next nonce after the node answered "not proposed" for its transaction: the
/// account's nonce as the node answers it (`chain`); the present value when that read gave
/// nothing. Never arithmetic on the signer's own count.
pub(crate) fn nonce_after_not_proposed(present: u64, chain: Option<u64>) -> u64 {
    chain.unwrap_or(present)
}

/// A step that EXPECTS the chain to refuse `txid`, signed by `w` just before: waits as
/// `wait` does (a node answers "not proposed" only for a block it built itself, so on a
/// devnet of several seats the answer may take a few blocks), prints which of the two
/// forms it got, and settles `w`'s next nonce — one step back after a `rejected` receipt
/// and after a wait that saw nothing (the chain did not ratchet), the account's nonce as
/// the node answers it after "not proposed". An applied receipt is an error.
pub(crate) fn expect_refusal(
    base: &str,
    label: &str,
    indent: &str,
    txid: &str,
    w: &mut Wallet,
) -> eyre::Result<Option<Refusal>> {
    let mut seen = None;
    wait(label, || {
        seen = expected_refusal(&tx_answer(base, txid));
        seen.is_some()
    });
    match seen {
        Some(Err(applied)) => {
            eyre::bail!("{label}: the chain was expected to refuse {txid}, but a block applied it: {applied}");
        }
        Some(Ok(refusal)) => {
            println!("{indent}⛔ {}", refusal.line());
            match &refusal {
                Refusal::OnChain(_) => w.rollback(),
                Refusal::NotProposed { .. } => {
                    let chain = account_nonce(base, &w.id);
                    if chain.is_none() {
                        println!(
                            "{indent}⚠ the account's nonce could not be read from the node — this wallet's next nonce stays {}",
                            w.next_nonce
                        );
                    }
                    w.next_nonce = nonce_after_not_proposed(w.next_nonce, chain);
                }
            }
            Ok(Some(refusal))
        }
        None => {
            w.rollback();
            Ok(None)
        }
    }
}

pub(crate) fn chain_height(base: &str) -> u64 {
    rpc(base, "hk_chainInfo", json!({}))
        .get("result")
        .and_then(|r| r.get("height"))
        .and_then(|h| h.as_u64())
        .unwrap_or(0)
}

pub(crate) fn wait<F: FnMut() -> bool>(label: &str, mut f: F) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        sleep(Duration::from_millis(400));
    }
    println!("   ⚠ timed out waiting for: {label}");
    false
}

/// `$2`, `$0.5`, `$1.000001` — whole units, with the fraction only when there is one
/// (P6: sub-unit notes are common once a second asset is in play; `$0` for 0.5 was a lie).
pub(crate) fn dollars(a: Amount) -> String {
    let whole = a / M;
    let frac = a % M;
    if frac == 0 {
        format!("${whole}")
    } else {
        let f = format!("{frac:06}");
        format!("${whole}.{}", f.trim_end_matches('0'))
    }
}

// ---------------------------------------------------------------------------
// The storyline
// ---------------------------------------------------------------------------

pub fn run(base: &str) -> eyre::Result<()> {
    println!("\n=== HashKinetics P0 demo — live on {base} ===");
    if !wait("node RPC reachable", || chain_height(base) >= 1) {
        eyre::bail!("node not reachable / not producing blocks at {base}");
    }
    println!("Chain is live at height {}.\n", chain_height(base));

    let mut org = Wallet::new("org");
    let mut a = Wallet::new("agent-a");
    let mut b = Wallet::new("agent-b");
    let mut c = Wallet::new("agent-c");
    let mut merchant = Wallet::new("merchant");

    let (m0, ma, mb, mc) = (H256([0xA0; 32]), H256([0xA1; 32]), H256([0xA2; 32]), H256([0xA3; 32]));
    let usd = usd();

    // 1) org builds the tree — children oversubscribe: 20+25+20 = $65 over a $50 root.
    println!("[1] org funds a $50 mandate and delegates to 3 agents (oversubscribed to $65)...");
    let mk = |id, parent, holder_id: H256, buffer_max, per_tx, initial, tier| Tx::MandateCreate {
        id,
        parent,
        holder: holder_id,
        asset: usd,
        rate_per_sec: 0,
        buffer_max,
        per_tx_max: per_tx,
        initial_buffer: initial,
        expiry: BIG_EXPIRY,
        tier,
    };
    let t_root = mk(m0, None, org.id, 50 * M, 50 * M, 50 * M, 2);
    let t_a = mk(ma, Some(m0), a.id, 20 * M, 20 * M, 20 * M, 0);
    let t_b = mk(mb, Some(m0), b.id, 25 * M, 20 * M, 25 * M, 0);
    let t_c = mk(mc, Some(m0), c.id, 20 * M, 20 * M, 20 * M, 0);
    submit(base, &org.sign(t_root));
    submit(base, &org.sign(t_a));
    submit(base, &org.sign(t_b));
    submit(base, &org.sign(t_c));
    wait("mandate tree created (org nonce=4)", || account_nonce(base, &org.id) == Some(4));
    println!("    ✓ tree live on-chain.\n");

    // 2) A and B each pay the merchant $20.
    println!("[2] agent-a pays $20, agent-b pays $20 to the merchant...");
    submit(base, &a.sign(Tx::MandateSpend { leaf: ma, to: merchant.id, amount: 20 * M }));
    submit(base, &b.sign(Tx::MandateSpend { leaf: mb, to: merchant.id, amount: 20 * M }));
    wait("two payments settled", || balance(base, &merchant.id) == 40 * M && balance(base, &org.id) == 10 * M);
    println!("    ✓ merchant has {}, org envelope down to {}.\n", dollars(balance(base, &merchant.id)), dollars(balance(base, &org.id)));

    // 3) C tries $20 — its own budget allows it, but the shared $50 root has only $10.
    println!("[3] agent-c tries $20 — but the shared root is nearly dry. Watch consensus refuse it...");
    let c_txid = submit(base, &c.sign(Tx::MandateSpend { leaf: mc, to: merchant.id, amount: 20 * M }));
    // The refusal comes in one of two forms (`Refusal`): the node that builds the block
    // leaves the transaction out and answers "not proposed", or a block carries it with a
    // `rejected` receipt. The step passes on either and prints which one it got.
    expect_refusal(base, "agent-c refusal", "    ", &c_txid, &mut c)?;
    if balance(base, &org.id) == 10 * M && balance(base, &merchant.id) == 40 * M {
        println!("    ✓ funds did NOT move — the ancestor cap held. org still {}.\n", dollars(balance(base, &org.id)));
    }

    // 4) org revokes agent-c's mandate (cascade).
    println!("[4] org revokes agent-c's mandate (subtree dies)...");
    submit(base, &org.sign(Tx::MandateRevoke { target: mc }));
    wait("revoke applied (org nonce=5)", || account_nonce(base, &org.id) == Some(5));
    println!("    ✓ agent-c revoked.\n");

    // 5) agent-b opens a 1,000-call PayWord channel; merchant settles all of it in one word.
    println!("[5] agent-b opens a 1,000-call PayWord channel ($0.005/call = $5 escrow)...");
    let chain = PaywordChain::mint(b"demo-payword", b"demo-session", 1000);
    let tip = H256(chain.tip());
    let b_nonce = account_nonce(base, &b.id).unwrap_or(1);
    let ch_id: ChannelId = State::derive_channel_id(&b.id, &merchant.id, &tip, b_nonce);
    submit(base, &b.sign(Tx::ChannelOpen {
        id: ch_id,
        mandate: mb,
        payee: merchant.id,
        asset: usd,
        tip,
        unit_price: 5_000,
        max_steps: 1000,
        expiry: BIG_EXPIRY,
    }));
    wait("channel funded ($5 escrow drawn, org -> $5)", || balance(base, &org.id) == 5 * M);
    println!("    ✓ channel open, $5 escrowed under agent-b's mandate.");

    println!("    ... agent-b makes 1,000 paid calls; merchant settles with ONE 32-byte preimage.");
    let word = H256(chain.pay(1000).expect("word 1000"));
    submit(base, &merchant.sign(Tx::ChannelSettle { id: ch_id, word, step: 1000 }));
    wait("channel settled (merchant -> $45)", || balance(base, &merchant.id) == 45 * M);
    println!("    ✓ 1,000 calls settled in one transaction.\n");

    // Final tally.
    println!("=== final balances ===");
    println!("  org      : {}", dollars(balance(base, &org.id)));
    println!("  merchant : {}", dollars(balance(base, &merchant.id)));
    println!("  height   : {}", chain_height(base));
    println!("\nThat was the whole HashKinetics thesis, live: consensus-enforced hierarchical");
    println!("spend caps + hash-based micropayment channels — no trusted intermediary.\n");
    Ok(())
}

#[cfg(test)]
pub(crate) mod tx_answer_tests {
    use super::*;

    /// A refusal in the chain's words, as a node puts it into `not_proposed.reason`.
    const WORDS: &str = "insufficient buffer at depth 1";

    fn not_proposed() -> TxAnswer {
        TxAnswer::NotProposed { reason: WORDS.to_string(), height: 7 }
    }

    /// The reader tells the node's three answers apart, and a receipt of a committed block
    /// wins over a "not proposed" beside it.
    #[test]
    fn the_reader_tells_a_receipt_from_not_proposed_from_nothing() {
        assert_eq!(
            read_tx_answer(&json!({"result": {"found": true, "detail": "ok"}})),
            TxAnswer::OnChain("ok".to_string())
        );
        assert_eq!(
            read_tx_answer(&json!({"result": {"found": true, "detail": "rejected: bad nonce"}})),
            TxAnswer::OnChain("rejected: bad nonce".to_string())
        );
        assert_eq!(
            read_tx_answer(&json!({"result": {"found": false, "not_proposed": {"reason": WORDS, "height": 7}}})),
            not_proposed()
        );
        assert_eq!(read_tx_answer(&json!({"result": {"found": false}})), TxAnswer::Nothing);
        assert_eq!(
            read_tx_answer(&json!({"result": {"found": true, "detail": "ok", "not_proposed": {"reason": WORDS, "height": 7}}})),
            TxAnswer::OnChain("ok".to_string())
        );
    }

    /// A missing, null or malformed `not_proposed`, and any other JSON, is read as "nothing
    /// yet" — never as a receipt, never as "not proposed", and without a panic.
    #[test]
    fn a_missing_null_or_malformed_not_proposed_is_read_as_nothing() {
        for v in [
            json!({"result": {"found": false, "not_proposed": null}}),
            json!({"result": {"found": false, "not_proposed": "left out"}}),
            json!({"result": {"found": false, "not_proposed": 7}}),
            json!({"result": {"found": false, "not_proposed": []}}),
            json!({"result": {"found": false, "not_proposed": {}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": WORDS}}}),
            json!({"result": {"found": false, "not_proposed": {"height": 7}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": 5, "height": 7}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": WORDS, "height": "7"}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": WORDS, "height": -1}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": WORDS, "height": 1.5}}}),
            json!({"result": {"found": false, "not_proposed": {"reason": null, "height": null}}}),
            // no boolean `found`: nothing is read from the rest
            json!({"result": {"not_proposed": {"reason": WORDS, "height": 7}}}),
            json!({"result": {"found": "false", "not_proposed": {"reason": WORDS, "height": 7}}}),
            // `found: true` without a text detail never falls through to "not proposed"
            json!({"result": {"found": true}}),
            json!({"result": {"found": true, "detail": 5, "not_proposed": {"reason": WORDS, "height": 7}}}),
            json!({"result": null}),
            json!({"result": "found"}),
            json!({"result": [true, "ok"]}),
            json!({"error": "txid must be 64-char hex"}),
            json!({}),
            json!(null),
            json!("text"),
            json!([1, 2, 3]),
            json!(42),
        ] {
            assert_eq!(read_tx_answer(&v), TxAnswer::Nothing, "{v}");
        }
    }

    /// The text for "not proposed" names the node asked, carries the reason and the height,
    /// says that it is not final, and never reads as a receipt.
    #[test]
    fn the_text_for_not_proposed_is_no_receipt_and_says_not_final() {
        let text = not_proposed_text(WORDS, 7);
        assert!(text.starts_with(NOT_PROPOSED_WORDS), "{text}");
        assert!(text.contains(WORDS) && text.contains("height 7") && text.contains("not final"), "{text}");
        assert!(!text.contains("rejected") && !text.contains("receipt"), "{text}");
    }

    /// A wait for a transaction's effect ends at once on "not proposed" — with one line that
    /// carries the reason and the words "not final" — and on a `rejected` receipt; an applied
    /// receipt and no answer leave it waiting for the effect.
    #[test]
    fn a_wait_for_an_effect_ends_on_not_proposed_and_on_a_rejected_receipt_only() {
        let line = ends_the_wait("ab12", &not_proposed()).expect("not proposed ends the wait");
        assert!(line.contains("ab12") && line.contains(WORDS) && line.contains("not final"), "{line}");
        assert!(!line.contains("consensus receipt") && !line.contains("rejected"), "{line}");
        let line = ends_the_wait("ab12", &TxAnswer::OnChain("rejected: bad nonce".to_string()))
            .expect("a rejected receipt ends the wait");
        assert!(line.contains("consensus receipt for ab12: rejected: bad nonce"), "{line}");
        assert_eq!(ends_the_wait("ab12", &TxAnswer::OnChain("ok".to_string())), None);
        assert_eq!(ends_the_wait("ab12", &TxAnswer::Nothing), None);
    }

    /// A step that expects a refusal passes on a `rejected` receipt and on "not proposed",
    /// says which of the two it got, keeps waiting on nothing, and fails on an applied receipt.
    #[test]
    fn a_step_that_expects_a_refusal_passes_on_both_forms_and_fails_on_an_applied_receipt() {
        let on_chain = expected_refusal(&TxAnswer::OnChain(format!("rejected: {WORDS}")));
        assert_eq!(on_chain, Some(Ok(Refusal::OnChain(format!("rejected: {WORDS}")))));
        let left_out = expected_refusal(&not_proposed());
        assert_eq!(left_out, Some(Ok(Refusal::NotProposed { reason: WORDS.to_string(), height: 7 })));
        // the chain's words are found in both forms, and each form names itself
        for (seen, own_words) in [(on_chain, "consensus receipt"), (left_out, NOT_PROPOSED_WORDS)] {
            let refusal = seen.expect("an answer").expect("a refusal");
            assert!(refusal.words().contains(WORDS), "{refusal:?}");
            assert!(refusal.line().contains(own_words) && refusal.line().contains(WORDS), "{refusal:?}");
        }
        assert!(!Refusal::NotProposed { reason: WORDS.to_string(), height: 7 }.line().contains("consensus receipt"));
        assert_eq!(expected_refusal(&TxAnswer::Nothing), None);
        assert_eq!(expected_refusal(&TxAnswer::OnChain("ok".to_string())), Some(Err("ok".to_string())));
    }

    /// After "not proposed" a signer's next nonce is the account's nonce as the node answers
    /// it, whatever the signer counted itself; a read that gave nothing keeps the present value.
    #[test]
    fn after_not_proposed_the_next_nonce_is_the_chains_answer() {
        assert_eq!(nonce_after_not_proposed(8, Some(7)), 7);
        assert_eq!(nonce_after_not_proposed(8, Some(8)), 8);
        assert_eq!(nonce_after_not_proposed(8, Some(11)), 11);
        assert_eq!(nonce_after_not_proposed(3, Some(0)), 0);
        assert_eq!(nonce_after_not_proposed(8, None), 8);
    }

    /// A loopback listener of a test that answers one canned JSON body per connection,
    /// in order. Returns its `http://127.0.0.1:<port>` address.
    pub(crate) fn canned_node(answers: Vec<Value>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the listener's address");
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                // the request: its head, then as many body bytes as the head declares
                let mut request: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&request).to_string();
                    if let Some(head_end) = text.find("\r\n\r\n") {
                        let declared = text
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                            .and_then(|l| l.split(':').nth(1))
                            .and_then(|n| n.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if request.len() >= head_end + 4 + declared {
                            break;
                        }
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = answer.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    /// The three answers come out of `tx_answer` as a node sends them over the wire, and
    /// `receipt` keeps answering the receipt of a committed block alone.
    #[test]
    fn the_three_answers_are_read_from_a_node_over_a_loopback_connection() {
        let left_out = json!({"result": {"found": false, "not_proposed": {"reason": WORDS, "height": 7}}});
        let node = canned_node(vec![
            json!({"result": {"found": true, "detail": "ok"}}),
            left_out.clone(),
            json!({"result": {"found": false}}),
            json!({"result": {"found": true, "detail": "ok"}}),
            left_out,
        ]);
        let txid = "00".repeat(32);
        assert_eq!(tx_answer(&node, &txid), TxAnswer::OnChain("ok".to_string()));
        assert_eq!(tx_answer(&node, &txid), not_proposed());
        assert_eq!(tx_answer(&node, &txid), TxAnswer::Nothing);
        assert_eq!(receipt(&node, &txid), Some("ok".to_string()));
        assert_eq!(receipt(&node, &txid), None);
    }

    /// A submit is read as not taken only from the node's own `accepted: false` and as taken
    /// only from a txid; a call that failed, an error body and any other JSON say neither.
    #[test]
    fn a_submit_is_refused_only_by_the_nodes_own_answer_and_unknown_without_one() {
        assert_eq!(
            read_submit_answer(&Ok(json!({"result": {"accepted": true, "txid": "ab12"}}))),
            SubmitAnswer::Accepted("ab12".to_string())
        );
        assert_eq!(
            read_submit_answer(&Ok(json!({"result": {"accepted": false, "reason": "mempool full"}}))),
            SubmitAnswer::Refused("mempool full".to_string())
        );
        assert_eq!(
            read_submit_answer(&Ok(json!({"result": {"accepted": false}}))),
            SubmitAnswer::Refused("no reason given".to_string())
        );
        let no_answer: Vec<Result<Value, String>> = vec![
            Err("http://127.0.0.1:26000: timed out reading response".to_string()),
            Ok(json!({"error": "rpc busy — try again"})),
            Ok(json!({"error": "bad tx: missing field `sig`"})),
            Ok(json!({"result": {"accepted": true}})),
            Ok(json!({"result": {"accepted": "false", "reason": "mempool full"}})),
            Ok(json!({"result": {"txid": 5}})),
            Ok(json!({"result": {}})),
            Ok(json!({"result": null})),
            Ok(json!({})),
            Ok(json!(null)),
            Ok(json!("accepted")),
        ];
        for answer in &no_answer {
            assert!(matches!(read_submit_answer(answer), SubmitAnswer::Unknown(_)), "{answer:?}");
        }
        // the text of an unknown answer is what came: the client's error, or the body
        assert_eq!(
            read_submit_answer(&Err("timed out".to_string())),
            SubmitAnswer::Unknown("timed out".to_string())
        );
    }

    /// Over the wire: a node's two answers are read as they are, and a node that cannot be
    /// reached gives `Unknown`, never `Refused`.
    #[test]
    fn a_submit_to_a_node_that_gives_no_answer_is_unknown() {
        let mut org = Wallet::new("org");
        let tx = org.sign(Tx::Transfer { to: account_id("merchant"), asset: usd(), amount: 1 });
        let node = canned_node(vec![
            json!({"result": {"accepted": true, "txid": "ab12"}}),
            json!({"result": {"accepted": false, "reason": "mempool full"}}),
        ]);
        assert_eq!(submit_answer(&node, &tx), SubmitAnswer::Accepted("ab12".to_string()));
        assert_eq!(submit_answer(&node, &tx), SubmitAnswer::Refused("mempool full".to_string()));
        // a loopback port that nothing listens on any more
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            format!("http://{}", listener.local_addr().expect("the listener's address"))
        };
        assert!(matches!(submit_answer(&closed, &tx), SubmitAnswer::Unknown(_)));
    }
}
