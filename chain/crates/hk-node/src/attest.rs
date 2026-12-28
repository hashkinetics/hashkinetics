//! attest.rs — `hk-attest`, the bridge attestation service (B1, docs/BRIDGE-SEPOLIA-USDC-PLAN.md),
//! shipped as `hk-node attest-serve <CONFIG.toml>` so it reuses the node's account files, sealed-key
//! handling, RPC client and receipts exactly as the CLI does.
//!
//! Four flows, one loop, one ledger:
//!   deposit  Sepolia `Locked` on HKVault      → after finality → AssetMint USDC.sep on HashKinetics
//!   burn     HashKinetics `asset_burn` USDC.sep → EIP-712 attestation(s) → HKVault.unlock on Sepolia
//!   wlock    HashKinetics `asset_burn` HKT     → attestation(s) → HKWrapped.mint (wHKT.sep) on Sepolia
//!   wburn    Sepolia `Burned` on HKWrapped     → after finality → AssetMint HKT on HashKinetics
//!
//! The ledger is an append-only JSONL file with a WRITE-AHEAD rule: a record goes to `submitting`
//! (fsynced) BEFORE any transaction leaves this process, to `submitted` with the id the moment the
//! network has it, and to `confirmed` on a receipt. A crash between `submitting` and `submitted`
//! leaves a record the service will NOT retry by itself — it is listed under `needs_review` on
//! /health and resolved by an operator with `hk-node attest-ledger … resolve` after checking the
//! chain. That is what makes `kill -9` at any instant unable to double-mint or double-unlock; on
//! the Ethereum side the vault's `processed[id]` is checked before every send as a second guard.
//! Only a receipt of a committed block moves a `submitted` mint on: when the node asked answers
//! "not proposed" for it (it left the transaction out of a block it built; that is no receipt
//! and it is not final), the record stays `submitted`, takes a note with the reason once, is
//! counted on /health under `not_proposed`, and is looked at again every loop.
//! One mint is in flight at a time: while a deposit or wburn record is `submitted` and has no
//! receipt, the issuer's account signs nothing new (`mint_in_flight`). Such a record is listed
//! on /health under `stuck`, and `ok` is false, once it carries the "not proposed" note or
//! has had no receipt for ten minutes (`stuck_rows`).
//! A submit that brought no answer of the node is not a refusal: the node may hold the mint.
//! The record stays `submitting` with a note — an operator's call, like an exit at that
//! place — and nothing is signed for that event again (`Sent`, `row_after_send`). While
//! such a record stands it is a flight as well: the issuer's account signs nothing new
//! (`mint_in_flight`). A `submitting` record without that note, left by a stop of the
//! process, waits for an operator and holds nothing back.
//! A submit the node answered "busy" was not taken: its record goes back to `seen`, and the
//! same mint is signed and sent again at the next loop before any other
//! (`mint_to_send_again`).
//! The service reads the ledger at its start only: after `attest-ledger … resolve` it is
//! started again, and the resolved record counts from then on.
//!
//! Trust label: the attestor key is ECDSA because Ethereum verifies nothing else. It never moves a
//! HashKinetics balance — the mint is signed by the bridge issuer's hash-based account key.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hk_primitives::{Amount, H256};
use hk_state::tx::Tx;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::account::{parse_h256, AccountFile};
use crate::demo::{self, Wallet};
use crate::eth::{self, Address, BridgeEvent, EthClient, Signer};

// ---------------------------------------------------------------------------------------------
// configuration
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize, Clone)]
pub(crate) struct Cfg {
    pub hk: HkCfg,
    pub eth: EthCfg,
    #[serde(default)]
    pub service: ServiceCfg,
}

#[derive(Deserialize, Clone)]
pub(crate) struct HkCfg {
    /// The HashKinetics RPC this service reads and submits to (a node we run; the public edge works too).
    pub rpc: String,
    /// The bridge issuer's account directory (`hk-node account-new`; sealed → HK_WALLET_PASSPHRASE_FILE).
    pub issuer_dir: String,
    /// Asset id of USDC.sep (64 hex).
    pub usdc_asset: String,
    /// Asset id of the HK-issued asset wrapped on Sepolia (HKT), optional (reverse leg).
    #[serde(default)]
    pub hkt_asset: Option<String>,
    /// First HashKinetics height to scan (the asset's registration height is a fine choice).
    #[serde(default)]
    pub from_height: u64,
}

#[derive(Deserialize, Clone)]
pub(crate) struct EthCfg {
    /// Provider URL (a credential: prefer `ETH_RPC_URL` in the environment / a systemd credential over the file).
    #[serde(default)]
    pub rpc: String,
    pub chain_id: u64,
    pub vault: String,
    #[serde(default)]
    pub wrapped: Option<String>,
    /// First Ethereum block to scan (the vault's deploy block).
    pub from_block: u64,
    /// `finalized` (default) · `safe` · `latest` · a number of confirmations (demo/anvil).
    #[serde(default = "default_confirm")]
    pub confirm: String,
    /// Path to the attestor key (32 bytes hex); overridden by `ETH_ATTESTOR_KEY_FILE` / `ETH_ATTESTOR_KEY`.
    #[serde(default)]
    pub attestor_key_file: Option<String>,
    /// Co-signer endpoints (`hk-node attest-cosign`) queried for extra attestations; t-of-n on the contract.
    #[serde(default)]
    pub cosigners: Vec<String>,
    /// Blocks per eth_getLogs page.
    #[serde(default = "default_page")]
    pub log_page: u64,
}

fn default_confirm() -> String {
    "finalized".into()
}
fn default_page() -> u64 {
    2000
}

#[derive(Deserialize, Clone)]
pub(crate) struct ServiceCfg {
    #[serde(default = "default_ledger")]
    pub ledger: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_poll")]
    pub poll_secs: u64,
    /// Maximum HashKinetics heights scanned per loop (keeps /health responsive while catching up).
    #[serde(default = "default_hk_batch")]
    pub hk_batch: u64,
    /// Reconciliation interval (vault reserves vs supply − burned).
    #[serde(default = "default_reconcile")]
    pub reconcile_secs: u64,
}

impl Default for ServiceCfg {
    fn default() -> Self {
        Self {
            ledger: default_ledger(),
            listen: default_listen(),
            poll_secs: default_poll(),
            hk_batch: default_hk_batch(),
            reconcile_secs: default_reconcile(),
        }
    }
}
fn default_ledger() -> String {
    "attest-ledger.jsonl".into()
}
fn default_listen() -> String {
    "127.0.0.1:9933".into()
}
fn default_poll() -> u64 {
    5
}
fn default_hk_batch() -> u64 {
    300
}
fn default_reconcile() -> u64 {
    600
}

// ---------------------------------------------------------------------------------------------
// the ledger
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct Event {
    pub t: u64,
    pub kind: String,
    pub id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub fields: serde_json::Map<String, Value>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub(crate) struct Record {
    pub kind: String,
    pub id: String,
    pub state: String,
    pub amount: u128,
    /// deposit/wburn: the HashKinetics account credited · burn/wlock: the Sepolia address paid
    pub to: String,
    /// where it was seen: the Ethereum block or the HashKinetics height
    pub at: u64,
    pub source_tx: String,
    pub hk_txid: Option<String>,
    pub eth_tx: Option<String>,
    pub note: Option<String>,
    pub updated: u64,
    pub attempts: u32,
}

pub(crate) struct Ledger {
    file: File,
    pub records: BTreeMap<String, Record>,
    pub eth_cursor: u64,
    pub hk_cursor: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn key(kind: &str, id: &str) -> String {
    format!("{kind}:{id}")
}

impl Ledger {
    pub(crate) fn open(path: &Path, eth_from: u64, hk_from: u64) -> eyre::Result<Self> {
        let mut records = BTreeMap::new();
        let mut eth_cursor = eth_from.saturating_sub(1);
        let mut hk_cursor = hk_from.saturating_sub(1);
        if path.exists() {
            let f = File::open(path)?;
            for (n, line) in BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let ev: Event = serde_json::from_str(&line).map_err(|e| eyre::eyre!("ledger line {}: {e}", n + 1))?;
                Self::fold(&mut records, &mut eth_cursor, &mut hk_cursor, &ev);
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file, records, eth_cursor, hk_cursor })
    }

    fn fold(records: &mut BTreeMap<String, Record>, eth_cursor: &mut u64, hk_cursor: &mut u64, ev: &Event) {
        if ev.kind == "cursor" {
            let n = ev.fields.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
            match ev.id.as_str() {
                "eth" => *eth_cursor = n,
                "hk" => *hk_cursor = n,
                _ => {}
            }
            return;
        }
        let r = records.entry(key(&ev.kind, &ev.id)).or_insert_with(|| Record {
            kind: ev.kind.clone(),
            id: ev.id.clone(),
            ..Default::default()
        });
        r.state = ev.state.clone();
        r.updated = ev.t;
        let f = &ev.fields;
        if let Some(a) = f.get("amount").and_then(|v| v.as_str()).and_then(|s| s.parse::<u128>().ok()) {
            r.amount = a;
        }
        if let Some(s) = f.get("to").and_then(|v| v.as_str()) {
            r.to = s.to_string();
        }
        if let Some(n) = f.get("at").and_then(|v| v.as_u64()) {
            r.at = n;
        }
        if let Some(s) = f.get("source_tx").and_then(|v| v.as_str()) {
            r.source_tx = s.to_string();
        }
        if let Some(s) = f.get("hk_txid").and_then(|v| v.as_str()) {
            r.hk_txid = Some(s.to_string());
        }
        if let Some(s) = f.get("eth_tx").and_then(|v| v.as_str()) {
            r.eth_tx = Some(s.to_string());
        }
        if let Some(s) = f.get("note").and_then(|v| v.as_str()) {
            r.note = Some(s.to_string());
        }
        if f.get("attempt").is_some() {
            r.attempts += 1;
        }
    }

    /// Append + flush + fsync, then fold — the line is on disk before the state is in memory.
    pub(crate) fn write(&mut self, kind: &str, id: &str, state: &str, fields: Value) -> eyre::Result<()> {
        let fields = match fields {
            Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        let ev = Event { t: now(), kind: kind.into(), id: id.into(), state: state.into(), fields };
        let mut line = serde_json::to_string(&ev)?;
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.file.sync_data()?;
        let (mut e, mut h) = (self.eth_cursor, self.hk_cursor);
        Self::fold(&mut self.records, &mut e, &mut h, &ev);
        self.eth_cursor = e;
        self.hk_cursor = h;
        Ok(())
    }

    pub(crate) fn cursor(&mut self, chain: &str, n: u64) -> eyre::Result<()> {
        self.write("cursor", chain, "", json!({"n": n}))
    }

    pub(crate) fn has(&self, kind: &str, id: &str) -> bool {
        self.records.contains_key(&key(kind, id))
    }

    pub(crate) fn get(&self, kind: &str, id: &str) -> Option<&Record> {
        self.records.get(&key(kind, id))
    }

    pub(crate) fn in_states(&self, kind: &str, states: &[&str]) -> Vec<Record> {
        self.records
            .values()
            .filter(|r| r.kind == kind && states.contains(&r.state.as_str()))
            .cloned()
            .collect()
    }

    pub(crate) fn counts(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for r in self.records.values() {
            *m.entry(format!("{}:{}", r.kind, r.state)).or_insert(0) += 1;
        }
        m
    }
}

// ---------------------------------------------------------------------------------------------
// health
// ---------------------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Health {
    started: u64,
    eth_head: u64,
    eth_safe: u64,
    eth_cursor: u64,
    hk_height: u64,
    hk_cursor: u64,
    attestor: String,
    attestor_wei: u128,
    issuer: String,
    issuer_fee_micro: u128,
    vault_paused: bool,
    vault_remaining_today: u128,
    reserves: u128,
    supply_minus_burned: u128,
    reconciled_at: u64,
    reconciled_ok: bool,
    counts: BTreeMap<String, usize>,
    /// `not_proposed_rows`: mints still `submitted` that the node asked left out of a block
    /// it built (in no block; not final).
    not_proposed: usize,
    /// `stuck_rows`: mints `submitted` that carry the "not proposed" note or have had no
    /// receipt for longer than `SUBMITTED_WITHOUT_RECEIPT_SECS`.
    stuck: Vec<Value>,
    needs_review: Vec<Value>,
    held: Vec<Value>,
    last_error: Option<String>,
    loops: u64,
}

fn health_json(h: &Health) -> Value {
    json!({
        "ok": h.last_error.is_none() && h.reconciled_ok && h.needs_review.is_empty() && h.stuck.is_empty(),
        "uptime_secs": now().saturating_sub(h.started),
        "loops": h.loops,
        "eth": {"head": h.eth_head, "safe": h.eth_safe, "cursor": h.eth_cursor, "lag_blocks": h.eth_head.saturating_sub(h.eth_cursor),
                "attestor": h.attestor, "attestor_wei": h.attestor_wei.to_string(),
                "vault_paused": h.vault_paused, "vault_remaining_today": h.vault_remaining_today.to_string()},
        "hk": {"height": h.hk_height, "cursor": h.hk_cursor, "lag_heights": h.hk_height.saturating_sub(h.hk_cursor),
               "issuer": h.issuer, "issuer_fee_micro": h.issuer_fee_micro.to_string()},
        "reconciliation": {"vault_reserves": h.reserves.to_string(), "supply_minus_burned": h.supply_minus_burned.to_string(),
                           "ok": h.reconciled_ok, "at": h.reconciled_at},
        "counts": h.counts,
        "not_proposed": h.not_proposed,
        "stuck": h.stuck,
        "needs_review": h.needs_review,
        "held": h.held,
        "last_error": h.last_error,
    })
}

fn respond(stream: &mut TcpStream, status: &str, body: &Value) {
    let body = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn serve_health(listen: &str, health: Arc<Mutex<Health>>) -> eyre::Result<()> {
    let listener = TcpListener::bind(listen)?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let health = health.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let h = health.lock().unwrap_or_else(|e| e.into_inner()).clone();
                respond(&mut stream, "200 OK", &health_json(&h));
            });
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// HashKinetics side helpers
// ---------------------------------------------------------------------------------------------

/// What became of one mint handed to `hk_submit`.
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    /// The node took the transaction into its pool: the txid.
    Taken(String),
    /// Nothing is in the node's pool: nothing was sent, or the node answered that it did not
    /// accept the transaction, or that it is busy. The issuer's next nonce is set back; the
    /// event may be submitted again later.
    NotTaken(String),
    /// The transaction was sent and no answer says whether the node took it. Nothing is
    /// written to the issuer's account file, the event is not submitted again by this
    /// service, and no other mint is signed while its record stands (`mint_in_flight`).
    Unknown(String),
}

/// One answer of the node to a submit, as what became of the mint. The node's own
/// "not accepted" is `NotTaken`, and so is its answer that it is busy (`answer_is_busy`: a
/// busy node took nothing); a call that failed or timed out, and a body that says neither,
/// is `Unknown`.
fn sent_as(answer: demo::SubmitAnswer) -> Sent {
    match answer {
        demo::SubmitAnswer::Accepted(txid) => Sent::Taken(txid),
        demo::SubmitAnswer::Refused(reason) => Sent::NotTaken(format!("the node did not accept the transaction: {reason}")),
        demo::SubmitAnswer::Unknown(what) => {
            let busy = serde_json::from_str::<Value>(&what).ok().is_some_and(|body| answer_is_busy(&body));
            if busy {
                Sent::NotTaken(format!("{BUSY_WORDS} — the same transaction is sent again at the next loop: {what}"))
            } else {
                Sent::Unknown(what)
            }
        }
    }
}

/// The note of a record whose submit brought no answer begins with these words.
const NO_ANSWER_WORDS: &str = "sent, and no answer of the node says whether it took the transaction";

/// The reason of a submit the node answered "busy" begins with these words.
const BUSY_WORDS: &str = "the node answered that it is busy and did not take the transaction";

/// The note of a record that went back to `seen` after a submit the node did not take
/// begins with these words (`row_after_send`); the reason follows.
const SUBMIT_FAILED_WORDS: &str = "submit failed: ";

/// The line a mint's record is written to after `hk_submit`: its state and its fields.
/// `Taken` — `submitted` with the txid. `NotTaken` — back to `seen`, to be submitted again
/// later. `Unknown` — the record STAYS `submitting`, the state that waits for an operator
/// and that no loop takes up, with a note that says why.
fn row_after_send(sent: &Sent) -> (&'static str, Value) {
    match sent {
        Sent::Taken(txid) => ("submitted", json!({"hk_txid": txid})),
        Sent::NotTaken(why) => ("seen", json!({"note": format!("{SUBMIT_FAILED_WORDS}{why}")})),
        Sent::Unknown(what) => {
            let what: String = what.chars().take(300).collect();
            ("submitting", json!({"note": format!("{NO_ANSWER_WORDS} — look for a mint of this event on the chain before resolving: {what}")}))
        }
    }
}

/// The issuer's envelope for `payload`, signed at the account's nonce as the node answers it,
/// with the CLI's reserve-then-sign discipline: the next nonce is on disk before the envelope
/// is handed back. An `Err` means that nothing was signed or that nothing can be sent.
fn hk_sign(dir: &Path, rpc: &str, payload: Tx) -> Result<(AccountFile, hk_state::tx::SignedTx), String> {
    let mut f = AccountFile::load(dir).map_err(|e| e.to_string())?;
    let seed = f.seed_bytes().map_err(|e| e.to_string())?;
    let id = f.id_h256().map_err(|e| e.to_string())?;
    match demo::account_nonce(rpc, &id) {
        Some(n) => {
            if n != f.next_nonce {
                f.next_nonce = n;
            }
        }
        None => return Err("issuer account does not exist on-chain".into()),
    }
    let mut w = Wallet::from_seed(seed, id, f.next_nonce);
    let tx = w.sign(payload);
    f.next_nonce = w.next_nonce;
    f.save(dir).map_err(|e| e.to_string())?;
    Ok((f, tx))
}

/// Sign + submit one envelope from the issuer directory (`hk_sign`), and say what became of it
/// (`Sent`). `HK_ATTEST_CRASH=after-submit` is a hook for tests (exit right after a submit
/// the node took).
fn hk_submit(dir: &Path, rpc: &str, payload: Tx) -> Sent {
    let (mut f, tx) = match hk_sign(dir, rpc, payload) {
        Ok(signed) => signed,
        Err(e) => return Sent::NotTaken(e),
    };
    let sent = sent_as(demo::submit_answer(rpc, &tx));
    match &sent {
        Sent::Taken(_) => {
            if std::env::var("HK_ATTEST_CRASH").map(|v| v == "after-submit").unwrap_or(false) {
                eprintln!("HK_ATTEST_CRASH=after-submit: exiting after submit, before the txid is recorded");
                std::process::exit(9);
            }
        }
        // the node's own answer: the transaction is not in its pool, and the nonce goes back
        Sent::NotTaken(_) => {
            f.next_nonce -= 1;
            let _ = f.save(dir);
        }
        // no answer: the node may hold the transaction. Nothing is written here, and the
        // file's next nonce decides nothing: every sign takes the account's nonce as the
        // node answers it (`hk_sign`). What keeps a second mint from that nonce is the
        // record, which stays `submitting` with its note (`mint_in_flight`).
        Sent::Unknown(_) => {}
    }
    sent
}

/// Wait up to ~20 s for a receipt of a committed block (`OnChain("ok…")` / `OnChain("rejected…")`,
/// answered at once). When none came: the node's latest `NotProposed` answer during the wait,
/// if it gave one (the node asked left the transaction out of a block it built — the wait
/// still goes on to its end, because a receipt may yet come), else `Nothing` (still pending).
fn hk_wait_receipt(rpc: &str, txid: &str) -> demo::TxAnswer {
    let mut seen = demo::TxAnswer::Nothing;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(700));
        match demo::tx_answer(rpc, txid) {
            demo::TxAnswer::Nothing => {}
            on_chain @ demo::TxAnswer::OnChain(_) => return on_chain,
            left_out @ demo::TxAnswer::NotProposed { .. } => seen = left_out,
        }
    }
    seen
}

/// What one look at the transaction of a `submitted` deposit / wburn row does to the row.
#[derive(Debug, PartialEq, Eq)]
enum RowStep {
    /// A receipt of a committed block: the row is written to this state (`confirmed` or
    /// `rejected`) with the receipt as its note.
    Write(&'static str, String),
    /// The node asked did not propose the transaction: the row STAYS `submitted` and takes
    /// this note (the reason and the height).
    Note(String),
    /// Nothing is written: the row stays `submitted` as it is.
    Stay,
}

/// The step for a `submitted` row whose note is `note`, on one answer of the node about its
/// transaction. A receipt of a committed block decides the row (`ok…` confirms it, any
/// other detail writes it `rejected`). "Not
/// proposed" decides nothing: the transaction is in no block, the answer is not final, and
/// every later round looks again — so the row stays `submitted`, is never written
/// `confirmed` or `rejected` from it, and nothing is submitted again because of it; its note
/// is written once, when the row does not carry it yet (`demo::NOT_PROPOSED_WORDS`).
fn submitted_row_step(answer: &demo::TxAnswer, note: Option<&str>) -> RowStep {
    match answer {
        demo::TxAnswer::OnChain(rc) if rc.starts_with("ok") => RowStep::Write("confirmed", rc.clone()),
        demo::TxAnswer::OnChain(rc) => RowStep::Write("rejected", rc.clone()),
        demo::TxAnswer::NotProposed { reason, height } => {
            if note.is_some_and(|n| n.starts_with(demo::NOT_PROPOSED_WORDS)) {
                RowStep::Stay
            } else {
                RowStep::Note(demo::not_proposed_text(reason, *height))
            }
        }
        demo::TxAnswer::Nothing => RowStep::Stay,
    }
}

/// Writes `step` for the row `kind`:`id` (a `Note` keeps the state `submitted`).
fn write_row_step(ledger: &mut Ledger, kind: &str, id: &str, step: RowStep) -> Result<(), String> {
    match step {
        RowStep::Write(state, note) => ledger.write(kind, id, state, json!({"note": note})).map_err(|e| e.to_string()),
        RowStep::Note(note) => {
            eprintln!("hk-attest: {kind} {id} stays submitted — {note}");
            ledger.write(kind, id, "submitted", json!({"note": note})).map_err(|e| e.to_string())
        }
        RowStep::Stay => Ok(()),
    }
}

/// The deposit / wburn rows still `submitted` whose note says that the node asked did not
/// propose their transaction: counted on /health from that answer until a receipt of a
/// committed block decides the row or an operator resolves it.
fn not_proposed_rows(ledger: &Ledger) -> usize {
    ledger
        .records
        .values()
        .filter(|r| {
            (r.kind == "deposit" || r.kind == "wburn")
                && r.state == "submitted"
                && r.note.as_deref().is_some_and(|n| n.starts_with(demo::NOT_PROPOSED_WORDS))
        })
        .count()
}

/// The two kinds of record whose mint the issuer's one account signs.
fn is_mint_kind(kind: &str) -> bool {
    kind == "deposit" || kind == "wburn"
}

/// A mint the node took, or may have taken, that has no receipt of a committed block yet,
/// if there is one: a deposit or wburn record in `submitted`, or one in `submitting` whose
/// note says that its submit brought no answer (`NO_ANSWER_WORDS`). While there is, the
/// issuer's account signs nothing new: the next mint would be signed at the nonce of the
/// one in flight, and of two transactions at one nonce only one can ever be in a block. A
/// `submitting` record without that note is none: nothing says that its transaction was
/// signed.
fn mint_in_flight(ledger: &Ledger) -> Option<&Record> {
    ledger.records.values().find(|r| {
        is_mint_kind(&r.kind)
            && (r.state == "submitted"
                || (r.state == "submitting" && r.note.as_deref().is_some_and(|n| n.starts_with(NO_ANSWER_WORDS))))
    })
}

/// A mint whose submit the node answered "busy", if there is one: a deposit or wburn record
/// back in `seen` whose note says so (`BUSY_WORDS`). Its transaction was signed and the
/// node did not take it, so it is signed and sent again before any other mint: at the same
/// nonce of the issuer's account the same event gives the same bytes, and nothing else is
/// signed there. The note leaves with the record's next line that carries one.
fn mint_to_send_again(ledger: &Ledger) -> Option<&Record> {
    ledger.records.values().find(|r| {
        is_mint_kind(&r.kind)
            && r.state == "seen"
            && r.note
                .as_deref()
                .and_then(|n| n.strip_prefix(SUBMIT_FAILED_WORDS))
                .is_some_and(|why| why.starts_with(BUSY_WORDS))
    })
}

/// How long a mint may be `submitted` without a receipt before /health lists it as stuck.
const SUBMITTED_WITHOUT_RECEIPT_SECS: u64 = 600;

/// The mints /health lists under `stuck` at the time `at` (unix seconds): the deposit / wburn
/// records in `submitted` that carry the "not proposed" note, or whose last line is older
/// than `SUBMITTED_WITHOUT_RECEIPT_SECS` (a record without a receipt gets no new line, so
/// that is the time of its submit). The service decides nothing for them — it never submits
/// one again and never rejects one; an operator looks at the chain and resolves the record.
fn stuck_rows(ledger: &Ledger, at: u64) -> Vec<Record> {
    ledger
        .records
        .values()
        .filter(|r| is_mint_kind(&r.kind) && r.state == "submitted")
        .filter(|r| {
            r.note.as_deref().is_some_and(|n| n.starts_with(demo::NOT_PROPOSED_WORDS))
                || at.saturating_sub(r.updated) > SUBMITTED_WITHOUT_RECEIPT_SECS
        })
        .cloned()
        .collect()
}

fn hk_account_exists(rpc: &str, id: &H256) -> bool {
    demo::account_nonce(rpc, id).is_some()
}

/// v0.19.12: the node runs `hk_getAsset`'s conservation scan under its one registry-scan slot and
/// answers a call past it "busy — retry". At startup the issuer check asks again, up to this many
/// calls in all …
const ASSET_BUSY_TRIES: usize = 10;
/// … this far apart. `reconcile` does not wait: it skips the round, and the next round asks again.
const ASSET_BUSY_PAUSE: Duration = Duration::from_millis(500);

/// Whether an RPC answer is a "busy — retry" refusal: a node slot is taken (`busy: …`, HTTP 400)
/// or its connection table is full (`rpc busy — try again`, HTTP 503) — the text test of
/// account.rs and hk-wallet-core (`answer_is_busy` there). `demo::rpc` hands both bodies back.
fn answer_is_busy(answer: &Value) -> bool {
    answer
        .get("error")
        .and_then(|e| e.as_str())
        .is_some_and(|s| s.starts_with("busy") || s.starts_with("rpc busy"))
}

/// `fetch()` again while it answers "busy", at most `tries` calls in all, `pause` apart. Returns
/// the last answer — still "busy" if every call was.
fn retry_busy(mut fetch: impl FnMut() -> Value, tries: usize, pause: Duration) -> Value {
    let mut answer = fetch();
    let mut calls = 1;
    while answer_is_busy(&answer) && calls < tries {
        std::thread::sleep(pause);
        answer = fetch();
        calls += 1;
    }
    answer
}

/// The node answered `hk_getAsset` "busy": no reading at all — not a missing one.
struct AssetBusy;

/// supply − burned of `asset` from `hk_getAsset`: `Err(AssetBusy)` when the node answered "busy"
/// (ask again later), `Ok(None)` for any other answer that does not carry both numbers.
fn hk_asset_supply_minus_burned(rpc: &str, asset: &H256) -> Result<Option<u128>, AssetBusy> {
    let v = demo::rpc(rpc, "hk_getAsset", json!({"asset": hex::encode(asset.0)}));
    if answer_is_busy(&v) {
        return Err(AssetBusy);
    }
    Ok(supply_minus_burned(&v))
}

/// supply − burned from an `hk_getAsset` answer, or `None` when it does not carry both numbers.
fn supply_minus_burned(v: &Value) -> Option<u128> {
    let a = v.get("result")?.get("asset")?;
    let supply: u128 = a.get("supply")?.as_str()?.parse().ok()?;
    let burned: u128 = a.get("burned")?.as_str()?.parse().ok()?;
    Some(supply.saturating_sub(burned))
}

/// Every committed `asset_burn` of `asset` at `height`: (txid, amount, destination hex, receipt class) where the
/// class is `ok` (accepted), `rejected` (moved nothing) or `unknown` (the node has no receipt for it — a restart
/// since that block; such a burn is held for review, never silently skipped and never bridged unverified).
fn hk_burns_at(rpc: &str, height: u64, asset_hex: &str) -> Result<Vec<(String, u128, String, &'static str)>, String> {
    let v = demo::rpc(rpc, "hk_getBlock", json!({"height": height}));
    if let Some(e) = v.get("error") {
        return Err(format!("hk_getBlock {height}: {e}"));
    }
    let r = v.get("result").ok_or_else(|| format!("hk_getBlock {height}: no result"))?;
    if r.get("found").and_then(|f| f.as_bool()) == Some(false) {
        return Err(format!("hk_getBlock {height}: not found"));
    }
    let mut out = Vec::new();
    for tx in r.get("txs").and_then(|t| t.as_array()).cloned().unwrap_or_default() {
        if tx.get("kind").and_then(|k| k.as_str()) != Some("asset_burn") {
            continue;
        }
        let f = tx.get("fields").cloned().unwrap_or(Value::Null);
        if f.get("asset").and_then(|a| a.as_str()) != Some(asset_hex) {
            continue;
        }
        // a refused burn carries a `rejected: …` receipt and moved nothing — never bridge it.
        // hk_getBlock reports the receipt as {found, ok, detail}; hk_getTx as a bare string — accept both.
        let class = match tx.get("receipt") {
            Some(Value::String(r)) if r.starts_with("ok") => "ok",
            Some(Value::String(_)) => "rejected",
            Some(Value::Object(o)) => match (o.get("found").and_then(|f| f.as_bool()), o.get("ok").and_then(|k| k.as_bool())) {
                (Some(true), Some(true)) => "ok",
                (Some(true), _) => "rejected",
                _ => "unknown",
            },
            _ => "unknown",
        };
        if class == "rejected" {
            continue;
        }
        let txid = tx.get("txid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let amount: u128 = f.get("amount").and_then(|a| a.as_str()).and_then(|s| s.parse().ok()).unwrap_or(0);
        let dest = f.get("destination").and_then(|d| d.as_str()).unwrap_or("").to_string();
        out.push((txid, amount, dest, class));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// the service
// ---------------------------------------------------------------------------------------------

struct Svc {
    cfg: Cfg,
    eth: EthClient,
    signer: Signer,
    vault: Address,
    wrapped: Option<Address>,
    vault_domain: [u8; 32],
    wrapped_domain: Option<[u8; 32]>,
    usdc: H256,
    hkt: Option<H256>,
    issuer_dir: PathBuf,
    issuer_id: H256,
    fee_asset: H256,
    ledger: Ledger,
    health: Arc<Mutex<Health>>,
}

fn env_or(cfg: &str, var: &str) -> String {
    std::env::var(var).ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| cfg.to_string())
}

fn load_attestor_key(cfg: &EthCfg) -> Result<Signer, String> {
    if let Ok(k) = std::env::var("ETH_ATTESTOR_KEY") {
        return Signer::from_hex(&k);
    }
    let path = std::env::var("ETH_ATTESTOR_KEY_FILE")
        .ok()
        .or_else(|| cfg.attestor_key_file.clone())
        .or_else(|| std::env::var("CREDENTIALS_DIRECTORY").ok().map(|d| format!("{d}/attestor.key")))
        .ok_or("no attestor key: set ETH_ATTESTOR_KEY_FILE (or eth.attestor_key_file) — a file with 32 bytes of hex")?;
    let s = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    Signer::from_hex(&s)
}

pub(crate) fn cmd_serve(cfg_path: &Path) -> eyre::Result<()> {
    let text = std::fs::read_to_string(cfg_path)?;
    let cfg: Cfg = toml::from_str(&text).map_err(|e| eyre::eyre!("{}: {e}", cfg_path.display()))?;
    let eth_url = env_or(&cfg.eth.rpc, "ETH_RPC_URL");
    if eth_url.is_empty() {
        return Err(eyre::eyre!("no Ethereum RPC: set ETH_RPC_URL or eth.rpc"));
    }
    let eth = EthClient::new(&eth_url, cfg.eth.chain_id);
    let got = eth.chain_id().map_err(|e| eyre::eyre!("eth: {e}"))?;
    if got != cfg.eth.chain_id {
        return Err(eyre::eyre!("eth chain id mismatch: provider says {got}, config says {}", cfg.eth.chain_id));
    }
    let signer = load_attestor_key(&cfg.eth).map_err(|e| eyre::eyre!(e))?;
    let vault = Address::parse(&cfg.eth.vault).map_err(|e| eyre::eyre!(e))?;
    let wrapped = match &cfg.eth.wrapped {
        Some(w) if !w.trim().is_empty() => Some(Address::parse(w).map_err(|e| eyre::eyre!(e))?),
        _ => None,
    };
    // the check that matters: our EIP-712 domain == the contract's
    let vault_domain = eth::domain_separator("HKVault", cfg.eth.chain_id, &vault);
    let on_chain = eth::decode_word_b32(&eth.eth_call(&vault, &eth::encode_view("domainSeparator()")).map_err(|e| eyre::eyre!("vault: {e}"))?)
        .map_err(|e| eyre::eyre!(e))?;
    if on_chain != vault_domain {
        return Err(eyre::eyre!("EIP-712 domain mismatch with the vault (name/version/chain/contract) — refusing to start"));
    }
    let is_att = eth
        .eth_call(&vault, &eth::encode_attestor_query(&signer.address))
        .ok()
        .and_then(|b| eth::decode_word_u(&b).ok())
        .unwrap_or(0);
    if is_att != 1 {
        eprintln!("WARNING: {} is not in the vault's attestor set — unlocks will be refused until it is", signer.address.hex());
    }
    let wrapped_domain = match (&wrapped, &cfg.eth.wrapped) {
        (Some(w), _) => {
            let name_bytes = eth.eth_call(w, &eth::encode_view("name()")).map_err(|e| eyre::eyre!("wrapped: {e}"))?;
            let name = eth::decode_string(&name_bytes).map_err(|e| eyre::eyre!(e))?;
            let d = eth::domain_separator(&name, cfg.eth.chain_id, w);
            let on = eth::decode_word_b32(&eth.eth_call(w, &eth::encode_view("domainSeparator()")).map_err(|e| eyre::eyre!("wrapped: {e}"))?)
                .map_err(|e| eyre::eyre!(e))?;
            if on != d {
                return Err(eyre::eyre!("EIP-712 domain mismatch with HKWrapped — refusing to start"));
            }
            Some(d)
        }
        _ => None,
    };
    let usdc = parse_h256(&cfg.hk.usdc_asset)?;
    let hkt = match &cfg.hk.hkt_asset {
        Some(h) if !h.trim().is_empty() => Some(parse_h256(h)?),
        _ => None,
    };
    if hkt.is_some() != wrapped.is_some() {
        return Err(eyre::eyre!("hk.hkt_asset and eth.wrapped must be set together (the reverse leg)"));
    }
    let issuer_dir = PathBuf::from(&cfg.hk.issuer_dir);
    let issuer_id = AccountFile::load(&issuer_dir)?.id_h256()?;
    let info = demo::rpc(&cfg.hk.rpc, "hk_chainInfo", json!({}));
    let fee_asset = info
        .get("result")
        .and_then(|r| r.get("fee"))
        .and_then(|f| f.get("asset"))
        .and_then(|a| a.as_str())
        .and_then(|s| parse_h256(s).ok())
        .unwrap_or(H256([9u8; 32]));
    // the issuer must be the asset's issuer, or every mint is refused. v0.19.12: a "busy" answer
    // (the node's registry-scan slot) is no answer — asked again, bounded, and never read as
    // "not the issuer".
    let a = retry_busy(
        || demo::rpc(&cfg.hk.rpc, "hk_getAsset", json!({"asset": hex::encode(usdc.0)})),
        ASSET_BUSY_TRIES,
        ASSET_BUSY_PAUSE,
    );
    if answer_is_busy(&a) {
        return Err(eyre::eyre!(
            "hk: the node answered hk_getAsset busy {ASSET_BUSY_TRIES} times — the issuer of usdc_asset is unchecked; refusing to start"
        ));
    }
    let issuer_on_chain = a.get("result").and_then(|r| r.get("asset")).and_then(|x| x.get("issuer")).and_then(|s| s.as_str()).unwrap_or("");
    if issuer_on_chain != hex::encode(issuer_id.0) {
        return Err(eyre::eyre!("hk: {} is not the issuer of usdc_asset (issuer on chain: {issuer_on_chain}) — refusing to start", hex::encode(issuer_id.0)));
    }
    let ledger = Ledger::open(Path::new(&cfg.service.ledger), cfg.eth.from_block, cfg.hk.from_height)?;
    let health = Arc::new(Mutex::new(Health { started: now(), attestor: signer.address.hex(), issuer: hex::encode(issuer_id.0), ..Default::default() }));
    serve_health(&cfg.service.listen, health.clone())?;
    eprintln!(
        "hk-attest: vault {} · chain {} · confirm {} · attestor {} · issuer {} · USDC.sep {} · ledger {} ({} records; eth cursor {}, hk cursor {}) · health http://{}/health",
        vault.hex(), cfg.eth.chain_id, cfg.eth.confirm, signer.address.hex(), hex::encode(issuer_id.0), hex::encode(usdc.0),
        cfg.service.ledger, ledger.records.len(), ledger.eth_cursor, ledger.hk_cursor, cfg.service.listen
    );
    let mut svc = Svc { cfg, eth, signer, vault, wrapped, vault_domain, wrapped_domain, usdc, hkt, issuer_dir, issuer_id, fee_asset, ledger, health };
    let mut last_reconcile = 0u64;
    loop {
        let t0 = now();
        let r = svc.tick();
        if let Err(e) = &r {
            eprintln!("hk-attest: {e}");
        }
        {
            let mut h = svc.health.lock().unwrap_or_else(|e| e.into_inner());
            h.last_error = r.err();
            h.loops += 1;
            h.eth_cursor = svc.ledger.eth_cursor;
            h.hk_cursor = svc.ledger.hk_cursor;
            h.counts = svc.ledger.counts();
            h.not_proposed = not_proposed_rows(&svc.ledger);
            h.stuck = stuck_rows(&svc.ledger, now()).iter().map(|r| serde_json::to_value(r).unwrap_or(Value::Null)).collect();
            // `submitting` = a send may or may not have left before a crash — an operator's call, never a retry
            h.needs_review = svc.ledger.in_states("deposit", &["needs_review", "rejected", "submitting"]).iter()
                .chain(svc.ledger.in_states("wburn", &["needs_review", "rejected", "submitting"]).iter())
                .chain(svc.ledger.in_states("burn", &["needs_review", "reverted", "submitting"]).iter())
                .chain(svc.ledger.in_states("wlock", &["needs_review", "reverted", "submitting"]).iter())
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)).collect();
            h.held = svc.ledger.in_states("deposit", &["held_recipient"]).iter()
                .chain(svc.ledger.in_states("wburn", &["held_recipient"]).iter())
                .chain(svc.ledger.in_states("burn", &["queued_cap", "queued_paused", "unbridgeable", "submitted"]).iter())
                .chain(svc.ledger.in_states("wlock", &["queued_cap", "queued_paused", "unbridgeable", "submitted"]).iter())
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)).collect();
        }
        if now().saturating_sub(last_reconcile) >= svc.cfg.service.reconcile_secs {
            svc.reconcile();
            last_reconcile = now();
        }
        let spent = now().saturating_sub(t0);
        std::thread::sleep(Duration::from_secs(svc.cfg.service.poll_secs.saturating_sub(spent).max(1)));
    }
}

impl Svc {
    fn tick(&mut self) -> Result<(), String> {
        self.scan_eth()?;
        self.process_eth_events()?;
        self.scan_hk()?;
        self.process_hk_burns()?;
        Ok(())
    }

    /// The Ethereum block up to which events are final enough to act on.
    fn eth_safe_head(&self, head: u64) -> Result<u64, String> {
        let c = self.cfg.eth.confirm.trim();
        match c {
            "finalized" | "safe" | "latest" => self.eth.tagged_block(c),
            n => {
                let n: u64 = n.parse().map_err(|_| format!("eth.confirm must be finalized|safe|latest|<blocks>, got '{c}'"))?;
                Ok(head.saturating_sub(n))
            }
        }
    }

    fn scan_eth(&mut self) -> Result<(), String> {
        let head = self.eth.block_number()?;
        let safe = self.eth_safe_head(head)?;
        {
            let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.eth_head = head;
            h.eth_safe = safe;
        }
        // scan up to the head (events are recorded as seen; acted on only once safe)
        while self.ledger.eth_cursor < head {
            let from = self.ledger.eth_cursor + 1;
            let to = (from + self.cfg.eth.log_page - 1).min(head);
            let locked = self.eth.logs(&self.vault, &eth::event_topic(eth::LOCKED_SIG), from, to)?;
            for log in &locked {
                let ev = eth::decode_bridge_event(log)?;
                self.record_eth_event("deposit", &ev)?;
            }
            if let Some(w) = self.wrapped {
                let burned = self.eth.logs(&w, &eth::event_topic(eth::BURNED_SIG), from, to)?;
                for log in &burned {
                    let ev = eth::decode_bridge_event(log)?;
                    self.record_eth_event("wburn", &ev)?;
                }
            }
            self.ledger.cursor("eth", to).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn record_eth_event(&mut self, kind: &str, ev: &BridgeEvent) -> Result<(), String> {
        let id = hex::encode(ev.id);
        if self.ledger.has(kind, &id) {
            return Ok(());
        }
        // a reorg past our cursor cannot re-emit a different event under the same id: ids are
        // keccak(chainid, contract, nonce) and we only act once the block is behind the safe head
        self.ledger
            .write(kind, &id, "seen", json!({"amount": ev.amount.to_string(), "to": hex::encode(ev.hk_account), "at": ev.block, "source_tx": ev.tx_hash}))
            .map_err(|e| e.to_string())?;
        // the place of the event on Ethereum (block, log index) and who sent it (the sender's
        // address, the contract's nonce for it): what an operator looks up before resolving a record
        eprintln!(
            "hk-attest: {kind} {id} seen at eth block {} (log {}) — {} units from {} (contract nonce {}) → hk {}",
            ev.block,
            ev.log_index,
            ev.amount,
            ev.from.hex(),
            ev.nonce,
            hex::encode(ev.hk_account)
        );
        Ok(())
    }

    /// deposit / wburn → AssetMint on HashKinetics once the event's block is behind the safe head.
    fn process_eth_events(&mut self) -> Result<(), String> {
        let safe = self.health.lock().unwrap_or_else(|e| e.into_inner()).eth_safe;
        for kind in ["deposit", "wburn"] {
            let asset = match kind {
                "deposit" => self.usdc,
                _ => match self.hkt {
                    Some(a) => a,
                    None => continue,
                },
            };
            for r in self.ledger.in_states(kind, &["seen", "held_recipient", "submitted"]) {
                if r.state == "submitted" {
                    // a receipt we did not see before a restart / timeout; a transaction the
                    // node asked did not propose leaves the row `submitted` (`submitted_row_step`)
                    if let Some(txid) = &r.hk_txid {
                        let step = submitted_row_step(&demo::tx_answer(&self.cfg.hk.rpc, txid), r.note.as_deref());
                        write_row_step(&mut self.ledger, kind, &r.id, step)?;
                    }
                    continue;
                }
                if r.at > safe {
                    continue; // not final yet
                }
                let to = match parse_h256(&r.to) {
                    Ok(h) => h,
                    Err(_) => {
                        self.ledger.write(kind, &r.id, "needs_review", json!({"note": "bad hk account id"})).map_err(|e| e.to_string())?;
                        continue;
                    }
                };
                if !hk_account_exists(&self.cfg.hk.rpc, &to) {
                    if r.state != "held_recipient" {
                        self.ledger.write(kind, &r.id, "held_recipient", json!({"note": "hk account does not exist yet — retrying"})).map_err(|e| e.to_string())?;
                    }
                    continue;
                }
                let amount: Amount = r.amount;
                if amount == 0 {
                    self.ledger.write(kind, &r.id, "needs_review", json!({"note": "zero amount"})).map_err(|e| e.to_string())?;
                    continue;
                }
                // One flight: while an earlier mint of the issuer's account has no receipt,
                // nothing new is signed; this record waits as it is and is looked at again.
                if mint_in_flight(&self.ledger).is_some() {
                    continue;
                }
                // A mint the node answered "busy" for goes first: until its record has moved
                // on, no other mint is signed.
                if mint_to_send_again(&self.ledger).is_some_and(|first| first.kind != r.kind || first.id != r.id) {
                    continue;
                }
                // WRITE-AHEAD: nothing leaves this process before this line is on disk
                self.ledger.write(kind, &r.id, "submitting", json!({"attempt": 1})).map_err(|e| e.to_string())?;
                let sent = hk_submit(&self.issuer_dir, &self.cfg.hk.rpc, Tx::AssetMint { asset, to, amount });
                let (state, fields) = row_after_send(&sent);
                self.ledger.write(kind, &r.id, state, fields).map_err(|e| e.to_string())?;
                match sent {
                    Sent::Taken(txid) => {
                        eprintln!("hk-attest: {kind} {} → AssetMint {amount} to {} · txid {txid}", r.id, r.to);
                        // a receipt decides the row; anything else leaves it `submitted`, and
                        // the next loop looks again (`submitted_row_step`)
                        let answer = hk_wait_receipt(&self.cfg.hk.rpc, &txid);
                        let note = self.ledger.get(kind, &r.id).and_then(|row| row.note.clone());
                        write_row_step(&mut self.ledger, kind, &r.id, submitted_row_step(&answer, note.as_deref()))?;
                    }
                    // not in the node's pool (the nonce was set back) — submitted again later
                    Sent::NotTaken(e) => return Err(format!("{kind} {}: {e}", r.id)),
                    // the node may hold the mint: the record stays `submitting` (an operator's
                    // call), and no loop signs this event again
                    Sent::Unknown(what) => {
                        let what: String = what.chars().take(300).collect();
                        return Err(format!(
                            "{kind} {}: {NO_ANSWER_WORDS} — the record stays submitting and is not submitted again until an operator resolves it: {what}",
                            r.id
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn scan_hk(&mut self) -> Result<(), String> {
        let height = demo::chain_height(&self.cfg.hk.rpc);
        if height == 0 {
            return Err("hk: chain height 0 / RPC unreachable".into());
        }
        self.health.lock().unwrap_or_else(|e| e.into_inner()).hk_height = height;
        let usdc_hex = hex::encode(self.usdc.0);
        let hkt_hex = self.hkt.map(|h| hex::encode(h.0));
        let stop = (self.ledger.hk_cursor + self.cfg.service.hk_batch).min(height);
        while self.ledger.hk_cursor < stop {
            let h = self.ledger.hk_cursor + 1;
            for (txid, amount, dest, class) in hk_burns_at(&self.cfg.hk.rpc, h, &usdc_hex)? {
                self.record_hk_burn("burn", &txid, amount, &dest, h, class)?;
            }
            if let Some(hh) = &hkt_hex {
                for (txid, amount, dest, class) in hk_burns_at(&self.cfg.hk.rpc, h, hh)? {
                    self.record_hk_burn("wlock", &txid, amount, &dest, h, class)?;
                }
            }
            self.ledger.cursor("hk", h).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn record_hk_burn(&mut self, kind: &str, txid: &str, amount: u128, dest_hex: &str, height: u64, class: &str) -> Result<(), String> {
        if self.ledger.has(kind, txid) {
            return Ok(());
        }
        let (state, note) = if class == "unknown" {
            ("needs_review", "the node has no receipt for this burn (restarted since?) — verify it was accepted, then resolve to seen")
        } else if dest_hex.len() == 40 {
            ("seen", "")
        } else {
            ("unbridgeable", "destination is not a 20-byte address — an issuer decision, never automatic")
        };
        self.ledger
            .write(kind, txid, state, json!({"amount": amount.to_string(), "to": format!("0x{dest_hex}"), "at": height, "source_tx": txid, "note": note}))
            .map_err(|e| e.to_string())?;
        eprintln!("hk-attest: {kind} {txid} {state} at hk height {height} — {amount} → 0x{dest_hex}");
        Ok(())
    }

    /// burn / wlock → attested unlock / mint on Sepolia.
    fn process_hk_burns(&mut self) -> Result<(), String> {
        let paused = self.vault_paused()?;
        let remaining = self.vault_remaining()?;
        {
            let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.vault_paused = paused;
            h.vault_remaining_today = remaining;
            h.attestor_wei = self.eth.balance_wei(&self.signer.address).unwrap_or(0);
        }
        for kind in ["burn", "wlock"] {
            let (contract, domain, fn_sig, type_sig) = match kind {
                "burn" => (self.vault, self.vault_domain, "unlock(address,uint256,bytes32,bytes[])", eth::UNLOCK_TYPE),
                _ => match (self.wrapped, self.wrapped_domain) {
                    (Some(w), Some(d)) => (w, d, "mint(address,uint256,bytes32,bytes[])", eth::MINT_TYPE),
                    _ => continue,
                },
            };
            for r in self.ledger.in_states(kind, &["seen", "queued_cap", "queued_paused", "submitted"]) {
                let mut id = [0u8; 32];
                match hex::decode(&r.id) {
                    Ok(b) if b.len() == 32 => id.copy_from_slice(&b),
                    _ => continue,
                }
                // already released? (a submit whose receipt we missed, or a co-operator's) → confirmed
                let processed = eth::decode_word_u(&self.eth.eth_call(&contract, &eth::encode_view_b32("processed(bytes32)", &id))?)? == 1;
                if processed {
                    if r.state != "confirmed" {
                        self.ledger.write(kind, &r.id, "confirmed", json!({"note": "processed on chain"})).map_err(|e| e.to_string())?;
                    }
                    continue;
                }
                if r.state == "submitted" {
                    if let Some(tx) = &r.eth_tx {
                        match self.eth.receipt_status(tx)? {
                            Some((true, _)) => {} // processed() will flip on the next loop
                            Some((false, b)) => self.ledger.write(kind, &r.id, "reverted", json!({"note": format!("eth tx reverted in block {b}")})).map_err(|e| e.to_string())?,
                            None => {}
                        }
                    }
                    continue;
                }
                if paused {
                    if r.state != "queued_paused" {
                        self.ledger.write(kind, &r.id, "queued_paused", json!({"note": "contract paused"})).map_err(|e| e.to_string())?;
                    }
                    continue;
                }
                if r.amount > remaining {
                    if r.state != "queued_cap" {
                        self.ledger.write(kind, &r.id, "queued_cap", json!({"note": format!("daily cap: {} remaining today", remaining)})).map_err(|e| e.to_string())?;
                    }
                    continue;
                }
                let to = Address::parse(&r.to)?;
                let sigs = self.attest(kind, &domain, type_sig, &to, r.amount, &id)?;
                let data = eth::encode_attested_call(fn_sig, &to, r.amount, &id, &sigs);
                // WRITE-AHEAD
                self.ledger.write(kind, &r.id, "submitting", json!({"attempt": 1})).map_err(|e| e.to_string())?;
                match self.eth.send_call(&self.signer, &contract, data) {
                    Ok(tx) => {
                        self.ledger.write(kind, &r.id, "submitted", json!({"eth_tx": tx})).map_err(|e| e.to_string())?;
                        eprintln!("hk-attest: {kind} {} → {} {} to {} · eth tx {tx}", r.id, fn_sig.split('(').next().unwrap_or(""), r.amount, r.to);
                        // wait a little for the receipt; otherwise the next loop re-checks processed()
                        for _ in 0..20 {
                            std::thread::sleep(Duration::from_secs(3));
                            match self.eth.receipt_status(&tx)? {
                                Some((true, b)) => {
                                    self.ledger.write(kind, &r.id, "confirmed", json!({"note": format!("eth block {b}")})).map_err(|e| e.to_string())?;
                                    break;
                                }
                                Some((false, b)) => {
                                    self.ledger.write(kind, &r.id, "reverted", json!({"note": format!("eth tx reverted in block {b}")})).map_err(|e| e.to_string())?;
                                    break;
                                }
                                None => {}
                            }
                        }
                    }
                    Err(e) => {
                        // the provider refused the send — nothing is on chain; safe to retry
                        self.ledger.write(kind, &r.id, "seen", json!({"note": format!("send failed: {e}")})).map_err(|e| e.to_string())?;
                        return Err(format!("{kind} {}: {e}", r.id));
                    }
                }
            }
        }
        Ok(())
    }

    /// Collect `threshold` signatures: ours plus every configured co-signer that answers; sorted by
    /// signer address (the contract's rule). A co-signer that refuses is skipped — the contract
    /// counts, we do not decide.
    fn attest(&self, kind: &str, domain: &[u8; 32], type_sig: &str, to: &Address, amount: u128, id: &[u8; 32]) -> Result<Vec<[u8; 65]>, String> {
        let sh = eth::attest_struct_hash(type_sig, to, amount, id);
        let digest = eth::typed_digest(domain, &sh);
        let mut sigs: Vec<(Address, [u8; 65])> = vec![(self.signer.address, self.signer.sign_digest(&digest)?)];
        for url in &self.cfg.eth.cosigners {
            let body = json!({"kind": kind, "to": to.hex(), "amount": amount.to_string(), "id": hex::encode(id), "digest": eth::hex0x(&digest)});
            match demo::post_json(&format!("{}/sign", url.trim_end_matches('/')), &body, 20) {
                Ok(v) => {
                    let sig = v.get("sig").and_then(|s| s.as_str()).and_then(|s| eth::unhex(s).ok());
                    let addr = v.get("address").and_then(|s| s.as_str()).and_then(|s| Address::parse(s).ok());
                    match (sig, addr) {
                        (Some(s), Some(a)) if s.len() == 65 => {
                            let mut b = [0u8; 65];
                            b.copy_from_slice(&s);
                            sigs.push((a, b));
                        }
                        _ => eprintln!("hk-attest: cosigner {url} refused {kind} {}: {v}", hex::encode(id)),
                    }
                }
                Err(e) => eprintln!("hk-attest: cosigner {url} unreachable: {e}"),
            }
        }
        sigs.sort_by(|a, b| a.0 .0.cmp(&b.0 .0));
        sigs.dedup_by(|a, b| a.0 == b.0);
        Ok(sigs.into_iter().map(|(_, s)| s).collect())
    }

    fn vault_paused(&self) -> Result<bool, String> {
        Ok(eth::decode_word_u(&self.eth.eth_call(&self.vault, &eth::encode_view("paused()"))?)? == 1)
    }

    fn vault_remaining(&self) -> Result<u128, String> {
        eth::decode_word_u(&self.eth.eth_call(&self.vault, &eth::encode_view("remainingToday()"))?)
    }

    /// vault.reserves() must equal supply − burned of USDC.sep. Drift means a mint or an unlock the
    /// other side does not know about — alert, never "fix".
    fn reconcile(&mut self) {
        let reserves = self.eth.eth_call(&self.vault, &eth::encode_view("reserves()")).ok().and_then(|b| eth::decode_word_u(&b).ok());
        // v0.19.12: "busy" (the node's registry-scan slot) is no reading — this round is skipped
        // and the last reconciliation stands; the next round asks again.
        let smb = match hk_asset_supply_minus_burned(&self.cfg.hk.rpc, &self.usdc) {
            Ok(smb) => smb,
            Err(AssetBusy) => {
                eprintln!("hk-attest: reconciliation skipped this round: the node's asset registry scan is busy — the next round asks again");
                return;
            }
        };
        let fee = demo::balance_of(&self.cfg.hk.rpc, &self.issuer_id, &self.fee_asset);
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        h.issuer_fee_micro = fee;
        h.reconciled_at = now();
        match (reserves, smb) {
            (Some(r), Some(s)) => {
                h.reserves = r;
                h.supply_minus_burned = s;
                // The invariant, exactly: reserves == (supply − burned) + burns not yet released (queued, in flight,
                // unbridgeable — still backed in the vault) + deposits locked but not yet minted. Anything else is
                // drift: a mint or an unlock one side does not know about. Alert, never "fix".
                let pending_burns: u128 = self
                    .ledger
                    .in_states("burn", &["seen", "queued_cap", "queued_paused", "submitting", "submitted", "unbridgeable", "reverted", "needs_review"])
                    .iter()
                    .map(|x| x.amount)
                    .sum();
                let pending_deposits: u128 = self
                    .ledger
                    .in_states("deposit", &["seen", "held_recipient", "submitting", "submitted", "rejected", "needs_review"])
                    .iter()
                    .map(|x| x.amount)
                    .sum();
                let expected = s + pending_burns + pending_deposits;
                h.reconciled_ok = r == expected;
                if r != expected {
                    eprintln!("hk-attest: reconciliation DRIFT: vault reserves {r} vs supply−burned {s} + pending burns {pending_burns} + pending deposits {pending_deposits} = {expected}");
                }
            }
            _ => h.reconciled_ok = false,
        }
        if fee < 10_000 {
            eprintln!("hk-attest: WARNING issuer fee balance {fee} micro — every mint pays the protocol fee; refill the issuer account");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// co-signer: `hk-node attest-cosign <CONFIG.toml>` — a second attestor on its own machine with its
// own key. It signs only a digest it can RECOMPUTE from the fields, after checking the HashKinetics
// burn itself (kind, asset, amount, destination, receipt ok) on its own RPC. Never trusts the digest
// it is sent; never sees the primary's key.
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize, Clone)]
pub(crate) struct CosignCfg {
    pub hk: CosignHk,
    pub eth: CosignEth,
    #[serde(default = "default_cosign_listen")]
    pub listen: String,
}
#[derive(Deserialize, Clone)]
pub(crate) struct CosignHk {
    pub rpc: String,
    pub usdc_asset: String,
    #[serde(default)]
    pub hkt_asset: Option<String>,
}
#[derive(Deserialize, Clone)]
pub(crate) struct CosignEth {
    pub chain_id: u64,
    pub vault: String,
    #[serde(default)]
    pub wrapped: Option<String>,
    #[serde(default)]
    pub wrapped_name: Option<String>,
    #[serde(default)]
    pub attestor_key_file: Option<String>,
}
fn default_cosign_listen() -> String {
    "127.0.0.1:9934".into()
}

pub(crate) fn cmd_cosign(cfg_path: &Path) -> eyre::Result<()> {
    let text = std::fs::read_to_string(cfg_path)?;
    let cfg: CosignCfg = toml::from_str(&text).map_err(|e| eyre::eyre!("{}: {e}", cfg_path.display()))?;
    let signer = load_attestor_key(&EthCfg {
        rpc: String::new(),
        chain_id: cfg.eth.chain_id,
        vault: cfg.eth.vault.clone(),
        wrapped: None,
        from_block: 0,
        confirm: String::new(),
        attestor_key_file: cfg.eth.attestor_key_file.clone(),
        cosigners: vec![],
        log_page: 0,
    })
    .map_err(|e| eyre::eyre!(e))?;
    let vault = Address::parse(&cfg.eth.vault).map_err(|e| eyre::eyre!(e))?;
    let vault_domain = eth::domain_separator("HKVault", cfg.eth.chain_id, &vault);
    let wrapped_domain = match (&cfg.eth.wrapped, &cfg.eth.wrapped_name) {
        (Some(w), Some(n)) => Some(eth::domain_separator(n, cfg.eth.chain_id, &Address::parse(w).map_err(|e| eyre::eyre!(e))?)),
        _ => None,
    };
    let listener = TcpListener::bind(&cfg.listen)?;
    eprintln!("hk-attest cosigner: {} · listening on {} · vault {}", signer.address.hex(), cfg.listen, vault.hex());
    let cfg = Arc::new(cfg);
    let signer = Arc::new(signer);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let cfg = cfg.clone();
        let signer = signer.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = vec![0u8; 8192];
            let mut read = 0usize;
            loop {
                let Ok(n) = stream.read(&mut buf[read..]) else { break };
                if n == 0 {
                    break;
                }
                read += n;
                let text = String::from_utf8_lossy(&buf[..read]);
                if let Some(end) = text.find("\r\n\r\n") {
                    let cl = text.lines().find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        .and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                    if read >= end + 4 + cl {
                        break;
                    }
                }
                if read >= buf.len() {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf[..read]).to_string();
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
            let req: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let out = cosign_one(&cfg, &signer, &vault_domain, wrapped_domain.as_ref(), &req);
            match out {
                Ok(v) => respond(&mut stream, "200 OK", &v),
                Err(e) => respond(&mut stream, "403 Forbidden", &json!({"error": e})),
            }
        });
    }
    Ok(())
}

fn cosign_one(cfg: &CosignCfg, signer: &Signer, vault_domain: &[u8; 32], wrapped_domain: Option<&[u8; 32]>, req: &Value) -> Result<Value, String> {
    let kind = req.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    let to = Address::parse(req.get("to").and_then(|t| t.as_str()).unwrap_or(""))?;
    let amount: u128 = req.get("amount").and_then(|a| a.as_str()).and_then(|s| s.parse().ok()).ok_or("amount")?;
    let id_hex = req.get("id").and_then(|i| i.as_str()).unwrap_or("");
    let id_b = hex::decode(id_hex).map_err(|e| e.to_string())?;
    if id_b.len() != 32 {
        return Err("id must be 32 bytes".into());
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&id_b);
    let (domain, type_sig, asset) = match kind {
        "burn" => (*vault_domain, eth::UNLOCK_TYPE, cfg.hk.usdc_asset.clone()),
        "wlock" => (*wrapped_domain.ok_or("no wrapped contract configured")?, eth::MINT_TYPE, cfg.hk.hkt_asset.clone().ok_or("no hkt asset configured")?),
        _ => return Err("kind must be burn|wlock".into()),
    };
    // independent check: the HashKinetics burn exists, was accepted, and says exactly this
    let v = demo::rpc(&cfg.hk.rpc, "hk_getTx", json!({"txid": id_hex}));
    let r = v.get("result").ok_or("hk_getTx: no result")?;
    if r.get("found").and_then(|f| f.as_bool()) != Some(true) {
        return Err("burn not found on my HashKinetics node".into());
    }
    let s = r.get("summary").ok_or("no summary")?;
    if s.get("kind").and_then(|k| k.as_str()) != Some("asset_burn") {
        return Err("not an asset_burn".into());
    }
    let f = s.get("fields").ok_or("no fields")?;
    if f.get("asset").and_then(|a| a.as_str()) != Some(asset.as_str()) {
        return Err("asset mismatch".into());
    }
    let amt: u128 = f.get("amount").and_then(|a| a.as_str()).and_then(|x| x.parse().ok()).ok_or("amount field")?;
    if amt != amount {
        return Err(format!("amount mismatch: chain says {amt}"));
    }
    let dest = f.get("destination").and_then(|d| d.as_str()).unwrap_or("");
    if dest.to_ascii_lowercase() != hex::encode(to.0) {
        return Err("destination mismatch".into());
    }
    if !r.get("receipt").and_then(|x| x.as_str()).unwrap_or("").starts_with("ok") {
        return Err("burn was not accepted by the chain".into());
    }
    let sh = eth::attest_struct_hash(type_sig, &to, amount, &id);
    let digest = eth::typed_digest(&domain, &sh);
    // the primary's digest must match ours — otherwise it is asking us to sign something else
    if let Some(d) = req.get("digest").and_then(|d| d.as_str()) {
        if eth::unhex(d)? != digest {
            return Err("digest mismatch — refusing".into());
        }
    }
    let sig = signer.sign_digest(&digest)?;
    Ok(json!({"sig": eth::hex0x(&sig), "address": signer.address.hex()}))
}

// ---------------------------------------------------------------------------------------------
// operator tools
// ---------------------------------------------------------------------------------------------

/// What `attest-ledger … resolve` prints after its line is written: the service keeps the
/// records it read at its start, so a resolve counts for it from its next start on.
const RESOLVE_NEEDS_A_START: &str = "a running attest-serve does not read this line: it reads the ledger at its start — \
     start the service again, and the resolved record counts from then on";

/// `attest-ledger <LEDGER> list [STATE]` · `attest-ledger <LEDGER> resolve <KIND> <ID> <STATE> [--hk-txid X] [--eth-tx X] [--note …]`
///
/// `resolve` appends one line to the ledger file. A running service does not read it
/// (`RESOLVE_NEEDS_A_START`).
pub(crate) fn cmd_ledger(args: &[String]) -> eyre::Result<()> {
    let usage = "usage: hk-node attest-ledger <LEDGER.jsonl> list [STATE] | resolve <KIND> <ID> <confirmed|seen|needs_review> [--hk-txid X] [--eth-tx X] [--note TEXT]";
    let path = PathBuf::from(args.first().ok_or_else(|| eyre::eyre!(usage))?);
    let mut l = Ledger::open(&path, 0, 0)?;
    match args.get(1).map(String::as_str) {
        Some("list") => {
            let filter = args.get(2).cloned();
            println!("eth cursor {} · hk cursor {} · {} records", l.eth_cursor, l.hk_cursor, l.records.len());
            for r in l.records.values() {
                if filter.as_deref().map(|f| f == r.state).unwrap_or(true) {
                    println!("{}", serde_json::to_string(r)?);
                }
            }
            Ok(())
        }
        Some("resolve") => {
            let kind = args.get(2).ok_or_else(|| eyre::eyre!(usage))?;
            let id = args.get(3).ok_or_else(|| eyre::eyre!(usage))?;
            let state = args.get(4).ok_or_else(|| eyre::eyre!(usage))?;
            if !["confirmed", "seen", "needs_review"].contains(&state.as_str()) {
                return Err(eyre::eyre!(usage));
            }
            l.get(kind, id).ok_or_else(|| eyre::eyre!("no record {kind}:{id}"))?;
            let mut fields = serde_json::Map::new();
            fields.insert("note".into(), json!("resolved by operator"));
            let mut i = 5;
            while i < args.len() {
                match args[i].as_str() {
                    "--hk-txid" => { fields.insert("hk_txid".into(), json!(args.get(i + 1).cloned().unwrap_or_default())); i += 2 }
                    "--eth-tx" => { fields.insert("eth_tx".into(), json!(args.get(i + 1).cloned().unwrap_or_default())); i += 2 }
                    "--note" => { fields.insert("note".into(), json!(args.get(i + 1).cloned().unwrap_or_default())); i += 2 }
                    other => return Err(eyre::eyre!("unknown flag {other}\n{usage}")),
                }
            }
            l.write(kind, id, state, Value::Object(fields))?;
            println!("{kind}:{id} → {state}");
            println!("{RESOLVE_NEEDS_A_START}");
            Ok(())
        }
        _ => Err(eyre::eyre!(usage)),
    }
}

/// `attest-key-new <OUT-FILE>` — a fresh secp256k1 attestor key written 0600; prints ONLY the address.
pub(crate) fn cmd_key_new(out: &Path) -> eyre::Result<()> {
    if out.exists() {
        return Err(eyre::eyre!("{} exists — refusing to overwrite", out.display()));
    }
    let key = k256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    let hex_key = hex::encode(key.to_bytes());
    let signer = Signer::from_hex(&hex_key).map_err(|e| eyre::eyre!(e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(out)?;
        f.write_all(hex_key.as_bytes())?;
        f.write_all(b"\n")?;
    }
    #[cfg(not(unix))]
    std::fs::write(out, format!("{hex_key}\n"))?;
    println!("attestor address {}  (key in {}, 0600 — fund it with Sepolia ETH; pass it to the vault's ATTESTORS)", signer.address.hex(), out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_is_write_ahead_and_replays() {
        let dir = std::env::temp_dir().join(format!("hk-attest-test-{}", now()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ledger.jsonl");
        {
            let mut l = Ledger::open(&p, 100, 5).unwrap();
            assert_eq!(l.eth_cursor, 99);
            assert_eq!(l.hk_cursor, 4);
            l.write("deposit", "abc", "seen", json!({"amount": "20000000", "to": "11", "at": 120, "source_tx": "0xdead"})).unwrap();
            l.write("deposit", "abc", "submitting", json!({"attempt": 1})).unwrap();
            l.cursor("eth", 130).unwrap();
            l.cursor("hk", 9).unwrap();
            assert_eq!(l.get("deposit", "abc").unwrap().state, "submitting");
            assert_eq!(l.get("deposit", "abc").unwrap().amount, 20_000_000);
        }
        // a crash here leaves `submitting` without a txid — replay must keep it that way (never retried by itself)
        let l = Ledger::open(&p, 100, 5).unwrap();
        assert_eq!(l.eth_cursor, 130);
        assert_eq!(l.hk_cursor, 9);
        let r = l.get("deposit", "abc").unwrap();
        assert_eq!(r.state, "submitting");
        assert_eq!(r.attempts, 1);
        assert!(r.hk_txid.is_none());
        assert_eq!(l.in_states("deposit", &["seen", "held_recipient", "submitted"]).len(), 0);
        assert_eq!(l.counts().get("deposit:submitting"), Some(&1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_parses_with_defaults() {
        let t = r#"
[hk]
rpc = "http://127.0.0.1:26000"
issuer_dir = "/tmp/issuer"
usdc_asset = "00"
[eth]
chain_id = 11155111
vault = "0x00000000000000000000000000000000000000cc"
from_block = 10
"#;
        let c: Cfg = toml::from_str(t).unwrap();
        assert_eq!(c.eth.confirm, "finalized");
        assert_eq!(c.eth.log_page, 2000);
        assert_eq!(c.service.poll_secs, 5);
        assert_eq!(c.service.listen, "127.0.0.1:9933");
        assert!(c.eth.cosigners.is_empty());
    }

    /// v0.19.12: a "busy" answer — the node's registry-scan slot or its full connection table —
    /// is asked again, at most `tries` calls in all, and handed back as busy if it never clears
    /// (the caller then says "busy", never "not the issuer" or a missing reading); any other
    /// answer is taken at once. KILL: drop the retry (the first busy answer comes back as the
    /// answer) or its bound (the always-busy fetch never stops — the call count fails).
    #[test]
    fn a_busy_asset_answer_is_asked_again_within_a_bound() {
        let busy = json!({"error": "busy: an asset registry scan is already in flight — retry in a moment"});
        let full = json!({"error": "rpc busy — try again"});
        let entry = json!({"result": {"found": true, "asset": {"issuer": "11", "supply": "1000", "burned": "300"}}});
        let other = json!({"error": "asset (64-char hex) or issuer (64-char hex) + symbol required"});
        assert!(answer_is_busy(&busy) && answer_is_busy(&full));
        assert!(!answer_is_busy(&entry) && !answer_is_busy(&other));
        // busy twice, then the entry: three calls, the entry's numbers
        let mut calls = 0;
        let got = retry_busy(
            || {
                calls += 1;
                if calls <= 2 { busy.clone() } else { entry.clone() }
            },
            ASSET_BUSY_TRIES,
            Duration::ZERO,
        );
        assert_eq!((got.clone(), calls), (entry.clone(), 3));
        assert_eq!(supply_minus_burned(&got), Some(700));
        // busy on every call: stops at the bound and hands the busy answer back
        let mut calls = 0;
        let got = retry_busy(
            || {
                calls += 1;
                full.clone()
            },
            ASSET_BUSY_TRIES,
            Duration::ZERO,
        );
        assert_eq!(calls, ASSET_BUSY_TRIES);
        assert!(answer_is_busy(&got));
        // any other answer is taken at once — an error is not retried, and carries no reading
        let mut calls = 0;
        let got = retry_busy(
            || {
                calls += 1;
                other.clone()
            },
            ASSET_BUSY_TRIES,
            Duration::ZERO,
        );
        assert_eq!((got.clone(), calls), (other, 1));
        assert_eq!(supply_minus_burned(&got), None);
        assert_eq!(supply_minus_burned(&busy), None, "the reader alone cannot tell busy from missing");
    }
}

#[cfg(test)]
mod not_proposed_tests {
    use super::*;
    use crate::demo::{TxAnswer, NOT_PROPOSED_WORDS};

    fn left_out(height: u64) -> TxAnswer {
        TxAnswer::NotProposed { reason: "fee: insufficient balance".to_string(), height }
    }

    /// A receipt of a committed block decides a `submitted` row; "not proposed" and no answer
    /// decide nothing; the note for "not proposed" is asked for once.
    #[test]
    fn only_a_receipt_of_a_committed_block_decides_a_submitted_row() {
        assert_eq!(
            submitted_row_step(&TxAnswer::OnChain("ok".to_string()), None),
            RowStep::Write("confirmed", "ok".to_string())
        );
        assert_eq!(
            submitted_row_step(&TxAnswer::OnChain("rejected: not the issuer".to_string()), None),
            RowStep::Write("rejected", "rejected: not the issuer".to_string())
        );
        assert_eq!(submitted_row_step(&TxAnswer::Nothing, None), RowStep::Stay);
        assert_eq!(submitted_row_step(&TxAnswer::Nothing, Some("submit failed: earlier")), RowStep::Stay);
        // "not proposed": a note with the reason and the height, whatever older note the row has
        for older in [None, Some("hk account does not exist yet — retrying")] {
            match submitted_row_step(&left_out(9), older) {
                RowStep::Note(note) => {
                    assert!(note.starts_with(NOT_PROPOSED_WORDS), "{note}");
                    assert!(note.contains("fee: insufficient balance") && note.contains("height 9"), "{note}");
                    assert!(note.contains("not final") && !note.contains("rejected"), "{note}");
                    // the row that carries the note is not written again, at any later height
                    assert_eq!(submitted_row_step(&left_out(9), Some(note.as_str())), RowStep::Stay);
                    assert_eq!(submitted_row_step(&left_out(31), Some(note.as_str())), RowStep::Stay);
                    // and a receipt still decides it
                    assert_eq!(
                        submitted_row_step(&TxAnswer::OnChain("ok".to_string()), Some(note.as_str())),
                        RowStep::Write("confirmed", "ok".to_string())
                    );
                }
                other => panic!("expected a note, got {other:?}"),
            }
        }
    }

    /// Through the ledger: a row whose transaction the node did not propose stays
    /// `submitted` with its txid, gets its note in one line however many rounds look at it,
    /// is counted for /health (also after the ledger is read again from disk), is never
    /// taken up for a new submit, and leaves the count when a receipt decides it.
    #[test]
    fn a_row_the_node_did_not_propose_stays_submitted_is_noted_once_and_is_counted() {
        let dir = std::env::temp_dir().join(format!("hk-attest-not-proposed-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ledger.jsonl");
        let lines = |p: &Path| std::fs::read_to_string(p).unwrap().lines().count();
        {
            let mut l = Ledger::open(&p, 100, 5).unwrap();
            for id in ["aa", "bb"] {
                l.write("deposit", id, "seen", json!({"amount": "20000000", "to": "11", "at": 120, "source_tx": "0xdead"})).unwrap();
                l.write("deposit", id, "submitting", json!({"attempt": 1})).unwrap();
                l.write("deposit", id, "submitted", json!({"hk_txid": format!("tx-{id}")})).unwrap();
            }
            assert_eq!(not_proposed_rows(&l), 0);
            let before = lines(&p);
            // three rounds answer "not proposed" for aa (the last at another height); bb has no answer
            for height in [9, 9, 31] {
                for id in ["aa", "bb"] {
                    let row = l.get("deposit", id).unwrap().clone();
                    let answer = if id == "aa" { left_out(height) } else { TxAnswer::Nothing };
                    write_row_step(&mut l, "deposit", id, submitted_row_step(&answer, row.note.as_deref())).unwrap();
                }
            }
            assert_eq!(lines(&p), before + 1, "one note line for the three rounds");
            let aa = l.get("deposit", "aa").unwrap();
            assert_eq!(aa.state, "submitted");
            assert_eq!(aa.hk_txid.as_deref(), Some("tx-aa"));
            assert_eq!(aa.attempts, 1);
            let note = aa.note.clone().unwrap();
            assert!(note.starts_with(NOT_PROPOSED_WORDS) && note.contains("height 9"), "{note}");
            assert_eq!(l.get("deposit", "bb").unwrap().note, None);
            assert_eq!(not_proposed_rows(&l), 1);
            // still looked at every round, never taken up for a new submit, never in review
            assert_eq!(l.in_states("deposit", &["submitted"]).len(), 2);
            assert_eq!(l.in_states("deposit", &["seen", "held_recipient"]).len(), 0);
            assert_eq!(l.in_states("deposit", &["needs_review", "rejected", "submitting", "confirmed"]).len(), 0);
        }
        // read again from disk: the same row, the same count
        let mut l = Ledger::open(&p, 100, 5).unwrap();
        assert_eq!(l.get("deposit", "aa").unwrap().state, "submitted");
        assert_eq!(not_proposed_rows(&l), 1);
        // a receipt of a committed block decides the row, and the count follows
        let note = l.get("deposit", "aa").unwrap().note.clone();
        let step = submitted_row_step(&TxAnswer::OnChain("ok".to_string()), note.as_deref());
        write_row_step(&mut l, "deposit", "aa", step).unwrap();
        assert_eq!(l.get("deposit", "aa").unwrap().state, "confirmed");
        assert_eq!(not_proposed_rows(&l), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// /health carries the count of such rows, lists the stuck ones, and is `ok` only while
    /// none is listed.
    #[test]
    fn health_reports_the_count_of_rows_the_node_did_not_propose_and_is_not_ok_over_a_stuck_row() {
        let clear = Health { reconciled_ok: true, ..Default::default() };
        let v = health_json(&clear);
        assert_eq!(v["not_proposed"], json!(0));
        assert_eq!(v["stuck"], json!([]));
        assert_eq!(v["ok"], json!(true));
        let h = Health { not_proposed: 1, stuck: vec![json!({"kind": "deposit", "id": "aa"})], reconciled_ok: true, ..Default::default() };
        let v = health_json(&h);
        assert_eq!(v["not_proposed"], json!(1));
        assert_eq!(v["stuck"], json!([{"kind": "deposit", "id": "aa"}]));
        assert_eq!(v["ok"], json!(false));
    }
}

#[cfg(test)]
mod one_flight_tests {
    use super::*;
    use crate::demo::tx_answer_tests::canned_node;
    use crate::demo::{SubmitAnswer, TxAnswer};

    fn temp_ledger(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("hk-attest-{tag}-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("ledger.jsonl");
        (dir, ledger)
    }

    /// A record as the scan writes it: seen at Ethereum block 120, for an account id that parses.
    fn seen(l: &mut Ledger, kind: &str, id: &str) {
        l.write(kind, id, "seen", json!({"amount": "20000000", "to": "11".repeat(32), "at": 120, "source_tx": "0xdead"})).unwrap();
    }

    /// A record whose mint the node took: `submitted` with a txid.
    fn submitted(l: &mut Ledger, kind: &str, id: &str) {
        seen(l, kind, id);
        l.write(kind, id, "submitting", json!({"attempt": 1})).unwrap();
        l.write(kind, id, "submitted", json!({"hk_txid": format!("tx-{id}")})).unwrap();
    }

    /// Only the node's own "not accepted" makes a submit one that may be repeated; a submit
    /// without an answer is unknown.
    #[test]
    fn a_submit_without_an_answer_is_unknown_and_only_the_nodes_refusal_is_not_taken() {
        assert_eq!(sent_as(SubmitAnswer::Accepted("ab12".to_string())), Sent::Taken("ab12".to_string()));
        assert_eq!(
            sent_as(SubmitAnswer::Refused("mempool full".to_string())),
            Sent::NotTaken("the node did not accept the transaction: mempool full".to_string())
        );
        assert_eq!(sent_as(SubmitAnswer::Unknown("timed out".to_string())), Sent::Unknown("timed out".to_string()));
    }

    /// Through the ledger: after a submit without an answer the record stays `submitting`
    /// with a note, is listed for an operator, and no loop takes it up for a new submit —
    /// also after the ledger is read again from disk; a submit the node refused goes back to
    /// `seen`; a submit the node took is `submitted` with its txid.
    #[test]
    fn a_mint_whose_submit_got_no_answer_stays_submitting_and_is_not_submitted_again() {
        let (dir, p) = temp_ledger("no-answer");
        {
            let mut l = Ledger::open(&p, 100, 5).unwrap();
            for id in ["aa", "bb", "cc"] {
                seen(&mut l, "deposit", id);
                l.write("deposit", id, "submitting", json!({"attempt": 1})).unwrap();
            }
            let (state, fields) = row_after_send(&Sent::Unknown("http://127.0.0.1:26000: timed out".to_string()));
            l.write("deposit", "aa", state, fields).unwrap();
            let (state, fields) = row_after_send(&Sent::NotTaken("the node did not accept the transaction: mempool full".to_string()));
            l.write("deposit", "bb", state, fields).unwrap();
            let (state, fields) = row_after_send(&Sent::Taken("ab12".to_string()));
            l.write("deposit", "cc", state, fields).unwrap();
            let aa = l.get("deposit", "aa").unwrap();
            assert_eq!(aa.state, "submitting");
            assert_eq!(aa.attempts, 1);
            let note = aa.note.clone().unwrap();
            assert!(note.starts_with(NO_ANSWER_WORDS) && note.contains("timed out"), "{note}");
            assert_eq!(l.get("deposit", "bb").unwrap().state, "seen");
            let cc = l.get("deposit", "cc").unwrap();
            assert_eq!((cc.state.as_str(), cc.hk_txid.as_deref()), ("submitted", Some("ab12")));
        }
        let l = Ledger::open(&p, 100, 5).unwrap();
        // what a loop takes up: bb (again) and cc (its receipt) — never aa
        let taken_up: Vec<String> = l.in_states("deposit", &["seen", "held_recipient", "submitted"]).into_iter().map(|r| r.id).collect();
        assert_eq!(taken_up, vec!["bb".to_string(), "cc".to_string()]);
        // aa waits for an operator
        let review: Vec<String> = l.in_states("deposit", &["needs_review", "rejected", "submitting"]).into_iter().map(|r| r.id).collect();
        assert_eq!(review, vec!["aa".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A mint is stuck when it carries the "not proposed" note, or when it has been
    /// `submitted` without a receipt for more than ten minutes; a younger one, and a record
    /// in any other state, is not.
    #[test]
    fn a_mint_submitted_without_a_receipt_for_ten_minutes_or_not_proposed_is_stuck() {
        let (dir, p) = temp_ledger("stuck");
        let mut l = Ledger::open(&p, 100, 5).unwrap();
        submitted(&mut l, "deposit", "aa");
        submitted(&mut l, "wburn", "bb");
        seen(&mut l, "deposit", "cc");
        submitted(&mut l, "deposit", "dd");
        l.write("deposit", "dd", "confirmed", json!({"note": "ok"})).unwrap();
        let left_out = TxAnswer::NotProposed { reason: "fee: insufficient balance".to_string(), height: 9 };
        write_row_step(&mut l, "wburn", "bb", submitted_row_step(&left_out, None)).unwrap();
        let ids = |rows: Vec<Record>| rows.into_iter().map(|r| format!("{}:{}", r.kind, r.id)).collect::<Vec<_>>();
        let submitted_at = l.get("deposit", "aa").unwrap().updated;
        assert_eq!(ids(stuck_rows(&l, submitted_at)), vec!["wburn:bb".to_string()]);
        assert_eq!(ids(stuck_rows(&l, submitted_at + SUBMITTED_WITHOUT_RECEIPT_SECS)), vec!["wburn:bb".to_string()]);
        assert_eq!(
            ids(stuck_rows(&l, submitted_at + SUBMITTED_WITHOUT_RECEIPT_SECS + 1)),
            vec!["deposit:aa".to_string(), "wburn:bb".to_string()]
        );
        // a receipt ends it
        write_row_step(&mut l, "deposit", "aa", submitted_row_step(&TxAnswer::OnChain("ok".to_string()), None)).unwrap();
        assert_eq!(ids(stuck_rows(&l, submitted_at + 10 * SUBMITTED_WITHOUT_RECEIPT_SECS)), vec!["wburn:bb".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A deposit or wburn record in `submitted` is the one flight, whatever its age and its
    /// note; a record left in `submitting` without a note, one in any other state, and a
    /// burn towards Ethereum, is none.
    #[test]
    fn a_submitted_mint_without_a_receipt_is_the_one_flight() {
        let (dir, p) = temp_ledger("flight");
        let mut l = Ledger::open(&p, 100, 5).unwrap();
        seen(&mut l, "deposit", "aa");
        l.write("deposit", "bb", "submitting", json!({"attempt": 1})).unwrap();
        l.write("burn", "cc", "submitted", json!({"eth_tx": "0xbeef"})).unwrap();
        assert!(mint_in_flight(&l).is_none());
        submitted(&mut l, "wburn", "dd");
        assert_eq!(mint_in_flight(&l).map(|r| r.id.as_str()), Some("dd"));
        l.write("wburn", "dd", "confirmed", json!({"note": "ok"})).unwrap();
        assert!(mint_in_flight(&l).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `process_eth_events`, against a node of this test: while one mint is
    /// `submitted` without a receipt, a second event that is ready is not signed and not
    /// written — its record stays `seen` with no attempt; once the first has its receipt,
    /// the same loop takes the second up.
    #[test]
    fn nothing_new_is_signed_while_a_submitted_mint_has_no_receipt() {
        let (dir, p) = temp_ledger("one-flight");
        let node = canned_node(vec![
            // the first loop: no receipt for aa's mint yet; bb's account exists
            json!({"result": {"found": false}}),
            json!({"result": {"found": true, "nonce": 3}}),
            // the second loop: bb's account exists
            json!({"result": {"found": true, "nonce": 3}}),
        ]);
        let cfg: Cfg = toml::from_str(&format!(
            "[hk]\nrpc = \"{node}\"\nissuer_dir = \"unused\"\nusdc_asset = \"00\"\n[eth]\nchain_id = 1\nvault = \"0x00000000000000000000000000000000000000cc\"\nfrom_block = 10\n"
        ))
        .unwrap();
        let mut ledger = Ledger::open(&p, 100, 5).unwrap();
        submitted(&mut ledger, "deposit", "aa");
        seen(&mut ledger, "deposit", "bb");
        let mut svc = Svc {
            cfg,
            eth: EthClient::new("http://127.0.0.1:9", 1),
            signer: Signer::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002").unwrap(),
            vault: Address([0u8; 20]),
            wrapped: None,
            vault_domain: [0u8; 32],
            wrapped_domain: None,
            usdc: H256([1u8; 32]),
            hkt: None,
            // no account file here: a mint that is taken up ends before anything is sent
            issuer_dir: dir.join("no-issuer"),
            issuer_id: H256([2u8; 32]),
            fee_asset: H256([9u8; 32]),
            ledger,
            health: Arc::new(Mutex::new(Health { eth_safe: 200, ..Default::default() })),
        };
        assert_eq!(svc.process_eth_events(), Ok(()));
        let bb = svc.ledger.get("deposit", "bb").unwrap();
        assert_eq!((bb.state.as_str(), bb.attempts, bb.note.as_deref()), ("seen", 0, None));
        assert_eq!(svc.ledger.get("deposit", "aa").unwrap().state, "submitted");
        // aa's mint is in a block: the flight is over, and bb is taken up (and ends at the
        // missing account file, before anything is signed or sent)
        svc.ledger.write("deposit", "aa", "confirmed", json!({"note": "ok"})).unwrap();
        assert!(svc.process_eth_events().is_err());
        let bb = svc.ledger.get("deposit", "bb").unwrap();
        assert_eq!((bb.state.as_str(), bb.attempts), ("seen", 1));
        assert!(bb.note.as_deref().is_some_and(|n| n.starts_with("submit failed")), "{:?}", bb.note);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A service over `ledger` whose node is `node`, for `process_eth_events` alone: no
    /// account file stands in its issuer directory, so a mint that is taken up ends before
    /// anything is signed or sent.
    fn service_over(node: &str, dir: &Path, ledger: Ledger) -> Svc {
        let cfg: Cfg = toml::from_str(&format!(
            "[hk]\nrpc = \"{node}\"\nissuer_dir = \"unused\"\nusdc_asset = \"00\"\n[eth]\nchain_id = 1\nvault = \"0x00000000000000000000000000000000000000cc\"\nfrom_block = 10\n"
        ))
        .unwrap();
        Svc {
            cfg,
            eth: EthClient::new("http://127.0.0.1:9", 1),
            signer: Signer::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002").unwrap(),
            vault: Address([0u8; 20]),
            wrapped: None,
            vault_domain: [0u8; 32],
            wrapped_domain: None,
            usdc: H256([1u8; 32]),
            hkt: None,
            issuer_dir: dir.join("no-issuer"),
            issuer_id: H256([2u8; 32]),
            fee_asset: H256([9u8; 32]),
            ledger,
            health: Arc::new(Mutex::new(Health { eth_safe: 200, ..Default::default() })),
        }
    }

    /// The answer of a node whose connection table is full, as a submit reads it.
    fn busy_answer() -> SubmitAnswer {
        SubmitAnswer::Unknown(json!({"error": "rpc busy — try again"}).to_string())
    }

    /// A record in `submitting` whose note says that its submit brought no answer is a
    /// flight until an operator resolves it; a `submitting` record without that note is none.
    #[test]
    fn a_mint_whose_submit_got_no_answer_is_a_flight_and_a_submitting_record_without_that_note_is_none() {
        let (dir, p) = temp_ledger("no-answer-flight");
        let mut l = Ledger::open(&p, 100, 5).unwrap();
        seen(&mut l, "deposit", "aa");
        l.write("deposit", "aa", "submitting", json!({"attempt": 1})).unwrap();
        assert!(mint_in_flight(&l).is_none(), "a record left in submitting by a stop of the process");
        let (state, fields) = row_after_send(&Sent::Unknown("http://127.0.0.1:26000: timed out".to_string()));
        l.write("deposit", "aa", state, fields).unwrap();
        assert_eq!(mint_in_flight(&l).map(|r| r.id.as_str()), Some("aa"));
        l.write("deposit", "aa", "confirmed", json!({"note": "resolved by operator"})).unwrap();
        assert!(mint_in_flight(&l).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `process_eth_events`, against a node of this test: after a submit without an
    /// answer the next event that is ready is not signed and not written — its record stays
    /// `seen` with no attempt; once an operator has resolved the first record, the same loop
    /// takes the second up.
    #[test]
    fn after_a_submit_without_an_answer_the_next_ready_event_is_not_signed() {
        let (dir, p) = temp_ledger("no-answer-next");
        let node = canned_node(vec![
            // the first loop: bb's account exists
            json!({"result": {"found": true, "nonce": 3}}),
            // the second loop: bb's account exists
            json!({"result": {"found": true, "nonce": 3}}),
        ]);
        let mut ledger = Ledger::open(&p, 100, 5).unwrap();
        seen(&mut ledger, "deposit", "aa");
        ledger.write("deposit", "aa", "submitting", json!({"attempt": 1})).unwrap();
        let (state, fields) = row_after_send(&Sent::Unknown("http://127.0.0.1:26000: timed out".to_string()));
        ledger.write("deposit", "aa", state, fields).unwrap();
        seen(&mut ledger, "deposit", "bb");
        let mut svc = service_over(&node, &dir, ledger);
        assert_eq!(svc.process_eth_events(), Ok(()));
        let bb = svc.ledger.get("deposit", "bb").unwrap();
        assert_eq!((bb.state.as_str(), bb.attempts, bb.note.as_deref()), ("seen", 0, None));
        assert_eq!(svc.ledger.get("deposit", "aa").unwrap().state, "submitting");
        // an operator has looked at the chain and resolved aa: bb is taken up (and ends at
        // the missing account file, before anything is signed or sent)
        svc.ledger.write("deposit", "aa", "confirmed", json!({"note": "resolved by operator"})).unwrap();
        assert!(svc.process_eth_events().is_err());
        let bb = svc.ledger.get("deposit", "bb").unwrap();
        assert_eq!((bb.state.as_str(), bb.attempts), ("seen", 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The node's answer that it is busy is a submit the node did not take, in both of its
    /// forms; the record goes back to `seen` and is the mint to send again, until a later
    /// line of the record carries another note. Any other error body stays unknown.
    #[test]
    fn a_submit_the_node_answered_busy_is_not_taken_and_its_mint_is_the_one_to_send_again() {
        let slot = SubmitAnswer::Unknown(json!({"error": "busy: 2 block reads already in flight — retry in a moment"}).to_string());
        for answer in [busy_answer(), slot] {
            match sent_as(answer) {
                Sent::NotTaken(why) => assert!(why.starts_with(BUSY_WORDS), "{why}"),
                other => panic!("expected a submit the node did not take, got {other:?}"),
            }
        }
        let other = json!({"error": "bad tx: missing field `sig`"}).to_string();
        assert_eq!(sent_as(SubmitAnswer::Unknown(other.clone())), Sent::Unknown(other));
        let (dir, p) = temp_ledger("busy");
        let mut l = Ledger::open(&p, 100, 5).unwrap();
        seen(&mut l, "deposit", "aa");
        seen(&mut l, "wburn", "bb");
        l.write("wburn", "bb", "submitting", json!({"attempt": 1})).unwrap();
        assert!(mint_to_send_again(&l).is_none());
        let (state, fields) = row_after_send(&sent_as(busy_answer()));
        l.write("wburn", "bb", state, fields).unwrap();
        assert_eq!(l.get("wburn", "bb").unwrap().state, "seen");
        assert_eq!(mint_to_send_again(&l).map(|r| r.id.as_str()), Some("bb"));
        assert!(mint_in_flight(&l).is_none());
        // a submit the node refused for another reason holds nothing back
        l.write("wburn", "bb", "submitting", json!({"attempt": 1})).unwrap();
        let (state, fields) = row_after_send(&sent_as(SubmitAnswer::Refused("mempool full".to_string())));
        l.write("wburn", "bb", state, fields).unwrap();
        assert_eq!(l.get("wburn", "bb").unwrap().state, "seen");
        assert!(mint_to_send_again(&l).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `process_eth_events`: while a mint the node answered "busy" for waits to be
    /// sent again, an event that stands before it in the ledger is not signed and not
    /// written; the waiting mint itself is taken up.
    #[test]
    fn nothing_else_is_signed_before_a_mint_the_node_answered_busy_for() {
        let (dir, p) = temp_ledger("busy-first");
        let node = canned_node(vec![
            // aa's account exists; bb's account exists
            json!({"result": {"found": true, "nonce": 3}}),
            json!({"result": {"found": true, "nonce": 3}}),
        ]);
        let mut ledger = Ledger::open(&p, 100, 5).unwrap();
        seen(&mut ledger, "deposit", "aa");
        seen(&mut ledger, "deposit", "bb");
        ledger.write("deposit", "bb", "submitting", json!({"attempt": 1})).unwrap();
        let (state, fields) = row_after_send(&sent_as(busy_answer()));
        ledger.write("deposit", "bb", state, fields).unwrap();
        let mut svc = service_over(&node, &dir, ledger);
        // bb is taken up (and ends at the missing account file, before anything is signed
        // or sent); aa, which stands before it, is not
        assert!(svc.process_eth_events().is_err());
        let aa = svc.ledger.get("deposit", "aa").unwrap();
        assert_eq!((aa.state.as_str(), aa.attempts, aa.note.as_deref()), ("seen", 0, None));
        assert_eq!(svc.ledger.get("deposit", "bb").unwrap().attempts, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
