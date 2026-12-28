//! U2 — the public faucet: the front door of the chain.
//!
//! A deliberately boring HTTP service (std-net, thread-per-connection — the same
//! hand-rolled minimalism as rpc.rs) that turns an auth commitment into a funded,
//! spendable on-chain account:
//!
//!   POST /drip  {"auth_commit":"<64 hex>"}   → AccountCreate (create + fund)
//!   POST /drip  {"account":"<64 hex>"}       → Transfer (top-up an existing id)
//!   GET  /health                              → faucet id + balance + drip size
//!
//! Design rules, each bought with an incident elsewhere in this repo:
//! - CORS by construction: every response carries `Access-Control-Allow-Origin: *`,
//!   and the site calls us with NO custom headers (a "simple request") — no
//!   preflight, because our RPC edge taught us OPTIONS goes unanswered at the worst
//!   moment. We still answer OPTIONS 204 defensively.
//! - Reserve-then-sign: the faucet wallet's nonce persists BEFORE submit; rollback
//!   (persisted) only on refusal — a crash can never re-sign a spent L-ratchet index.
//!   A drip the node asked answers "not proposed" for (it left the transaction out of the
//!   block it built: no receipt, in no block, not final) is answered to the caller at once
//!   as not paid, with the reason; the cool-down and the daily count go back, and the
//!   signer goes on at the higher of that drip's own index and the account's nonce as the
//!   node answers it, never below the drip's own index (`signer_nonce_after`). The drips
//!   signed behind it whose callers still wait are answered the same way (`Flights`).
//!   After a submit the node did not take, or did not answer, the signer steps one index
//!   back (`signer_nonce_after_failed_submit`). After a refusal in a block the signer steps
//!   to that drip's own index, or one step back where that is lower, and the drips signed
//!   behind it whose callers still wait are answered as not paid (`Flights::refused_before`).
//! - One index of the one-time account key carries at most two signed payloads (`SignBook`;
//!   the counts are kept in `faucet-signed.json` next to the wallet, on disk before a
//!   signature exists), and only the first of them is a drip. The second is the faucet's own
//!   transfer (`filler_payload`: the smallest amount, from the faucet's account to itself),
//!   which the chain takes whatever other accounts do. The drip asked for at that moment is
//!   answered as not paid, to be asked again, and the caller keeps no cool-down; once a block
//!   carries a transaction of the account at that index, the faucet goes on at the next one.
//!   The same transfer signed again at the index is the same bytes and counts as one payload.
//!   Where an index carries two payloads and the faucet's own transfer is not known to be one
//!   of them, the faucet signs nothing: it refuses every drip with 503 until the account's
//!   nonce on the chain has passed that index, says so once per index at ERROR — at a start
//!   as well — and `/health` shows `ok: false` with `signer_stopped`.
//! - Rate limiting is the anti-spam floor alongside the U4 fee: per-IP cooldown +
//!   a global daily cap. X-Real-IP / X-Forwarded-For are honored ONLY from a loopback/private
//!   peer (the nginx in front of us) — a direct caller cannot forge its own address (H9).
//! - R17 L-4 (reported 2026-10-06, fixed the same day; precedence corrected by the review
//!   the same day): of a forwarded chain we key on the entry OUR proxy wrote — the
//!   RIGHTMOST `X-Forwarded-For` entry, else `X-Real-IP` — never
//!   the leftmost, which is whatever the client typed. Values are parsed as `IpAddr` (the old
//!   `split(':')` cut `2001:db8::1` down to `2001`), IPv6 is keyed on its /64, and an absent
//!   or unparseable header falls back to the peer address, never to a client string. The
//!   rule only holds if nginx OVERWRITES both headers (`proxy_set_header X-Real-IP
//!   $remote_addr; proxy_set_header X-Forwarded-For $remote_addr;`) — see `client_ip`.
//! - Cooldowns persist (`faucet-cooldowns.json` next to the wallet) and the map is
//!   bounded: a restart no longer hands everyone a fresh drip, and a scan of a
//!   million addresses no longer grows memory without limit (H9, v0.13.2).
//! - K3 (v0.16.0) hot/cold: the faucet account is a HOT wallet holding a small float;
//!   the treasury stays in a COLD account that tops it up by hand (docs/FAUCET-RUNBOOK.md).
//!   `/health` reports `low` (balance under `HK_FAUCET_LOW_MICRO`, default 50 drips) and
//!   `drips_left`; below `HK_FAUCET_RESERVE_MICRO` (default 2 drips) it refuses with 503
//!   instead of burning a ratchet index on a doomed transfer. Its `account.json` can be
//!   sealed (`hk-node account-seal DIR`; passphrase via `LoadCredential=hk-wallet-passphrase`).
//! - P6.2 (2026-09-13) ISSUED-ASSET DRIPS: `--drip-asset <64-hex>:<MICRO>` (repeatable) lets the
//!   same hot account drip an issued asset — `POST /drip {"account": …, "asset": "<hex>"}` is an
//!   ordinary `Transfer` of that asset (the account must already exist: the native drip creates
//!   it). The float is never minted here: for `USDC.sep` it is bridged in from Sepolia by a
//!   founder lock naming the faucet account, so `supply − burned == vault` stays true
//!   (docs/P6.2-WALLET-ASSETS.md §2). Cooldowns are per (address, asset) so a newcomer can take
//!   the native drip and the USDC drip back to back; `/health.assets[]` reports each float.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use hk_primitives::{Amount, H256};
use hk_state::tx::{signing_digest, Tx};
use serde_json::{json, Value};

use crate::account::{derived_id, health_json, parse_h256, AccountFile};
use crate::demo::{self, Wallet};

pub(crate) struct FaucetCfg {
    pub wallet_dir: PathBuf,
    pub node_rpc: String,
    pub listen: String,
    pub drip: Amount,
    pub asset: H256,
    pub cooldown: Duration,
    pub daily_cap: u32,
    /// K3: `/health.low = balance < low_micro` — the refill signal for the cold wallet.
    pub low_micro: Amount,
    /// K3: below this the faucet answers 503 rather than sign a transfer that will fail.
    pub reserve_micro: Amount,
    /// P6.2: issued assets this faucet drips, `(asset id, drip in the asset's base units)`.
    pub drip_assets: Vec<(H256, Amount)>,
}

impl FaucetCfg {
    fn drip_of(&self, asset: &H256) -> Option<Amount> {
        if *asset == self.asset {
            return Some(self.drip);
        }
        self.drip_assets.iter().find(|(a, _)| a == asset).map(|(_, d)| *d)
    }
}

struct FaucetState {
    cfg: FaucetCfg,
    faucet_id: H256,
    /// (wallet, dir, sign book) under one lock: count + sign + persist are atomic w.r.t.
    /// other drips.
    signer: Mutex<(Wallet, AccountFile, SignBook)>,
    /// How the account file is written after the signer's next nonce moved: the service
    /// writes it into the wallet directory (`save_account_file`); a test of this file
    /// brings its own.
    save_account: fn(&AccountFile, &std::path::Path) -> eyre::Result<()>,
    /// Where the sign book's counts are kept (`SIGNED_FILE`, next to the wallet).
    signed_path: PathBuf,
    /// The drips in flight. Never held across a call to the node; where it is held together
    /// with `signer`, `signer` is taken first.
    flights: Mutex<Flights>,
    /// The index at which the signer last refused to sign a further payload
    /// (`SignStep::Stop`), from the start on where the book of the last run says so
    /// (`book_at_start`): for `/health`, and for one log line per index. Never held across
    /// a call to the node.
    stopped: Mutex<Option<u64>>,
    /// ip → last successful drip (unix seconds; persisted, bounded).
    last_drip: Mutex<HashMap<String, u64>>,
    cooldown_path: PathBuf,
    /// (day-stamp, count) global cap.
    daily: Mutex<(u64, u32)>,
}

pub(crate) fn serve(cfg: FaucetCfg) -> eyre::Result<()> {
    let file = AccountFile::load(&cfg.wallet_dir)?;
    let id = file.id_h256()?;
    // Trust the chain's nonce at boot (same rule as account-send).
    let chain_nonce = demo::account_nonce(&cfg.node_rpc, &id).ok_or_else(|| {
        eyre::eyre!("faucet account {} not on-chain — create/fund it first", file.id)
    })?;
    let seed = file.seed_bytes()?;
    let wallet = Wallet::from_seed(seed.clone(), id, chain_nonce);
    // The counts of payloads signed per index, as the last run left them. Every index
    // below the account's nonce on the chain is spent, and its count is dropped. Where the
    // book lets nothing be signed at the index the signer starts at, the stop stands from
    // the start on: `/health` shows it before the first drip is asked for.
    let signed_path = cfg.wallet_dir.join(SIGNED_FILE);
    let filler = filler_digest(&seed, &id, &cfg.asset, chain_nonce).unwrap_or_default();
    let (book, stopped) = book_at_start(&signed_path, chain_nonce, &filler)
        .map_err(|e| eyre::eyre!("the faucet's record of signed indexes cannot be read — {e}"))?;
    if let Some(index) = stopped {
        tracing::error!("{}", stop_text(index, &signed_path));
    }
    let bal = demo::balance(&cfg.node_rpc, &id);
    println!("🚰 faucet up: account {} · balance {bal} micro · drip {} micro", file.id, cfg.drip);
    println!(
        "   listening on {} (put nginx in front; rightmost X-Forwarded-For, else X-Real-IP, honored from a local peer — R17 L-4)",
        cfg.listen
    );
    println!(
        "   K3 hot/cold: low watermark {} micro ({} drips) · reserve floor {} micro — top up from the cold account",
        cfg.low_micro,
        cfg.low_micro / cfg.drip.max(1),
        cfg.reserve_micro
    );
    if bal < cfg.low_micro {
        println!("   ⚠ LOW: balance {bal} micro is under the watermark — refill from the cold wallet");
    }
    for (asset, drip) in &cfg.drip_assets {
        let b = demo::balance_of(&cfg.node_rpc, &id, asset);
        println!("   P6.2 asset drip: {}… · float {b} · drip {drip} · {} drips left", &hex::encode(asset.0)[..8], b / drip.max(&1));
        if b < *drip {
            println!("   ⚠ asset {}… float is EMPTY — bridge a float to the faucet account (P6.2 §2)", &hex::encode(asset.0)[..8]);
        }
    }

    let listener = TcpListener::bind(&cfg.listen)?;
    let cooldown_path = cfg.wallet_dir.join("faucet-cooldowns.json");
    let restored = load_cooldowns(&cooldown_path, cfg.cooldown);
    println!("   cooldowns restored: {} address(es) still inside the window", restored.len());
    if !book.signed.is_empty() {
        println!(
            "   sign record restored: {} index(es) at or above the chain's nonce {chain_nonce} already carry a signed payload",
            book.signed.len()
        );
    }
    let state = std::sync::Arc::new(FaucetState {
        faucet_id: id,
        signer: Mutex::new((wallet, file, book)),
        save_account: save_account_file,
        signed_path,
        flights: Mutex::new(Flights::default()),
        stopped: Mutex::new(stopped),
        last_drip: Mutex::new(restored),
        cooldown_path,
        daily: Mutex::new((0, 0)),
        cfg,
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let st = state.clone();
        std::thread::spawn(move || {
            let _ = handle(st, stream);
        });
    }
    Ok(())
}

fn respond(stream: &mut TcpStream, status: &str, body: &Value) {
    let body = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: content-type\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn handle(st: std::sync::Arc<FaucetState>, mut stream: TcpStream) -> eyre::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = vec![0u8; 8192];
    let mut read = 0usize;
    // Read until we have headers + declared body (bounded).
    loop {
        let n = stream.read(&mut buf[read..])?;
        if n == 0 {
            break;
        }
        read += n;
        if read >= buf.len() {
            break;
        }
        let text = String::from_utf8_lossy(&buf[..read]);
        if let Some(hdr_end) = text.find("\r\n\r\n") {
            let cl = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split(':').nth(1))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if read >= hdr_end + 4 + cl {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf[..read]).to_string();
    let first = text.lines().next().unwrap_or("");
    let (method, path) = {
        let mut it = first.split_whitespace();
        (it.next().unwrap_or(""), it.next().unwrap_or("/"))
    };

    if method == "OPTIONS" {
        respond(&mut stream, "204 No Content", &json!({}));
        return Ok(());
    }
    if method == "GET" && path.starts_with("/health") {
        let mut h = health_json(&st.cfg.node_rpc, &st.faucet_id, st.cfg.drip);
        // K3: the refill signal. `low` is what the site/alerts watch; `drips_left` is the
        // human number; `reserve_micro` is where drips stop.
        let bal: Amount = h
            .get("faucet_balance_micro")
            .and_then(|b| b.as_u64().map(|x| x as Amount).or_else(|| b.as_f64().map(|f| f as Amount)))
            .unwrap_or(0);
        if let Some(o) = h.as_object_mut() {
            o.insert("low".into(), json!(bal < st.cfg.low_micro));
            o.insert("low_watermark_micro".into(), json!(st.cfg.low_micro));
            o.insert("reserve_micro".into(), json!(st.cfg.reserve_micro));
            o.insert("drips_left".into(), json!(bal.saturating_sub(st.cfg.reserve_micro) / st.cfg.drip.max(1)));
            // P6.2: every issued-asset float this faucet serves.
            let assets: Vec<Value> = st
                .cfg
                .drip_assets
                .iter()
                .map(|(asset, drip)| {
                    let b = demo::balance_of(&st.cfg.node_rpc, &st.faucet_id, asset);
                    json!({
                        "asset": hex::encode(asset.0),
                        "balance_micro": b,
                        "drip_micro": drip,
                        "drips_left": b / drip.max(&1),
                        "low": b < drip.saturating_mul(10),
                    })
                })
                .collect();
            o.insert("assets".into(), json!(assets));
            // The signer's stop: the index at which it signs no further payload, for as long
            // as the account's nonce on the chain has not passed it.
            let stopped = *st.stopped.lock().unwrap_or_else(|e| e.into_inner());
            let stopped = stopped
                .filter(|index| stop_stands(*index, demo::account_nonce(&st.cfg.node_rpc, &st.faucet_id)));
            if stopped.is_some() {
                o.insert("ok".into(), json!(false));
            }
            o.insert("signer_stopped".into(), signer_stopped_json(stopped));
        }
        respond(&mut stream, "200 OK", &h);
        return Ok(());
    }
    if !(method == "POST" && path.starts_with("/drip")) {
        respond(&mut stream, "404 Not Found", &json!({"error":"POST /drip or GET /health"}));
        return Ok(());
    }

    // ---- rate limits ------------------------------------------------------
    // H9: forwarding headers are trusted only when the TCP peer is the local reverse
    // proxy; anyone reaching us directly is rated by the address they came from.
    // R17 L-4: WHICH forwarded entry, and how it is parsed, lives in `client_ip`; the
    // map key is the canonical form from `cooldown_key`. Only the header block is
    // searched — a JSON body cannot smuggle a header line in.
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    let ip = match client_ip(peer_ip, head) {
        Some(ip) => cooldown_key(ip),
        // peer_addr() failed on an accepted socket: nothing to key on, and nothing a
        // client can choose either. Pre-R17 behaviour, kept.
        None => "?".into(),
    };
    // ---- P6.2: which asset? ----------------------------------------------------------
    // Absent = the native drip (the only one that can CREATE an account). An issued asset must
    // be one this faucet serves. The cooldown is keyed per (address, asset) so the native drip
    // and the USDC drip of a newcomer do not block each other; the daily cap counts both.
    let body = text.splitn(2, "\r\n\r\n").nth(1).unwrap_or("");
    let v: Value = serde_json::from_str(body).unwrap_or(json!({}));
    let asset_req: Option<H256> = match v.get("asset").and_then(|a| a.as_str()) {
        Some(s) => match parse_h256(s) {
            Ok(a) => Some(a),
            Err(e) => {
                respond(&mut stream, "400 Bad Request", &json!({"error": format!("asset: {e}")}));
                return Ok(());
            }
        },
        None => None,
    };
    let (drip_asset, drip_amt) = match asset_req {
        Some(a) if a != st.cfg.asset => match st.cfg.drip_of(&a) {
            Some(d) => (a, d),
            None => {
                respond(&mut stream, "400 Bad Request", &json!({"error": "this faucet does not drip that asset", "asset": hex::encode(a.0)}));
                return Ok(());
            }
        },
        _ => (st.cfg.asset, st.cfg.drip),
    };
    let native_drip = drip_asset == st.cfg.asset;
    let ip = if native_drip { ip } else { format!("{ip}|{}", &hex::encode(drip_asset.0)[..8]) };
    {
        let now_secs = unix_now();
        let now_day = now_secs / 86_400;
        let mut daily = st.daily.lock().unwrap_or_else(|e| e.into_inner());
        if daily.0 != now_day {
            *daily = (now_day, 0);
        }
        if daily.1 >= st.cfg.daily_cap {
            respond(&mut stream, "429 Too Many Requests", &json!({"error":"faucet daily cap reached — try tomorrow"}));
            return Ok(());
        }
        let mut last = st.last_drip.lock().unwrap_or_else(|e| e.into_inner());
        let cooldown_secs = st.cfg.cooldown.as_secs();
        if let Some(t) = last.get(&ip) {
            let since = now_secs.saturating_sub(*t);
            if since < cooldown_secs {
                let wait = cooldown_secs - since;
                respond(&mut stream, "429 Too Many Requests", &json!({"error":"cooldown", "retry_after_secs": wait}));
                return Ok(());
            }
        }
        // H9: bounded map — drop expired entries whenever it gets large.
        if last.len() >= COOLDOWN_MAP_MAX {
            last.retain(|_, t| now_secs.saturating_sub(*t) < cooldown_secs);
        }
        // Optimistically stamp both (rolled back on failure below via re-lock).
        last.insert(ip.clone(), now_secs);
        daily.1 += 1;
        save_cooldowns(&st.cooldown_path, &last);
    }

    // ---- parse target -----------------------------------------------------
    let (payload, target_id) = if let Some(a) = v.get("auth_commit").and_then(|x| x.as_str()) {
        match parse_h256(a) {
            Ok(auth) => {
                let id = derived_id(&auth);
                if demo::account_nonce(&st.cfg.node_rpc, &id).is_some() {
                    // Already created — treat as a top-up (in whichever asset was asked for).
                    (Tx::Transfer { to: id, asset: drip_asset, amount: drip_amt }, id)
                } else if native_drip {
                    (
                        Tx::AccountCreate {
                            id,
                            auth_commit: auth,
                            asset: st.cfg.asset,
                            amount: st.cfg.drip,
                        },
                        id,
                    )
                } else {
                    // P6.2: an asset transfer cannot create an account.
                    undo_stamp(&st, &ip);
                    respond(&mut stream, "400 Bad Request", &json!({"error":"account does not exist yet — take the native drip first (it creates the account), then ask for the asset"}));
                    return Ok(());
                }
            }
            Err(e) => {
                undo_stamp(&st, &ip);
                respond(&mut stream, "400 Bad Request", &json!({"error": format!("auth_commit: {e}")}));
                return Ok(());
            }
        }
    } else if let Some(a) = v.get("account").and_then(|x| x.as_str()) {
        match parse_h256(a) {
            Ok(id) if demo::account_nonce(&st.cfg.node_rpc, &id).is_some() => {
                (Tx::Transfer { to: id, asset: drip_asset, amount: drip_amt }, id)
            }
            Ok(_) => {
                undo_stamp(&st, &ip);
                respond(&mut stream, "400 Bad Request", &json!({"error":"account does not exist — send your auth_commit instead so the faucet can create it"}));
                return Ok(());
            }
            Err(e) => {
                undo_stamp(&st, &ip);
                respond(&mut stream, "400 Bad Request", &json!({"error": format!("account: {e}")}));
                return Ok(());
            }
        }
    } else {
        undo_stamp(&st, &ip);
        respond(&mut stream, "400 Bad Request", &json!({"error":"body must be {\"auth_commit\":\"<64 hex>\"} or {\"account\":\"<64 hex>\"}"}));
        return Ok(());
    };

    // ---- K3: reserve floor — refuse instead of burning a ratchet index --------------
    {
        let bal = demo::balance(&st.cfg.node_rpc, &st.faucet_id);
        // The native balance pays every drip's fee; a native drip also spends the drip itself.
        let need = if native_drip { st.cfg.reserve_micro.saturating_add(st.cfg.drip) } else { st.cfg.reserve_micro };
        if bal < need {
            undo_stamp(&st, &ip);
            eprintln!("⚠ faucet dry: balance {bal} micro < reserve {} (+ drip {}) — refill from the cold wallet", st.cfg.reserve_micro, if native_drip { st.cfg.drip } else { 0 });
            respond(&mut stream, "503 Service Unavailable", &json!({"error":"faucet is being refilled — try again later", "faucet_balance_micro": bal}));
            return Ok(());
        }
        if bal < st.cfg.low_micro {
            eprintln!("⚠ faucet low: balance {bal} micro < watermark {} — refill from the cold wallet", st.cfg.low_micro);
        }
        if !native_drip {
            let float = demo::balance_of(&st.cfg.node_rpc, &st.faucet_id, &drip_asset);
            if float < drip_amt {
                undo_stamp(&st, &ip);
                eprintln!("⚠ asset {}… float {float} < drip {drip_amt} — bridge a float to the faucet account", &hex::encode(drip_asset.0)[..8]);
                respond(&mut stream, "503 Service Unavailable", &json!({"error":"the test-asset float is empty — try again later", "asset": hex::encode(drip_asset.0), "float_micro": float}));
                return Ok(());
            }
        }
    }

    // ---- sign (reserve-then-sign) + submit + receipt ----------------------
    let (txid, signed_at) = {
        let mut g = st.signer.lock().unwrap_or_else(|e| e.into_inner());
        let (wallet, file, book) = &mut *g;
        // One index of the one-time key carries at most `PAYLOADS_PER_INDEX` payloads, and
        // only the first of them is a drip. Where the signer's index carries a payload
        // already, the chain is asked whether it has passed that index (`index_now`).
        let chain_nonce = || demo::account_nonce(&st.cfg.node_rpc, &st.faucet_id);
        let index = book.index_now(wallet.next_nonce, chain_nonce);
        wallet.next_nonce = index;
        if book.payloads_at(index) > 0 {
            // The chain has not passed the index: no drip is signed there. The faucet's own
            // transfer is, or nothing; either way this drip is not paid and the caller
            // keeps no cool-down.
            let (status, body) = sign_own_transfer(&st, wallet, file, book, index);
            undo_stamp(&st, &ip);
            respond(&mut stream, status, &body);
            return Ok(());
        }
        *st.stopped.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // The count of this signature is on disk before the signature exists.
        book.count(index);
        if let Err(e) = save_signed(&st.signed_path, book) {
            book.uncount(index);
            undo_stamp(&st, &ip);
            respond(&mut stream, "500 Internal Server Error", &json!({"error": format!("sign record persist failed: {e}")}));
            return Ok(());
        }
        let tx = wallet.sign(payload);
        file.next_nonce = wallet.next_nonce;
        if let Err(e) = (st.save_account)(file, &st.cfg.wallet_dir) {
            // The signature never left this process: its count goes back with the nonce.
            wallet.rollback();
            book.uncount(index);
            let _ = save_signed(&st.signed_path, book);
            undo_stamp(&st, &ip);
            respond(&mut stream, "500 Internal Server Error", &json!({"error": format!("nonce persist failed: {e}")}));
            return Ok(());
        }
        let txid = demo::submit(&st.cfg.node_rpc, &tx);
        if txid.starts_with("submit-failed") {
            // The node did not take the transaction, or gave no answer. The signer's lock is
            // held, so this drip is the last one signed: one step back. The account's nonce
            // on the chain is not asked here — it does not count the drips still pending.
            wallet.next_nonce = signer_nonce_after_failed_submit(wallet.next_nonce);
            file.next_nonce = wallet.next_nonce;
            let _ = (st.save_account)(file, &st.cfg.wallet_dir);
            undo_stamp(&st, &ip);
            respond(&mut stream, "500 Internal Server Error", &json!({"error": txid}));
            return Ok(());
        }
        st.flights.lock().unwrap_or_else(|e| e.into_inner()).took_off(index, &txid);
        (txid, index)
    };

    // ---- wait for the node's answer ------------------------------------------
    // Each look reads the node's answer for this drip's own transaction, and the mark that
    // a drip signed before this one was not proposed or was refused in a block
    // (`step_with_mark`).
    let mut step = DripStep::Wait;
    for _ in 0..24 {
        std::thread::sleep(Duration::from_millis(700));
        let own = drip_step(&demo::tx_answer(&st.cfg.node_rpc, &txid));
        let behind = st.flights.lock().unwrap_or_else(|e| e.into_inner()).mark_of(&txid);
        step = step_with_mark(own, behind);
        if step != DripStep::Wait {
            break;
        }
    }

    // ---- settle the signer, then answer ----------------------------------------
    if matches!(step, DripStep::RefusedOnChain(_) | DripStep::NotProposed { .. }) {
        let mut g = st.signer.lock().unwrap_or_else(|e| e.into_inner());
        let (wallet, file, _) = &mut *g;
        // Under the signer's lock the mark is read once more: a drip signed before this one
        // may have been answered "not proposed", or refused in a block, since the last
        // look, and then the signer already stands where it has to.
        let behind = st.flights.lock().unwrap_or_else(|e| e.into_inner()).mark_of(&txid);
        step = step_with_mark(step, behind);
        let chain = match &step {
            DripStep::NotProposed { reason, height } => {
                // The drips signed behind this one cannot be paid before it: their callers
                // are answered as this one is (`Flights::left_out`).
                st.flights.lock().unwrap_or_else(|e| e.into_inner()).left_out(signed_at, reason, *height);
                let n = demo::account_nonce(&st.cfg.node_rpc, &st.faucet_id);
                if n.is_none() {
                    eprintln!(
                        "faucet: the account's nonce could not be read from the node after a drip it did not propose — the signer goes on at that drip's own index {signed_at}"
                    );
                }
                n
            }
            DripStep::RefusedOnChain(detail) => {
                // The chain's nonce did not move at this drip's index, and the signer steps
                // back onto it: the drips signed behind it cannot be paid before a
                // transaction at that index is, and their callers are answered as not paid
                // (`Flights::refused_before`).
                st.flights.lock().unwrap_or_else(|e| e.into_inner()).refused_before(signed_at, detail);
                None
            }
            _ => None,
        };
        wallet.next_nonce = signer_nonce_after(&step, wallet.next_nonce, signed_at, chain);
        file.next_nonce = wallet.next_nonce;
        let _ = (st.save_account)(file, &st.cfg.wallet_dir);
    }
    st.flights.lock().unwrap_or_else(|e| e.into_inner()).landed(&txid);
    let (status, body) = match &step {
        DripStep::Wait => ("202 Accepted", json!({
            "ok": true, "account": hex::encode(target_id.0), "txid": txid, "asset": hex::encode(drip_asset.0),
            "note": "submitted; receipt pending — check the explorer",
        })),
        DripStep::Paid => ("200 OK", json!({
            "ok": true,
            "account": hex::encode(target_id.0),
            "amount_micro": drip_amt,
            "asset": hex::encode(drip_asset.0),
            "txid": txid,
            "note": if native_drip { "spendable now — your ratchet starts at nonce 0" } else { "test asset landed — shield it from the wallet" },
        })),
        DripStep::RefusedOnChain(detail) => ("500 Internal Server Error", json!({"error": detail})),
        // No receipt: the node asked left the drip out of the block it built. The caller
        // is answered at once, with the reason, and is told that this is not final.
        DripStep::NotProposed { reason, height } => ("500 Internal Server Error", json!({
            "error": format!("the drip was not paid: {}", demo::not_proposed_text(reason, *height)),
            "not_proposed": {"reason": reason, "height": height},
            "txid": txid,
        })),
        // The same answer for a drip that was signed behind one the node did not propose.
        DripStep::LeftOutBehind { reason, height } => ("500 Internal Server Error", json!({
            "error": format!("the drip was not paid: {}", left_out_behind_text(reason, *height)),
            "not_proposed": {"reason": reason, "height": height},
            "txid": txid,
        })),
        // And for a drip that was signed behind one a block refused.
        DripStep::RefusedBehind(detail) => ("500 Internal Server Error", json!({
            "error": format!("the drip was not paid: {}", refused_behind_text(detail)),
            "refused_before": {"detail": detail},
            "txid": txid,
        })),
    };
    if step.gives_the_cooldown_back() {
        undo_stamp(&st, &ip);
    }
    respond(&mut stream, status, &body);
    if step == DripStep::Paid {
        // A block carries this drip: every index up to its own is spent on the chain.
        st.signer.lock().unwrap_or_else(|e| e.into_inner()).2.passed(signed_at.saturating_add(1));
    }
    Ok(())
}

/// The amount the faucet's own transfer moves: the smallest one the chain takes.
const FILLER_AMOUNT: Amount = 1;

/// How long a caller is asked to wait before it asks again for a drip that was not paid
/// because the faucet first passes an index with its own transfer.
const FILLER_RETRY_SECS: u64 = 5;

/// The faucet's own transfer, the only payload it signs at an index that already carries a
/// signed payload: `FILLER_AMOUNT` of the faucet's native asset from the faucet's account
/// to itself. The chain takes it at the account's nonce while the account holds the fee and
/// that amount: it names no other account, so no other account's existence or state can
/// make it invalid, and the balance it draws on falls only by the faucet's own
/// transactions. Where the native asset is the chain's fee asset, no issuer can pause or
/// freeze it either (a rule of the genesis). It leaves the balance as it was, less the fee.
fn filler_payload(faucet: &H256, asset: &H256) -> Tx {
    Tx::Transfer { to: *faucet, asset: *asset, amount: FILLER_AMOUNT }
}

/// The hex of the digest the account key signs for `filler_payload` at `index` (as
/// `Wallet::sign` builds it): what the sign book keeps for that transfer. The key and the
/// signature of an index follow from the seed and the digest alone, so the same digest at
/// the same index is the same signed bytes.
fn filler_digest(seed: &[u8], faucet: &H256, asset: &H256, index: u64) -> Option<String> {
    let next_auth = demo::commit_at(seed, index.saturating_add(1));
    signing_digest(&filler_payload(faucet, asset), faucet, index, &next_auth).map(hex::encode)
}

/// The text for a drip that was not paid because the faucet first passes `index`.
fn filler_text(index: u64) -> String {
    format!(
        "the drip was not paid: index {index} of the faucet's account key carries a signed payload already, and the \
         faucet first passes that index with a transfer of its own — ask again in a few seconds"
    )
}

/// The signer's index carries a signed payload and the chain has not passed it: what is
/// signed there instead of a drip, and the answer for the drip that was asked for (never
/// paid). The faucet's own transfer is signed — counted, on disk, before its signature
/// exists; not counted where the book holds that very transfer at the index already — and
/// handed to the node; the signer stays at the index until the chain has passed it
/// (`SignBook::index_now`). Where the book lets nothing be signed (`SignStep::Stop`),
/// nothing is, and the stop is shown. Called under the signer's lock.
fn sign_own_transfer(
    st: &FaucetState,
    wallet: &mut Wallet,
    file: &AccountFile,
    book: &mut SignBook,
    index: u64,
) -> (&'static str, Value) {
    let digest = match file.seed_bytes() {
        Ok(seed) => filler_digest(&seed, &st.faucet_id, &st.cfg.asset, index),
        Err(_) => None,
    };
    let Some(digest) = digest else {
        return ("500 Internal Server Error", json!({"error": "the faucet's own transfer could not be built"}));
    };
    if let Some(index) = stop_at(book, index, &digest) {
        let first_at_this_index = {
            let mut stopped = st.stopped.lock().unwrap_or_else(|e| e.into_inner());
            let first = *stopped != Some(index);
            *stopped = Some(index);
            first
        };
        if first_at_this_index {
            tracing::error!("{}", stop_text(index, &st.signed_path));
        }
        return ("503 Service Unavailable", json!({
            "error": "the faucet signs nothing at the moment — try again later",
            "signer_stopped": signer_stopped_json(Some(index)),
        }));
    }
    *st.stopped.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if book.count_filler(index, &digest) {
        if let Err(e) = save_signed(&st.signed_path, book) {
            book.uncount_filler(index);
            return ("500 Internal Server Error", json!({"error": format!("sign record persist failed: {e}")}));
        }
    }
    wallet.next_nonce = index;
    let tx = wallet.sign(filler_payload(&st.faucet_id, &st.cfg.asset));
    wallet.next_nonce = index;
    let taken = match demo::submit_answer(&st.cfg.node_rpc, &tx) {
        demo::SubmitAnswer::Accepted(txid) => format!("the node took it, txid {txid}"),
        demo::SubmitAnswer::Refused(reason) => format!("the node did not take it: {reason}"),
        demo::SubmitAnswer::Unknown(what) => {
            format!("the node gave no answer: {}", what.chars().take(200).collect::<String>())
        }
    };
    let line = format!(
        "faucet: index {index} of the account key carries a signed payload — the faucet's own transfer was signed there \
         ({taken}); drips wait until the chain has passed the index"
    );
    tracing::info!("{}", line);
    ("503 Service Unavailable", json!({
        "error": filler_text(index),
        "retry_after_secs": FILLER_RETRY_SECS,
        "passing_index": index,
    }))
}

/// The service's `FaucetState::save_account`: the account file into the wallet directory
/// (atomic; a sealed file is written back sealed).
fn save_account_file(file: &AccountFile, dir: &std::path::Path) -> eyre::Result<()> {
    file.save(dir)
}

/// A refused/failed drip should not burn the caller's cooldown or the daily budget.
fn undo_stamp(st: &FaucetState, ip: &str) {
    {
        let mut last = st.last_drip.lock().unwrap_or_else(|e| e.into_inner());
        last.remove(ip);
        save_cooldowns(&st.cooldown_path, &last);
    }
    let mut daily = st.daily.lock().unwrap_or_else(|e| e.into_inner());
    daily.1 = daily.1.saturating_sub(1);
}

/// How a drip's wait reads one answer of the node about its transaction (`demo::TxAnswer`).
#[derive(Debug, PartialEq, Eq)]
enum DripStep {
    /// Nothing yet: keep waiting.
    Wait,
    /// A receipt of a committed block that applied the drip.
    Paid,
    /// A receipt of a committed block that refused it (its detail).
    RefusedOnChain(String),
    /// No receipt: the node asked left the drip out of the block it built. The drip is in no
    /// block and took no nonce and no fee; the answer is not final.
    NotProposed { reason: String, height: u64 },
    /// The node asked did not propose a drip that was signed BEFORE this one (that drip's
    /// reason and height), and this one waits behind it: it cannot be paid before a
    /// transaction at that earlier index is. Answered as `NotProposed` is; the signer was
    /// already set by the earlier drip's own answer.
    LeftOutBehind { reason: String, height: u64 },
    /// A block refused a drip that was signed BEFORE this one (that receipt's detail), and
    /// this one waits behind it: it cannot be paid before a transaction at that earlier
    /// index is. Answered as not paid; the signer was already set by the earlier drip's own
    /// answer.
    RefusedBehind(String),
}

fn drip_step(answer: &demo::TxAnswer) -> DripStep {
    match answer {
        demo::TxAnswer::OnChain(detail) if detail.starts_with("rejected") => DripStep::RefusedOnChain(detail.clone()),
        demo::TxAnswer::OnChain(_) => DripStep::Paid,
        demo::TxAnswer::NotProposed { reason, height } => DripStep::NotProposed { reason: reason.clone(), height: *height },
        demo::TxAnswer::Nothing => DripStep::Wait,
    }
}

impl DripStep {
    /// Whether the caller gets the cool-down and the daily count back (`undo_stamp`): the
    /// drip was not paid, by a refusal in a block or because the node did not propose it,
    /// or because it was signed behind such a drip.
    fn gives_the_cooldown_back(&self) -> bool {
        matches!(
            self,
            DripStep::RefusedOnChain(_)
                | DripStep::NotProposed { .. }
                | DripStep::LeftOutBehind { .. }
                | DripStep::RefusedBehind(_)
        )
    }
}

/// One look of a waiting drip: the node's answer for its own transaction (`own`) and the
/// mark that a drip signed before it was not proposed or was refused in a block (`behind`,
/// `Flights::mark_of`). A receipt of a committed block decides alone. Without one, a marked
/// drip is `LeftOutBehind` or `RefusedBehind`, as its mark says — also when the node
/// answers "not proposed" for it as well: the signer is set by the earliest of such drips
/// only.
fn step_with_mark(own: DripStep, behind: Option<Behind>) -> DripStep {
    match behind {
        Some(mark) if matches!(own, DripStep::Wait | DripStep::NotProposed { .. }) => match mark {
            Behind::NotProposed(reason, height) => DripStep::LeftOutBehind { reason, height },
            Behind::Refused(detail) => DripStep::RefusedBehind(detail),
        },
        _ => own,
    }
}

/// The text for a drip that was signed behind one the node did not propose.
fn left_out_behind_text(reason: &str, height: u64) -> String {
    format!(
        "the node asked left an earlier drip of this faucet out of the block it built at height {height}, \
         because the chain would have refused it: {reason} — this drip was signed behind that one and \
         cannot be paid before it; it is in no block and took no fee; this is not final (another node \
         may still include both)"
    )
}

/// The text for a drip that was signed behind one a block refused (`detail`, that receipt's).
fn refused_behind_text(detail: &str) -> String {
    format!(
        "a block refused an earlier drip of this faucet ({detail}) — this drip was signed behind that one and \
         cannot be paid before a transaction at that earlier index is; it is in no block and took no fee; this \
         is not final (a node may still include it once that index is passed)"
    )
}

/// The signer's next nonce after `step` for a drip that was signed at the index `own`, from
/// the signer's present value and — for "not proposed" — the account's nonce as the node
/// answers it (`chain`; `None` = the read gave nothing). A refusal in a block: the lower of
/// one step back and `own` (the chain did not ratchet at `own`, so that index is open again,
/// however far the signer counted on meanwhile). "Not proposed":
/// `nonce_after_not_proposed_at`. Else unchanged.
fn signer_nonce_after(step: &DripStep, present: u64, own: u64, chain: Option<u64>) -> u64 {
    match step {
        DripStep::RefusedOnChain(_) => present.saturating_sub(1).min(own),
        DripStep::NotProposed { .. } => nonce_after_not_proposed_at(own, chain),
        DripStep::Paid | DripStep::Wait | DripStep::LeftOutBehind { .. } | DripStep::RefusedBehind(_) => present,
    }
}

/// The signer's next nonce after the node answered "not proposed" for a drip signed at the
/// index `own`: the higher of `own` and the account's nonce as the node answers it, and
/// `own` when that read gave nothing. Never below `own`: the account's nonce on the chain
/// does not count the drips that are still pending, and those stand below `own`.
fn nonce_after_not_proposed_at(own: u64, chain: Option<u64>) -> u64 {
    chain.map_or(own, |chain| chain.max(own))
}

/// The signer's next nonce after a submit the node did not take or did not answer: one step
/// back from the present value. The drip was signed under the signer's lock and the lock is
/// still held, so it is the last one signed and the step lands on its own index.
fn signer_nonce_after_failed_submit(present: u64) -> u64 {
    present.saturating_sub(1)
}

/// The most payloads the faucet signs at one index of its one-time account key. Each
/// signature at an index gives away a part of that index's key, so the second payload is
/// the last one.
const PAYLOADS_PER_INDEX: u32 = 2;

/// The file of the sign book, next to the wallet: `{"<index>": <payloads>, …}`. An index at
/// which one of the payloads is the faucet's own transfer reads
/// `{"payloads": <payloads>, "filler": "<hex of that transfer's signing digest>"}` in the
/// place of the bare count.
const SIGNED_FILE: &str = "faucet-signed.json";

/// How many payloads the faucet has signed at each index of its account key that the chain
/// is not known to have passed, and at which of them one payload is the faucet's own
/// transfer. Kept under the signer's lock and on disk (`SIGNED_FILE`, written before a
/// signature exists), so that neither a second drip nor a restart signs more than
/// `PAYLOADS_PER_INDEX` payloads at one index.
#[derive(Debug, Default, PartialEq, Eq)]
struct SignBook {
    signed: BTreeMap<u64, u32>,
    /// The indexes at which one of the counted payloads is the faucet's own transfer
    /// (`filler_payload`): the hex of the digest that was signed (`filler_digest`).
    filler: BTreeMap<u64, String>,
}

/// What the signer may sign at an index (`SignBook::step_at`).
#[derive(Debug, PartialEq, Eq)]
enum SignStep {
    /// The index carries no signed payload: the drip is signed there.
    Drip(u64),
    /// The index carries a signed payload: the faucet's own transfer is signed there —
    /// as the second payload, or once more where the book holds it already — and no drip.
    Filler(u64),
    /// The index carries `PAYLOADS_PER_INDEX` payloads and the faucet's own transfer is not
    /// known to be one of them: nothing is signed there.
    Stop(u64),
}

impl SignBook {
    fn payloads_at(&self, index: u64) -> u32 {
        self.signed.get(&index).copied().unwrap_or(0)
    }

    /// One more payload is signed at `index`.
    fn count(&mut self, index: u64) {
        *self.signed.entry(index).or_insert(0) += 1;
    }

    /// A payload counted at `index` was never signed, or its signature never left this
    /// process: the count goes back.
    fn uncount(&mut self, index: u64) {
        if let Some(n) = self.signed.get_mut(&index) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.signed.remove(&index);
            }
        }
    }

    /// The faucet's own transfer with the signing digest `filler` is about to be signed at
    /// `index`: one more payload there — unless the book holds that very digest at the
    /// index already, for the same transfer signed again is the same bytes and one payload.
    /// Returns whether the book changed (and is to be written before the signature exists).
    fn count_filler(&mut self, index: u64, filler: &str) -> bool {
        if self.filler.get(&index).is_some_and(|d| d == filler) {
            return false;
        }
        self.count(index);
        self.filler.insert(index, filler.to_string());
        true
    }

    /// A transfer counted by `count_filler` at `index` was never signed: its count and its
    /// digest go back.
    fn uncount_filler(&mut self, index: u64) {
        self.uncount(index);
        self.filler.remove(&index);
    }

    /// The account's nonce on the chain is `chain`: every index below it is spent — the
    /// chain takes no further signature at it — and what the book holds for it is dropped.
    fn passed(&mut self, chain: u64) {
        self.signed.retain(|index, _| *index >= chain);
        self.filler.retain(|index, _| *index >= chain);
    }

    /// The index the signer stands at for the next request, for a signer whose next nonce is
    /// `present`: `present` itself while that index carries no payload (`chain` is not
    /// asked). Where it carries one, the account's nonce is asked from the node (`chain`):
    /// when the chain has passed `present`, the passed indexes leave the book and the signer
    /// goes on at the chain's nonce; else, and when the read gave nothing, it stays.
    fn index_now(&mut self, present: u64, chain: impl FnOnce() -> Option<u64>) -> u64 {
        if self.payloads_at(present) == 0 {
            return present;
        }
        match chain() {
            Some(chain) if chain > present => {
                self.passed(chain);
                chain
            }
            _ => present,
        }
    }

    /// What may be signed at `index`, where the faucet's own transfer at that index has the
    /// signing digest `filler`. No payload there: the drip. One payload, or two of which one
    /// is that very transfer: the transfer (the second payload is never a drip, and the
    /// same transfer signed again is no third). Else nothing.
    fn step_at(&self, index: u64, filler: &str) -> SignStep {
        if self.payloads_at(index) == 0 {
            SignStep::Drip(index)
        } else if self.filler.get(&index).is_some_and(|d| d == filler) || self.payloads_at(index) < PAYLOADS_PER_INDEX {
            SignStep::Filler(index)
        } else {
            SignStep::Stop(index)
        }
    }
}

/// The index at which the signer is stopped, if `book` lets nothing be signed at `index`
/// (`SignStep::Stop`; `filler` as for `SignBook::step_at`).
fn stop_at(book: &SignBook, index: u64, filler: &str) -> Option<u64> {
    match book.step_at(index, filler) {
        SignStep::Stop(index) => Some(index),
        SignStep::Drip(_) | SignStep::Filler(_) => None,
    }
}

/// The sign book a start begins with, and the stop it begins with: the book as the last
/// run left it in the file at `path`, without the indexes below `chain` (the account's
/// nonce on the chain, where the signer starts), and `Some(chain)` when that book lets
/// nothing be signed there (`filler`: the digest of the faucet's own transfer at `chain`).
fn book_at_start(path: &std::path::Path, chain: u64, filler: &str) -> Result<(SignBook, Option<u64>), String> {
    let mut book = load_signed(path)?;
    book.passed(chain);
    let stopped = stop_at(&book, chain, filler);
    Ok((book, stopped))
}

/// Whether a stop at `index` still stands when the account's nonce on the chain reads
/// `chain` (`None` = the read gave nothing): it ends when the chain has passed the index.
fn stop_stands(index: u64, chain: Option<u64>) -> bool {
    !chain.is_some_and(|chain| chain > index)
}

/// `/health.signer_stopped` and the same key of a refused drip: the index, or null.
fn signer_stopped_json(stopped: Option<u64>) -> Value {
    match stopped {
        Some(index) => json!({"index": index, "payloads_signed": PAYLOADS_PER_INDEX}),
        None => Value::Null,
    }
}

/// The line for a stop at a full index: at the first refusal there, and at a start that
/// finds the index full.
fn stop_text(index: u64, record: &std::path::Path) -> String {
    format!(
        "faucet: index {index} of the faucet's one-time account key already carries {PAYLOADS_PER_INDEX} signed payloads \
         and the account's nonce on the chain has not passed it — the faucet signs no further payload at that index and \
         refuses every drip; it goes on by itself, at the next index, when a block carries a transaction of this \
         account at index {index}. The record of the signed payloads, {}, is never removed and never replaced by an \
         older copy: it is what keeps a further payload from that index",
        record.display()
    )
}

/// The sign book of `SIGNED_FILE`. A missing file is an empty book (a wallet directory that
/// never held one); a file that cannot be read or parsed is an error, never an empty book.
/// An entry is a bare count, or a count with the digest of the faucet's own transfer.
fn load_signed(path: &std::path::Path) -> Result<SignBook, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SignBook::default()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let entries: BTreeMap<u64, Value> =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut book = SignBook::default();
    for (index, entry) in &entries {
        let payloads = match entry {
            Value::Object(fields) => fields.get("payloads"),
            bare => Some(bare),
        };
        let payloads = payloads
            .and_then(|n| n.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("{}: index {index}: no count of payloads", path.display()))?;
        book.signed.insert(*index, payloads);
        if let Value::Object(fields) = entry {
            let filler = fields
                .get("filler")
                .and_then(|f| f.as_str())
                .ok_or_else(|| format!("{}: index {index}: no digest beside the count", path.display()))?;
            book.filler.insert(*index, filler.to_string());
        }
    }
    Ok(book)
}

/// Durable write of the sign book (tmp + fsync + rename + directory fsync).
fn save_signed(path: &std::path::Path, book: &SignBook) -> Result<(), String> {
    let entries: BTreeMap<u64, Value> = book
        .signed
        .iter()
        .map(|(index, payloads)| {
            let entry = match book.filler.get(index) {
                Some(filler) => json!({"payloads": payloads, "filler": filler}),
                None => json!(payloads),
            };
            (*index, entry)
        })
        .collect();
    let bytes = serde_json::to_vec(&entries).map_err(|e| e.to_string())?;
    hk_crypto::fsutil::write_atomic(path, &bytes).map_err(|e| e.to_string())
}

/// Why a drip in flight cannot be paid yet: what became of a drip signed at a lower index.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Behind {
    /// The node asked did not propose that drip: its reason and height.
    NotProposed(String, u64),
    /// A block refused that drip: the detail of its receipt.
    Refused(String),
}

/// One drip whose transaction the node took and whose caller still waits for the answer.
struct InFlight {
    /// The index of the account key it was signed at.
    nonce: u64,
    txid: String,
    /// Set when a drip signed at a lower index was not proposed by the node asked, or was
    /// refused in a block.
    behind: Option<Behind>,
}

/// The drips in flight (`FaucetState::flights`).
#[derive(Default)]
struct Flights(Vec<InFlight>);

impl Flights {
    /// The node took the drip `txid`, signed at `nonce`: its caller waits from now on.
    fn took_off(&mut self, nonce: u64, txid: &str) {
        self.0.push(InFlight { nonce, txid: txid.to_string(), behind: None });
    }

    /// The wait for `txid` is over, whichever way: its entry leaves.
    fn landed(&mut self, txid: &str) -> Option<InFlight> {
        let at = self.0.iter().position(|d| d.txid == txid)?;
        Some(self.0.remove(at))
    }

    /// The node asked did not propose the drip signed at `nonce` (`reason`, `height`): every
    /// drip in flight that was signed at a higher index is marked, once — it cannot be paid
    /// before a transaction at `nonce` is, and the node's pool lets the transactions of a
    /// sender behind a left-out one go. Returns how many were marked.
    fn left_out(&mut self, nonce: u64, reason: &str, height: u64) -> usize {
        self.mark_behind(nonce, Behind::NotProposed(reason.to_string(), height))
    }

    /// A block refused the drip signed at `nonce` (`detail`, its receipt's): the account's
    /// nonce on the chain did not move at that index, so every drip in flight that was
    /// signed at a higher index is marked, once — it cannot be paid before a transaction at
    /// `nonce` is. Returns how many were marked.
    fn refused_before(&mut self, nonce: u64, detail: &str) -> usize {
        self.mark_behind(nonce, Behind::Refused(detail.to_string()))
    }

    /// Marks every drip in flight that was signed at an index above `nonce` and carries no
    /// mark yet. Returns how many were marked.
    fn mark_behind(&mut self, nonce: u64, mark: Behind) -> usize {
        let mut marked = 0;
        for d in self.0.iter_mut().filter(|d| d.nonce > nonce && d.behind.is_none()) {
            d.behind = Some(mark.clone());
            marked += 1;
        }
        marked
    }

    /// The mark of the drip `txid`, if it is in flight and carries one.
    fn mark_of(&self, txid: &str) -> Option<Behind> {
        self.0.iter().find(|d| d.txid == txid).and_then(|d| d.behind.clone())
    }
}

/// H9: never more than this many addresses in the cooldown map (expired ones are
/// pruned first; the window is 24 h, so this is far above any honest load).
const COOLDOWN_MAP_MAX: usize = 100_000;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// RFC 1918 / link-local / unique-local — "the proxy is on this box or this LAN".
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// R17 L-4 (reported 2026-10-06): the address a drip is rate-limited by.
///
/// Before R17 the key was the LEFTMOST `X-Forwarded-For` entry, cut at the first ':' of
/// the header LINE. Two defects: (1) nginx's `$proxy_add_x_forwarded_for` APPENDS the real
/// peer to whatever the client sent, so the leftmost entry is the client's own string — a
/// caller sending a fresh `X-Forwarded-For` per request never met the cooldown and only
/// the global daily cap (`--daily-cap`, default 200) stood between it and the float;
/// (2) `split(':').nth(1)` on the line turned `X-Forwarded-For: 2001:db8::1` into the key
/// "2001", folding every v6 caller with that first hextet into one bucket — one honest
/// drip locked out an entire provider's v6 range for the window.
///
/// Now, and only when the peer is the loopback/private proxy (the H9 gate, unchanged):
///   1. the RIGHTMOST entry of the LAST `X-Forwarded-For` line — the entry the trusted
///      proxy wrote, the only one a client cannot choose under EITHER standard nginx form
///      (`$proxy_add_x_forwarded_for` appends `$remote_addr`; `$remote_addr` leaves exactly
///      one);
///   2. else `X-Real-IP` — single-valued, written by nginx only where the vhost carries
///      `proxy_set_header X-Real-IP $remote_addr;`;
///   3. else the peer address itself.
/// Why XFF before X-Real-IP (R17 review, 2026-10-06 — the first cut of this fix read
/// X-Real-IP first): nginx forwards a client-supplied `X-Real-IP` UNTOUCHED unless the
/// vhost overrides it, and the gateway's faucet vhost is not in this repo. Its
/// X-Forwarded-For line is the one the faucet has relied on since H9 (v0.13.2); the
/// X-Real-IP line is the one still owed (`ops/ROLL-v0.19.6-R17-2026-10-06.md` §5). On a
/// vhost that sets only X-Forwarded-For, X-Real-IP-first handed the cooldown key back to
/// the client — through a header the pre-R17 code never read, i.e. a regression under the
/// one config the tree cannot rule out — while XFF-rightmost-first is never worse than
/// pre-R17 under either form. The reverse mistake (an X-Real-IP line but XFF passed
/// through) is what the runbook's `grep proxy_set_header` check exists to catch before
/// L-4 is called closed.
/// A header is used only if `IpAddr::from_str` accepts it: an absent, empty or garbage
/// value lands on the PROXY's own address, which collapses every proxied caller into one
/// cooldown. That is the strict failure (the faucet gets stingy, not open) and
/// `warn_proxy_header_once` names the nginx lines that fix it. A direct peer (public
/// address) is always keyed on itself; its headers are ignored.
///
/// The one thing this cannot defend: an nginx that passes the client's headers through
/// UNTOUCHED (no `proxy_set_header` for either name). Then the rightmost entry and
/// X-Real-IP are both the client's again — no worse than pre-R17, but the fix is only real
/// once the gateway's nginx site config (not in this repo) overwrites both headers.
fn client_ip(peer: Option<IpAddr>, head: &str) -> Option<IpAddr> {
    let peer_is_proxy = peer.map(|ip| ip.is_loopback() || is_private(ip)).unwrap_or(false);
    if !peer_is_proxy {
        return peer;
    }
    if let Some(ip) = header_value(head, "x-forwarded-for")
        .and_then(|v| v.rsplit(',').next())
        .and_then(parse_ip)
    {
        return Some(ip);
    }
    if let Some(ip) = header_value(head, "x-real-ip").and_then(parse_ip) {
        return Some(ip);
    }
    if let Some(p) = peer {
        warn_proxy_header_once(p);
    }
    peer
}

/// The LAST `name:` header line in `head` (name compared case-insensitively), split at
/// the FIRST ':' only and trimmed. HTTP treats repeated same-name lines as one
/// comma-joined value in order, so "last line" keeps the proxy-appended entry rightmost.
/// The pre-R17 `split(':').nth(1)` cut IPv6 values at their own first colon.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .last()
}

/// `IpAddr::from_str` with the one tolerance a forwarded value needs: an IPv6 literal
/// written `[2001:db8::1]` (RFC 7239 style) is accepted. Anything else that fails to parse
/// — a port suffix, a hostname, a shell payload — is `None`, and the caller keys on the peer.
fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    let s = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(s);
    IpAddr::from_str(s).ok()
}

/// Canonical cooldown-map key for an address. The map persists (`faucet-cooldowns.json`),
/// so the spelling matters across restarts and upgrades:
/// - IPv4: the dotted quad — byte-identical to the pre-R17 keys, so v4 cooldowns written
///   by v0.19.x survive the roll; an IPv4-mapped v6 (`::ffff:a.b.c.d`, what a dual-stack
///   listener reports for a v4 client) keys as that v4, one client = one key either way.
/// - IPv6: the /64 the address sits in, written `2001:db8:1:2::/64`. DECISION (R17): key on
///   the /64, not the address. A residential allocation is at least a /64 and SLAAC privacy
///   extensions rotate the low 64 bits at will, so a per-address key would hand a v6 caller
///   2^64 fresh identities per window; the /64 is the smallest unit a subscriber cannot
///   cheaply escape. Pre-R17 v6 keys ("2001"-style truncations) simply age out of the map.
fn cooldown_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let prefix = Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1));
                format!("{prefix}/64")
            }
        },
    }
}

static PROXY_HEADER_WARNED: AtomicBool = AtomicBool::new(false);

/// Once per process: a loopback/private peer POSTed /drip without a usable forwarding
/// header. If that peer is nginx, every proxied caller now shares ONE cooldown and the
/// site config is missing its `proxy_set_header` lines — say so, once, not per request.
fn warn_proxy_header_once(peer: IpAddr) {
    if !PROXY_HEADER_WARNED.swap(true, Ordering::Relaxed) {
        eprintln!(
            "⚠ faucet: local peer {peer} sent no parseable X-Real-IP / X-Forwarded-For — if that is nginx, every proxied caller shares one cooldown; add `proxy_set_header X-Real-IP $remote_addr;` and `proxy_set_header X-Forwarded-For $remote_addr;` to the site config (R17 L-4)"
        );
    }
}

/// Cooldowns on disk: `{ "<ip>": <unix secs>, ... }`. Entries outside the window are
/// dropped on load; a missing or corrupt file is an empty map (never fatal).
fn load_cooldowns(path: &std::path::Path, cooldown: Duration) -> HashMap<String, u64> {
    let Ok(bytes) = std::fs::read(path) else { return HashMap::new() };
    let Ok(map) = serde_json::from_slice::<HashMap<String, u64>>(&bytes) else { return HashMap::new() };
    let now = unix_now();
    map.into_iter().filter(|(_, t)| now.saturating_sub(*t) < cooldown.as_secs()).collect()
}

/// Best-effort atomic write (tmp + rename); a failure is logged, never fatal — the
/// in-memory map still protects the running process.
fn save_cooldowns(path: &std::path::Path, map: &HashMap<String, u64>) {
    let tmp = path.with_extension("json.tmp");
    let res = serde_json::to_vec(map)
        .map_err(|e| e.to_string())
        .and_then(|b| std::fs::write(&tmp, b).map_err(|e| e.to_string()))
        .and_then(|_| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
    if let Err(e) = res {
        eprintln!("faucet: could not persist cooldowns: {e}");
    }
}

#[cfg(test)]
mod r17_tests {
    //! R17 L-4 (reported 2026-10-06): the rate-limit key must be the address OUR proxy
    //! wrote, parsed as an address, and never a string the client chose.
    use super::{client_ip, cooldown_key, header_value};
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    /// The TCP peer as nginx on the same box presents it (the H9 gate opens).
    fn proxy() -> Option<IpAddr> {
        Some(ip("127.0.0.1"))
    }
    /// A request head as `handle` sees it: request line + header lines, CRLF, no body.
    fn head(lines: &[&str]) -> String {
        format!("POST /drip HTTP/1.1\r\nHost: faucet.hashkinetics.org\r\n{}\r\n", lines.join("\r\n"))
    }

    #[test]
    fn ipv4_xff_chain_keys_on_rightmost_entry() {
        // Client typed 203.0.113.9; nginx ($proxy_add_x_forwarded_for) appended the real peer.
        let h = head(&["X-Forwarded-For: 203.0.113.9, 198.51.100.7"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        // Three hops, odd spacing: still the rightmost.
        let h = head(&["X-Forwarded-For:  203.0.113.9 ,10.0.0.1,   198.51.100.7  "]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        // Repeated header lines are one comma-joined value in order: the LAST line's
        // rightmost entry is the proxy's.
        let h = head(&["X-Forwarded-For: 203.0.113.9", "X-Forwarded-For: 203.0.113.10, 198.51.100.7"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        // `proxy_set_header X-Forwarded-For $remote_addr` leaves exactly one entry.
        let h = head(&["x-forwarded-for:198.51.100.7"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        assert_eq!(cooldown_key(ip("198.51.100.7")), "198.51.100.7");
    }

    #[test]
    fn xff_rightmost_wins_over_x_real_ip() {
        // The review case (2026-10-06): a vhost that sets only X-Forwarded-For passes a
        // client-typed X-Real-IP through untouched — it must never be the key.
        let h = head(&["X-Forwarded-For: 203.0.113.9, 198.51.100.7", "X-Real-IP: 192.0.2.44"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        // Order of the two headers is irrelevant; the name match is case-insensitive.
        let h = head(&["x-real-ip: 192.0.2.44", "X-FORWARDED-FOR: 198.51.100.7"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
        // No XFF at all (a vhost that sets only X-Real-IP): X-Real-IP is the key.
        let h = head(&["X-Real-IP: 192.0.2.44"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("192.0.2.44")));
        // A garbage XFF rightmost does not poison the key: fall through to X-Real-IP.
        let h = head(&["X-Forwarded-For: 203.0.113.9, garbage", "X-Real-IP: 192.0.2.44"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("192.0.2.44")));
        // A garbage X-Real-IP beside a good XFF never matters.
        let h = head(&["X-Real-IP: not-an-ip", "X-Forwarded-For: 203.0.113.9, 198.51.100.7"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("198.51.100.7")));
    }

    #[test]
    fn ipv6_literal_round_trips() {
        // Pre-R17 this became the key "2001" (split on the line's first ':').
        let h = head(&["X-Forwarded-For: 2001:db8::1"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("2001:db8::1")));
        assert_eq!(header_value(&h, "x-forwarded-for"), Some("2001:db8::1"));
        // No space after the colon, mixed case, a v6 chain: the whole literal survives.
        let h = head(&["x-forwarded-for:2001:DB8::1, 2001:db8:1:2:3:4:5:6"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("2001:db8:1:2:3:4:5:6")));
        // X-Real-IP in RFC 7239 bracket style.
        let h = head(&["X-Real-IP: [2001:db8::1]"]);
        assert_eq!(client_ip(proxy(), &h), Some(ip("2001:db8::1")));
        // The key is the /64 (see `cooldown_key`): one subscriber, one bucket.
        assert_eq!(cooldown_key(ip("2001:db8::1")), "2001:db8::/64");
        assert_eq!(cooldown_key(ip("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::/64");
        assert_eq!(cooldown_key(ip("2001:db8::1")), cooldown_key(ip("2001:db8::ffff:ffff:ffff:ffff")));
        assert_ne!(cooldown_key(ip("2001:db8::1")), cooldown_key(ip("2001:db8:0:1::1")));
        // IPv4-mapped v6 (dual-stack listener) keys as the v4 — same client, same key.
        assert_eq!(cooldown_key(ip("::ffff:198.51.100.7")), "198.51.100.7");
    }

    #[test]
    fn garbage_header_falls_back_to_peer() {
        for h in [
            head(&["X-Forwarded-For: not-an-ip"]),
            head(&["X-Forwarded-For:"]),
            head(&["X-Forwarded-For: 203.0.113.9, garbage"]), // rightmost is junk: NOT the leftmost
            head(&["X-Forwarded-For: 198.51.100.7:4321"]),    // a port is not an address
            head(&["X-Forwarded-For: 2001"]),                 // the pre-R17 truncation, verbatim
            head(&["X-Real-IP: faucet.hashkinetics.org"]),
            head(&["X-Real-IP: $remote_addr"]), // an un-expanded nginx variable
            head(&["X-Real-IP:", "X-Forwarded-For: ,"]),
        ] {
            assert_eq!(client_ip(proxy(), &h), proxy(), "head: {h:?}");
        }
    }

    #[test]
    fn header_absent_keys_on_peer() {
        let h = head(&["Content-Type: application/json"]);
        assert_eq!(client_ip(proxy(), &h), proxy());
        assert_eq!(client_ip(Some(ip("10.0.0.5")), &h), Some(ip("10.0.0.5")));
        assert_eq!(client_ip(Some(ip("203.0.113.9")), &h), Some(ip("203.0.113.9")));
        // No peer address at all: nothing to key on, and no header can supply one.
        assert_eq!(client_ip(None, &head(&["X-Real-IP: 192.0.2.44"])), None);
        assert_eq!(client_ip(None, &h), None);
    }

    #[test]
    fn direct_public_peer_ignores_forwarding_headers() {
        // H9: a caller that reaches the socket directly is rated by its own address,
        // whatever it claims.
        let h = head(&["X-Real-IP: 192.0.2.44", "X-Forwarded-For: 203.0.113.9, 198.51.100.7"]);
        assert_eq!(client_ip(Some(ip("203.0.113.77")), &h), Some(ip("203.0.113.77")));
        assert_eq!(client_ip(Some(ip("2a02:c207:2355:1558::1")), &h), Some(ip("2a02:c207:2355:1558::1")));
        // Loopback, RFC 1918, ULA and link-local peers are "the proxy" and open the gate
        // (to the proxy-written XFF entry first).
        for p in ["::1", "10.42.7.9", "192.168.1.2", "172.16.0.3", "fd00:1::5", "fe80::1"] {
            assert_eq!(client_ip(Some(ip(p)), &h), Some(ip("198.51.100.7")), "peer {p}");
        }
    }

    #[test]
    fn header_value_splits_on_first_colon_only_and_ignores_the_body() {
        let h = head(&["Content-Length: 12"]) + "\r\n" + "x-real-ip: 192.0.2.44";
        // `handle` passes only the head; a header-shaped line in the body is never seen.
        let only_head = h.split("\r\n\r\n").next().unwrap();
        assert_eq!(header_value(only_head, "x-real-ip"), None);
        assert_eq!(header_value(only_head, "content-length"), Some("12"));
        assert_eq!(header_value("X-Real-IP: a:b:c", "x-real-ip"), Some("a:b:c"));
        assert_eq!(header_value("X-Real-IP-Extra: 1.2.3.4", "x-real-ip"), None);
        assert_eq!(header_value("no colon here", "x-real-ip"), None);
    }
}

#[cfg(test)]
mod not_proposed_tests {
    use super::{drip_step, signer_nonce_after, signer_nonce_after_failed_submit, DripStep};
    use crate::demo::TxAnswer;

    fn left_out() -> TxAnswer {
        TxAnswer::NotProposed { reason: "insufficient balance".to_string(), height: 12 }
    }

    /// A drip the node did not propose is answered at once as not paid, with the reason, and
    /// the caller gets the cool-down and the daily count back — as after a refusal in a
    /// block; a paid drip and a pending one give nothing back.
    #[test]
    fn a_drip_the_node_did_not_propose_gives_the_cooldown_back() {
        let step = drip_step(&left_out());
        assert_eq!(step, DripStep::NotProposed { reason: "insufficient balance".to_string(), height: 12 });
        assert!(step.gives_the_cooldown_back());
        let refused = drip_step(&TxAnswer::OnChain("rejected: insufficient balance".to_string()));
        assert_eq!(refused, DripStep::RefusedOnChain("rejected: insufficient balance".to_string()));
        assert!(refused.gives_the_cooldown_back());
        assert_eq!(drip_step(&TxAnswer::OnChain("ok".to_string())), DripStep::Paid);
        assert!(!DripStep::Paid.gives_the_cooldown_back());
        assert_eq!(drip_step(&TxAnswer::Nothing), DripStep::Wait);
        assert!(!DripStep::Wait.gives_the_cooldown_back());
    }

    /// After "not proposed" for a drip signed at an index, the signer's next nonce is the
    /// higher of that index and the account's nonce as the node answers it — never below
    /// the drip's own index, whatever the signer counted on to meanwhile — and the drip's
    /// own index when that read gave nothing; a refusal in a block steps onto the drip's own
    /// index, or one back where that is lower; a paid or pending drip leaves it.
    #[test]
    fn after_not_proposed_the_signer_goes_on_at_the_higher_of_the_drips_index_and_the_chains_nonce() {
        let step = drip_step(&left_out());
        // the drip was signed at 6; the signer has counted on to 9
        assert_eq!(signer_nonce_after(&step, 9, 6, Some(4)), 6, "earlier drips are still pending");
        assert_eq!(signer_nonce_after(&step, 9, 6, Some(6)), 6);
        assert_eq!(signer_nonce_after(&step, 9, 6, Some(8)), 8);
        assert_eq!(signer_nonce_after(&step, 9, 6, Some(12)), 12);
        assert_eq!(signer_nonce_after(&step, 9, 6, None), 6);
        assert_eq!(signer_nonce_after(&step, 7, 6, Some(0)), 6);
        let refused = DripStep::RefusedOnChain("rejected: insufficient balance".to_string());
        assert_eq!(signer_nonce_after(&refused, 8, 7, None), 7);
        assert_eq!(signer_nonce_after(&refused, 8, 7, Some(3)), 7);
        assert_eq!(signer_nonce_after(&DripStep::Paid, 8, 7, Some(3)), 8);
        assert_eq!(signer_nonce_after(&DripStep::Wait, 8, 7, Some(3)), 8);
    }

    /// After a refusal in a block for a drip signed at index 7, the signer stands at 7 —
    /// also when it has counted on to 9 for a drip signed behind that one: the chain's
    /// nonce did not move at 7. Where the signer already stands at or below the drip's own
    /// index, it steps one back and never up.
    #[test]
    fn after_a_refusal_in_a_block_the_signer_steps_onto_the_refused_drips_own_index() {
        let refused = DripStep::RefusedOnChain("rejected: account already exists".to_string());
        assert_eq!(signer_nonce_after(&refused, 9, 7, None), 7);
        assert_eq!(signer_nonce_after(&refused, 12, 7, Some(7)), 7);
        assert_eq!(signer_nonce_after(&refused, 8, 7, None), 7);
        assert_eq!(signer_nonce_after(&refused, 7, 7, None), 6);
        assert_eq!(signer_nonce_after(&refused, 0, 0, None), 0);
    }

    /// After a submit the node did not take or did not answer, the signer steps one index
    /// back, onto the index of the drip it signed last.
    #[test]
    fn after_a_failed_submit_the_signer_steps_one_index_back() {
        assert_eq!(signer_nonce_after_failed_submit(8), 7);
        assert_eq!(signer_nonce_after_failed_submit(1), 0);
        assert_eq!(signer_nonce_after_failed_submit(0), 0);
    }
}

#[cfg(test)]
mod sign_book_tests {
    use super::*;
    use crate::demo::tx_answer_tests::canned_node;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk-faucet-{tag}-{}-{}", std::process::id(), unix_now()));
        std::fs::create_dir_all(&dir).expect("a temp directory");
        dir
    }

    /// At one index the first payload is a drip and the second is the faucet's own
    /// transfer, never a drip; that transfer signed again is the same payload and is not
    /// counted again; a third payload is never signed. While an index carries a payload the
    /// chain is asked, and the signer goes on at the chain's nonce once the chain has passed
    /// the index.
    #[test]
    fn at_one_index_the_second_payload_is_the_faucets_own_transfer_and_a_third_is_never_signed() {
        let mut book = SignBook::default();
        let never_asked = || -> Option<u64> { panic!("the chain is asked only at an index that carries a payload") };
        // no payload at the index: the drip is signed there, and the chain is not asked
        assert_eq!(book.index_now(7, never_asked), 7);
        assert_eq!(book.step_at(7, "f7"), SignStep::Drip(7));
        book.count(7);
        // one payload, and the chain has not passed the index or cannot be read: the signer
        // stays, and what is signed there is the faucet's own transfer
        assert_eq!(book.index_now(7, || Some(7)), 7);
        assert_eq!(book.index_now(7, || Some(3)), 7);
        assert_eq!(book.index_now(7, || None), 7);
        assert_eq!(book.step_at(7, "f7"), SignStep::Filler(7));
        assert!(book.count_filler(7, "f7"), "the second payload is counted");
        assert_eq!(book.payloads_at(7), PAYLOADS_PER_INDEX);
        // the same transfer again: signed, and not counted as a further payload
        assert_eq!(book.step_at(7, "f7"), SignStep::Filler(7));
        assert!(!book.count_filler(7, "f7"), "the same bytes are one payload");
        assert_eq!(book.payloads_at(7), PAYLOADS_PER_INDEX);
        // anything else would be a third payload: nothing is signed
        assert_eq!(book.step_at(7, "another"), SignStep::Stop(7));
        assert_eq!(stop_at(&book, 7, "another"), Some(7));
        assert_eq!(stop_at(&book, 7, "f7"), None);
        // two payloads of which none is known as the faucet's own transfer: nothing is signed
        book.count(8);
        book.count(8);
        assert_eq!(book.step_at(8, "f8"), SignStep::Stop(8));
        // another index is not held back by it
        assert_eq!(book.step_at(9, "f9"), SignStep::Drip(9));
        // the chain has passed the index: the signer goes on at the chain's nonce
        book.count(10);
        assert_eq!(book.index_now(7, || Some(10)), 10);
        assert_eq!((book.payloads_at(7), book.payloads_at(8)), (0, 0), "an index the chain has passed is no longer counted");
        assert!(book.filler.is_empty());
        assert_eq!(book.step_at(10, "f10"), SignStep::Filler(10), "and there, too, no drip is the second payload");
    }

    /// A count goes back when the payload was never signed or its signature never left the
    /// process, and an index without a count leaves the record; the same holds for the
    /// faucet's own transfer and its digest.
    #[test]
    fn a_count_goes_back_for_a_signature_that_never_left() {
        let mut book = SignBook::default();
        book.count(4);
        book.count(4);
        book.uncount(4);
        assert_eq!(book.payloads_at(4), 1);
        assert!(book.count_filler(4, "f4"));
        book.uncount_filler(4);
        assert_eq!(book.payloads_at(4), 1);
        assert_eq!(book.step_at(4, "f4"), SignStep::Filler(4));
        assert!(book.count_filler(4, "f4"), "a transfer that was never signed is counted when it is");
        book.uncount_filler(4);
        book.uncount(4);
        book.uncount(4);
        assert_eq!(book.payloads_at(4), 0);
        assert_eq!(book, SignBook::default());
    }

    /// The sign book is read again from its file as it was written, the digest of the
    /// faucet's own transfer with it; a wallet directory without the file has an empty
    /// book; a file of bare counts reads; a file that does not parse, or an entry without
    /// its count or its digest, is an error and never an empty book.
    #[test]
    fn the_counts_are_read_again_from_their_file_and_a_damaged_file_is_no_empty_record() {
        let dir = temp_dir("signed");
        let path = dir.join(SIGNED_FILE);
        assert_eq!(load_signed(&path), Ok(SignBook::default()));
        let mut book = SignBook::default();
        book.count(41);
        assert!(book.count_filler(41, "ab12"));
        book.count(42);
        save_signed(&path, &book).expect("the book is written");
        let mut restored = load_signed(&path).expect("the book is read");
        assert_eq!(restored, book);
        assert_eq!((restored.payloads_at(41), restored.payloads_at(42)), (2, 1));
        assert_eq!(restored.step_at(41, "ab12"), SignStep::Filler(41), "after a start the same transfer is no third payload");
        // as at a start: the indexes below the account's nonce on the chain are dropped
        restored.passed(42);
        assert_eq!((restored.payloads_at(41), restored.payloads_at(42)), (0, 1));
        assert!(restored.filler.is_empty());
        // a file of bare counts
        std::fs::write(&path, b"{\"41\": 2, \"42\": 1}").expect("a file of counts");
        let counts = load_signed(&path).expect("a file of counts is read");
        assert_eq!((counts.payloads_at(41), counts.payloads_at(42)), (2, 1));
        assert!(counts.filler.is_empty());
        for damaged in [&b"{\"41\": 2"[..], &b"{\"41\": \"2\"}"[..], &b"{\"41\": {\"payloads\": 2}}"[..], &b"{\"41\": {\"filler\": \"ab12\"}}"[..]] {
            std::fs::write(&path, damaged).expect("a damaged file");
            assert!(load_signed(&path).is_err(), "{}", String::from_utf8_lossy(damaged));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// At a start the book of the last run is read without the indexes the chain has
    /// passed, and the stop is known at once where two payloads stand at the chain's nonce
    /// and the faucet's own transfer is not one of them.
    #[test]
    fn a_start_knows_the_stop_at_once_from_the_book_and_the_chains_nonce() {
        let dir = temp_dir("start");
        let path = dir.join(SIGNED_FILE);
        assert_eq!(book_at_start(&path, 5, "f5"), Ok((SignBook::default(), None)), "no file: nothing is held back");
        std::fs::write(&path, b"{\"4\": 2, \"5\": 2, \"6\": 1}").expect("the book of the last run");
        let (book, stopped) = book_at_start(&path, 5, "f5").expect("the book is read");
        assert_eq!(stopped, Some(5));
        assert_eq!((book.payloads_at(4), book.payloads_at(5), book.payloads_at(6)), (0, 2, 1));
        // the chain has passed the full index: no stop
        assert_eq!(book_at_start(&path, 6, "f6").expect("the book is read").1, None);
        // the second payload at the chain's nonce is the faucet's own transfer: no stop
        std::fs::write(&path, b"{\"5\": {\"payloads\": 2, \"filler\": \"f5\"}}").expect("the book of the last run");
        assert_eq!(book_at_start(&path, 5, "f5").expect("the book is read").1, None);
        assert_eq!(book_at_start(&path, 5, "another").expect("the book is read").1, Some(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The faucet's own transfer moves the smallest amount from the faucet's account to
    /// itself; signed again at one index it is the same bytes, and the digest the book
    /// keeps for it is the one its signature is over.
    #[test]
    fn the_faucets_own_transfer_signed_again_at_an_index_is_the_same_bytes() {
        let (seed, id, asset) = (vec![7u8; 32], H256([0x42; 32]), demo::usd());
        assert!(matches!(
            filler_payload(&id, &asset),
            Tx::Transfer { to, asset: moved, amount: 1 } if to == id && moved == asset
        ));
        let sign = || Wallet::from_seed(seed.clone(), id, 9).sign(filler_payload(&id, &asset));
        let (first, again) = (sign(), sign());
        assert_eq!(first.nonce, 9);
        assert_eq!(
            serde_json::to_vec(&first).expect("the signed transfer"),
            serde_json::to_vec(&again).expect("the signed transfer")
        );
        let digest = filler_digest(&seed, &id, &asset, 9).expect("a digest");
        let signed: [u8; 32] = hex::decode(&digest).expect("hex").try_into().expect("32 bytes");
        assert!(hk_crypto::lamport::verify(&first.lamport_pk, &signed, &first.sig).is_ok(), "the digest is the one that is signed");
        assert_ne!(filler_digest(&seed, &id, &asset, 10), Some(digest), "another index, another payload");
    }

    /// The node did not propose a drip: the drips in flight that were signed at a higher
    /// index are marked with its reason and height, once; the drip itself and the ones
    /// signed before it are not.
    #[test]
    fn the_drips_in_flight_behind_a_drip_that_was_not_proposed_are_marked_and_no_other() {
        let mut flights = Flights::default();
        for (nonce, txid) in [(4, "tx-4"), (5, "tx-5"), (6, "tx-6"), (7, "tx-7")] {
            flights.took_off(nonce, txid);
        }
        assert_eq!(flights.mark_of("tx-6"), None);
        assert_eq!(flights.left_out(5, "insufficient balance", 12), 2);
        assert_eq!(flights.mark_of("tx-4"), None, "a drip signed before it");
        assert_eq!(flights.mark_of("tx-5"), None, "the drip itself");
        let mark = Some(Behind::NotProposed("insufficient balance".to_string(), 12));
        assert_eq!(flights.mark_of("tx-6"), mark);
        assert_eq!(flights.mark_of("tx-7"), mark);
        // a mark is set once: a later answer about another drip does not replace it
        assert_eq!(flights.left_out(6, "account exists", 13), 0);
        assert_eq!(flights.mark_of("tx-7"), mark);
        // a drip whose wait is over leaves
        assert!(flights.landed("tx-6").is_some());
        assert!(flights.landed("tx-6").is_none());
        assert_eq!(flights.mark_of("tx-6"), None);
        assert_eq!(flights.0.len(), 3);
    }

    /// A waiting drip that carries the mark is answered as not paid and gets the cool-down
    /// back, also when the node answers "not proposed" for it as well, and it leaves the
    /// signer's next nonce alone; a receipt of a committed block decides alone.
    #[test]
    fn a_drip_behind_one_that_was_not_proposed_is_answered_as_not_paid_and_leaves_the_signer_alone() {
        let mark = Some(Behind::NotProposed("insufficient balance".to_string(), 12));
        let behind = DripStep::LeftOutBehind { reason: "insufficient balance".to_string(), height: 12 };
        let own = || DripStep::NotProposed { reason: "account exists".to_string(), height: 13 };
        let refused = || DripStep::RefusedOnChain("rejected: insufficient balance".to_string());
        assert_eq!(step_with_mark(DripStep::Wait, mark.clone()), behind);
        assert_eq!(step_with_mark(own(), mark.clone()), behind);
        assert_eq!(step_with_mark(DripStep::Paid, mark.clone()), DripStep::Paid);
        assert_eq!(step_with_mark(refused(), mark.clone()), refused());
        assert_eq!(step_with_mark(DripStep::Wait, None), DripStep::Wait);
        assert_eq!(step_with_mark(own(), None), own());
        assert!(behind.gives_the_cooldown_back());
        assert_eq!(signer_nonce_after(&behind, 9, 7, Some(3)), 9);
        assert_eq!(signer_nonce_after(&behind, 9, 7, None), 9);
        let text = left_out_behind_text("insufficient balance", 12);
        assert!(text.contains("insufficient balance") && text.contains("height 12") && text.contains("not final"), "{text}");
    }

    /// A block refused a drip: the drips in flight that were signed at a higher index are
    /// marked with the detail of its receipt, once, and no other; a waiting drip that
    /// carries that mark is answered as not paid with the detail, gets the cool-down back
    /// and leaves the signer's next nonce alone; a receipt of a committed block decides alone.
    #[test]
    fn the_drips_in_flight_behind_a_drip_a_block_refused_are_answered_as_not_paid() {
        let detail = "rejected: account already exists";
        let mut flights = Flights::default();
        for (nonce, txid) in [(4, "tx-4"), (5, "tx-5"), (6, "tx-6"), (7, "tx-7")] {
            flights.took_off(nonce, txid);
        }
        assert_eq!(flights.left_out(6, "insufficient balance", 12), 1);
        assert_eq!(flights.refused_before(5, detail), 1, "a mark is set once: tx-7 keeps its own");
        assert_eq!(flights.mark_of("tx-4"), None, "a drip signed before it");
        assert_eq!(flights.mark_of("tx-5"), None, "the drip itself");
        let mark = Some(Behind::Refused(detail.to_string()));
        assert_eq!(flights.mark_of("tx-6"), mark);
        assert_eq!(flights.mark_of("tx-7"), Some(Behind::NotProposed("insufficient balance".to_string(), 12)));
        let behind = DripStep::RefusedBehind(detail.to_string());
        let own = || DripStep::NotProposed { reason: "bad nonce: expected 5, got 6".to_string(), height: 13 };
        let refused = || DripStep::RefusedOnChain("rejected: bad nonce: expected 5, got 6".to_string());
        assert_eq!(step_with_mark(DripStep::Wait, mark.clone()), behind);
        assert_eq!(step_with_mark(own(), mark.clone()), behind);
        assert_eq!(step_with_mark(DripStep::Paid, mark.clone()), DripStep::Paid);
        assert_eq!(step_with_mark(refused(), mark), refused());
        assert!(behind.gives_the_cooldown_back());
        assert_eq!(signer_nonce_after(&behind, 9, 7, Some(3)), 9);
        assert_eq!(signer_nonce_after(&behind, 9, 7, None), 9);
        let text = refused_behind_text(detail);
        assert!(text.contains(detail) && text.contains("signed behind") && text.contains("not final"), "{text}");
    }

    /// A stop stands while the account's nonce on the chain has not passed the index or
    /// cannot be read, and `/health` names the index. Its line says that the faucet goes on
    /// by itself and that the record is never removed or replaced by an older copy; it
    /// names no step that takes the record away.
    #[test]
    fn a_stop_stands_until_the_chain_has_passed_the_index() {
        assert!(stop_stands(7, Some(7)));
        assert!(stop_stands(7, Some(2)));
        assert!(stop_stands(7, None));
        assert!(!stop_stands(7, Some(8)));
        assert_eq!(signer_stopped_json(None), Value::Null);
        assert_eq!(signer_stopped_json(Some(7)), json!({"index": 7, "payloads_signed": 2}));
        let line = stop_text(7, std::path::Path::new("faucet-signed.json"));
        assert!(line.contains("index 7") && line.contains("2 signed payloads") && line.contains("faucet-signed.json"), "{line}");
        assert!(line.contains("goes on by itself") && line.contains("never removed and never replaced by an older copy"), "{line}");
        assert!(!line.contains("operator"), "{line}");
    }

    /// The account file is not the subject of these tests: nothing is written for it.
    fn no_account_file(_: &AccountFile, _: &std::path::Path) -> eyre::Result<()> {
        Ok(())
    }

    /// A faucet over a wallet directory of this test, whose signer stands at `next_nonce`
    /// and whose node is `node`.
    fn faucet_at(node: &str, dir: &std::path::Path, next_nonce: u64) -> std::sync::Arc<FaucetState> {
        let id = H256([0x42; 32]);
        let seed = vec![7u8; 32];
        let file = AccountFile { seed: hex::encode(&seed), id: hex::encode(id.0), next_nonce };
        let cfg = FaucetCfg {
            wallet_dir: dir.to_path_buf(),
            node_rpc: node.to_string(),
            listen: "127.0.0.1:0".to_string(),
            drip: 1_000,
            asset: demo::usd(),
            cooldown: Duration::from_secs(0),
            daily_cap: 100,
            low_micro: 0,
            reserve_micro: 0,
            drip_assets: vec![],
        };
        std::sync::Arc::new(FaucetState {
            faucet_id: id,
            signer: Mutex::new((Wallet::from_seed(seed, id, next_nonce), file, SignBook::default())),
            save_account: no_account_file,
            signed_path: dir.join(SIGNED_FILE),
            flights: Mutex::new(Flights::default()),
            stopped: Mutex::new(None),
            last_drip: Mutex::new(HashMap::new()),
            cooldown_path: dir.join("faucet-cooldowns.json"),
            daily: Mutex::new((0, 0)),
            cfg,
        })
    }

    /// One `POST /drip` for `account` through `handle`, over a loopback connection: the
    /// status line and the JSON body of the answer.
    fn drip(st: &std::sync::Arc<FaucetState>, account: &str) -> (String, Value) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let mut client = TcpStream::connect(listener.local_addr().expect("the listener's address")).expect("a connection");
        let body = json!({ "account": account }).to_string();
        let request = format!(
            "POST /drip HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        client.write_all(request.as_bytes()).expect("the request is written");
        let (server, _) = listener.accept().expect("the connection is accepted");
        handle(st.clone(), server).expect("the request is handled");
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("the answer is read");
        let status = answer.lines().next().unwrap_or("").to_string();
        let body = answer.split("\r\n\r\n").nth(1).unwrap_or("");
        (status, serde_json::from_str(body).expect("a JSON body"))
    }

    fn next_nonce(st: &FaucetState) -> u64 {
        let signer = st.signer.lock().unwrap();
        signer.0.next_nonce
    }

    fn payloads_at(st: &FaucetState, index: u64) -> u32 {
        let signer = st.signer.lock().unwrap();
        signer.2.payloads_at(index)
    }

    /// Through `handle`, against a node of this test: after a submit the node does not
    /// take, the signer stands one step back, on the index of that drip. The next drip is
    /// not signed there: the faucet's own transfer is, the drip is answered 503 as not paid,
    /// to be asked again, and the caller keeps no cool-down and no count for the day. The
    /// drip after that finds the same transfer signed once more and no third payload. Once
    /// the account's nonce on the chain has passed the index, the next drip is signed at
    /// the chain's nonce and paid.
    #[test]
    fn after_a_submit_the_node_did_not_take_the_next_payload_at_the_index_is_the_faucets_own_transfer() {
        let dir = temp_dir("own-transfer");
        let account = json!({"result": {"found": true, "nonce": 5}});
        let balance = json!({"result": {"amount": "1000000"}});
        let not_taken = json!({"result": {"accepted": false, "reason": "mempool full"}});
        let node = canned_node(vec![
            // the first drip: the target account, the faucet's balance, the submit
            account.clone(),
            balance.clone(),
            not_taken.clone(),
            // the second: the target account, the balance, the faucet's own nonce on the
            // chain — still 5 —, the submit of the faucet's own transfer
            account.clone(),
            balance.clone(),
            account.clone(),
            not_taken,
            // the third: the same three reads, and the submit of the same transfer
            account.clone(),
            balance.clone(),
            account.clone(),
            json!({"result": {"accepted": true, "txid": "f111"}}),
            // the fourth: the same three reads — the nonce is 6 now —, the submit, the receipt
            account,
            balance,
            json!({"result": {"found": true, "nonce": 6}}),
            json!({"result": {"accepted": true, "txid": "ab12"}}),
            json!({"result": {"found": true, "detail": "ok"}}),
        ]);
        let st = faucet_at(&node, &dir, 5);
        let target = "11".repeat(32);
        let (status, body) = drip(&st, &target);
        assert!(status.contains("500"), "{status} {body}");
        assert!(body["error"].as_str().is_some_and(|e| e.starts_with("submit-failed")), "{body}");
        assert_eq!(next_nonce(&st), 5, "one step back, onto the index of the drip the node did not take");
        assert_eq!(payloads_at(&st, 5), 1);
        let own_transfer = filler_digest(&[7u8; 32], &st.faucet_id, &st.cfg.asset, 5).expect("a digest");
        for _ in 0..2 {
            let (status, body) = drip(&st, &target);
            assert!(status.contains("503"), "{status} {body}");
            assert_eq!(body["passing_index"], json!(5), "{body}");
            assert_eq!(body["retry_after_secs"], json!(FILLER_RETRY_SECS), "{body}");
            assert_eq!(body["signer_stopped"], Value::Null, "no stop: the faucet goes on by itself");
            assert_eq!(next_nonce(&st), 5, "the signer stays at the index until the chain has passed it");
            assert_eq!(payloads_at(&st, 5), 2, "the drip and the faucet's own transfer, however often that is signed");
            assert_eq!(*st.stopped.lock().unwrap(), None);
            assert!(st.last_drip.lock().unwrap().is_empty(), "the caller keeps no cool-down");
            assert_eq!(st.daily.lock().unwrap().1, 0, "and no count for the day");
            let on_disk = load_signed(&dir.join(SIGNED_FILE)).expect("the book");
            assert_eq!((on_disk.payloads_at(5), on_disk.filler.get(&5)), (2, Some(&own_transfer)));
        }
        let (status, body) = drip(&st, &target);
        assert!(status.contains("200"), "{status} {body}");
        assert_eq!(body["txid"], json!("ab12"));
        assert_eq!(next_nonce(&st), 7, "signed at the chain's nonce 6");
        assert_eq!(*st.stopped.lock().unwrap(), None);
        assert_eq!((payloads_at(&st, 5), payloads_at(&st, 6)), (0, 0), "indexes the chain has passed are not counted");
        assert!(st.signer.lock().unwrap().2.filler.is_empty());
        assert!(st.flights.lock().unwrap().0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `handle`: at an index that carries two payloads of which none is known as
    /// the faucet's own transfer, nothing is signed — the drip is refused with 503, the stop
    /// is shown, and the caller keeps no cool-down; once the account's nonce on the chain
    /// has passed the index, the next drip is signed at the chain's nonce and paid.
    #[test]
    fn at_an_index_with_two_payloads_and_no_own_transfer_nothing_is_signed_until_the_chain_has_passed_it() {
        let dir = temp_dir("stop");
        let account = json!({"result": {"found": true, "nonce": 5}});
        let balance = json!({"result": {"amount": "1000000"}});
        let node = canned_node(vec![
            // the first drip: the target account, the balance, the faucet's own nonce on the chain — 5
            account.clone(),
            balance.clone(),
            account.clone(),
            // the second: the same three reads — the nonce is 6 now —, the submit, the receipt
            account,
            balance,
            json!({"result": {"found": true, "nonce": 6}}),
            json!({"result": {"accepted": true, "txid": "ab12"}}),
            json!({"result": {"found": true, "detail": "ok"}}),
        ]);
        let st = faucet_at(&node, &dir, 5);
        {
            let mut signer = st.signer.lock().unwrap();
            signer.2.count(5);
            signer.2.count(5);
        }
        let target = "11".repeat(32);
        let (status, body) = drip(&st, &target);
        assert!(status.contains("503"), "{status} {body}");
        assert_eq!(body["signer_stopped"], json!({"index": 5, "payloads_signed": 2}));
        assert_eq!(payloads_at(&st, 5), 2, "no third payload is signed at the index");
        assert_eq!(next_nonce(&st), 5);
        assert_eq!(*st.stopped.lock().unwrap(), Some(5));
        assert!(st.last_drip.lock().unwrap().is_empty(), "the refused caller keeps no cool-down");
        assert!(!dir.join(SIGNED_FILE).exists(), "nothing was counted, so nothing was written");
        let (status, body) = drip(&st, &target);
        assert!(status.contains("200"), "{status} {body}");
        assert_eq!(body["txid"], json!("ab12"));
        assert_eq!(next_nonce(&st), 7, "signed at the chain's nonce 6");
        assert_eq!(*st.stopped.lock().unwrap(), None);
        assert_eq!((payloads_at(&st, 5), payloads_at(&st, 6)), (0, 0), "indexes the chain has passed are not counted");
        assert!(st.flights.lock().unwrap().0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `handle`: a drip signed at index 9 that a block refused is answered with the
    /// detail of its receipt, the caller keeps no cool-down, the signer stands at index 9
    /// again, and a drip in flight that was signed behind it carries the mark by which its
    /// caller is answered as not paid.
    #[test]
    fn after_a_refusal_in_a_block_the_signer_stands_at_that_index_and_the_drips_behind_are_marked() {
        let dir = temp_dir("refused");
        let detail = "rejected: account already exists";
        let node = canned_node(vec![
            // the target account, the faucet's balance, the submit, the receipt of the block
            json!({"result": {"found": true, "nonce": 0}}),
            json!({"result": {"amount": "1000000"}}),
            json!({"result": {"accepted": true, "txid": "cd34"}}),
            json!({"result": {"found": true, "detail": detail}}),
        ]);
        let st = faucet_at(&node, &dir, 9);
        // a drip that was signed behind this one, whose caller still waits
        st.flights.lock().unwrap().took_off(10, "ef56");
        let (status, body) = drip(&st, &"11".repeat(32));
        assert!(status.contains("500"), "{status} {body}");
        assert_eq!(body["error"], json!(detail));
        assert_eq!(next_nonce(&st), 9);
        assert_eq!(payloads_at(&st, 9), 1);
        assert!(st.last_drip.lock().unwrap().is_empty());
        {
            let flights = st.flights.lock().unwrap();
            assert_eq!(flights.mark_of("ef56"), Some(Behind::Refused(detail.to_string())));
            assert_eq!(flights.0.len(), 1, "the refused drip itself has left");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `handle`: a drip signed at index 9 that the node did not propose is answered
    /// as not paid with the reason, the caller keeps no cool-down, and the signer goes on
    /// at index 9 — not at the account's nonce on the chain, 7, which does not count the two
    /// drips still pending below.
    #[test]
    fn after_a_drip_the_node_did_not_propose_the_signer_does_not_step_onto_the_drips_still_pending() {
        let dir = temp_dir("left-out");
        let node = canned_node(vec![
            // the target account, the faucet's balance, the submit, the node's answer for the drip
            json!({"result": {"found": true, "nonce": 0}}),
            json!({"result": {"amount": "1000000"}}),
            json!({"result": {"accepted": true, "txid": "cd34"}}),
            json!({"result": {"found": false, "not_proposed": {"reason": "insufficient balance", "height": 12}}}),
            // the faucet's own nonce on the chain
            json!({"result": {"found": true, "nonce": 7}}),
        ]);
        let st = faucet_at(&node, &dir, 9);
        let (status, body) = drip(&st, &"11".repeat(32));
        assert!(status.contains("500"), "{status} {body}");
        assert_eq!(body["not_proposed"], json!({"reason": "insufficient balance", "height": 12}));
        assert_eq!(body["txid"], json!("cd34"));
        assert_eq!(next_nonce(&st), 9);
        assert_eq!(payloads_at(&st, 9), 1);
        assert!(st.last_drip.lock().unwrap().is_empty());
        assert!(st.flights.lock().unwrap().0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
