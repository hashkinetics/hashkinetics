//! C2.3 — tx gossip between mempools (closing C1 finding #1: "a proposer without the
//! tx never includes it").
//!
//! Design: SINGLE-HOP PUSH over the node RPC. When THIS node admits a tx via
//! `hk_submitTx`, it forwards the tx to every configured peer's RPC as
//! `hk_gossipTxs`; peers run the SAME admission gate and do NOT re-forward.
//! With the full peer list in every config (devnet and testnet-1 scale, ≤ tens of
//! nodes), one hop from the origin reaches every mempool — no flood control, no
//! seen-cache, no loops BY CONSTRUCTION. Larger topologies get a real gossip layer
//! later; this is the honest version for the network we actually run.
//!
//! Mechanics: admissions enqueue onto a channel bounded in bytes (`GOSSIP_QUEUE_MAX_BYTES`); one
//! worker micro-batches (100 ms window, ≤ `GOSSIP_BATCH_MAX_TXS` txs and ≤
//! `GOSSIP_BATCH_MAX_EST` estimated bytes, cut by `BatchCutter`) and POSTs one `hk_gossipTxs`
//! per peer per batch —
//! amortized to ~10 connections/s/peer at any submission rate. Zero new deps: the
//! client is hand-rolled HTTP/1.1 over tokio `TcpStream`, mirroring rpc.rs's server.
//! Push failures are DEBUG-logged and dropped — gossip is best-effort; the sender's
//! own mempool still holds the tx, so at worst inclusion waits for that node's turn
//! to propose (v0 behavior). Clients needing certainty submit to their home node
//! exactly as before.
//!
//! One push has one deadline (`PUSH_DEADLINE`): the connect, the write of the request and
//! the read of the answer end within it, so a peer that accepts a connection and takes no
//! bytes costs the worker that time per batch and never more. A transaction the queue's
//! bound keeps out is said in one INFO line per `QUEUE_FULL_LINE_EVERY`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use hk_state::tx::SignedTx;

/// v0.19.12: the most encoded tx bytes (`mempool::tx_encoded_len`) waiting in the gossip
/// queue. An admission past it is not gossiped (one INFO line per `QUEUE_FULL_LINE_EVERY`, a
/// debug line in between): the tx stays in this node's pool and rides this node's own
/// proposals — gossip is best-effort.
const GOSSIP_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// How often, at most, the log says that the gossip queue is full and a transaction was not
/// pushed to the gossip peers. The line carries how many such transactions it stands for.
const QUEUE_FULL_LINE_EVERY: Duration = Duration::from_secs(60);

/// The limiter of that line: one per process, as there is one gossip queue per process.
static QUEUE_FULL_LINE: malachitebft_network::hk_log::LogLimit =
    malachitebft_network::hk_log::LogLimit::with_interval(QUEUE_FULL_LINE_EVERY);

/// v0.19.12: the encoded bytes handed to the gossip worker and not yet taken by it —
/// shared by the handle (which reserves) and the worker (which releases).
#[derive(Clone, Default)]
struct QueuedBytes(Arc<AtomicUsize>);

impl QueuedBytes {
    /// Reserve `size` bytes if the total stays within `max`; `false` (nothing reserved) if not.
    fn reserve(&self, size: usize, max: usize) -> bool {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |q| q.checked_add(size).filter(|n| *n <= max))
            .is_ok()
    }

    /// Give back `size` bytes: the worker took the tx, or the send failed.
    fn release(&self, size: usize) {
        let _ = self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |q| Some(q.saturating_sub(size)));
    }

    #[cfg(test)]
    fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// Cheap clonable enqueue handle carried by `SharedHandles`.
#[derive(Clone)]
pub struct GossipHandle {
    tx: mpsc::UnboundedSender<(SignedTx, usize)>,
    /// The bytes waiting for the worker, against `max` (`GOSSIP_QUEUE_MAX_BYTES`).
    queued: QueuedBytes,
    max: usize,
}

impl GossipHandle {
    /// Fire-and-forget: called on the RPC path after a LOCAL (non-gossip)
    /// admission. The tx's encoded bytes are reserved against the queue's bound
    /// first; past it the tx is not queued.
    pub fn enqueue(&self, t: SignedTx) {
        let size = crate::mempool::tx_encoded_len(&t);
        if !self.queued.reserve(size, self.max) {
            match QUEUE_FULL_LINE.admit() {
                Some(held_back) => info!(
                    size,
                    held_back,
                    max_bytes = self.max,
                    "tx gossip: the queue to the gossip peers is full, so a transaction is not pushed to them. It stays in this node's pool and rides this node's own proposals. The queue fills when transactions arrive faster than the peers take the pushes, or when a gossip peer does not answer (each push to it then waits for its deadline). This line is written at most once a minute; held_back counts the transactions it stands for beside this one"
                ),
                None => debug!(size, "gossip queue full (bytes): tx not gossiped — it stays in this node's pool"),
            }
            return;
        }
        if self.tx.send((t, size)).is_err() {
            self.queued.release(size);
        }
    }
}

/// Most txs one `hk_gossipTxs` push carries (64 × ~50 KB Lamport-signed transparent
/// ≈ 3 MB as JSON).
const GOSSIP_BATCH_MAX_TXS: usize = 64;

/// The most ESTIMATED JSON bytes (`est_json_size`) one push carries — well under rpc.rs's
/// 8 MiB request cap; the byte bound is what matters once MB-scale proofs ride along.
/// v0.19.12: checked BEFORE a tx joins the batch. A tx that would take the batch past
/// it opens the next batch instead (it is carried, never dropped), so a push stays under the
/// bound unless a single tx is estimated above it on its own, and such a tx goes alone.
const GOSSIP_BATCH_MAX_EST: usize = 3_500_000;

/// Spawn the forwarding worker on the runtime `rt` names, whichever runtime the caller runs
/// on: node.rs hands it the RPC's own runtime, so the worker shares threads with the RPC
/// server that feeds it and takes none of the runtime consensus runs on. `peers` are RPC base
/// addresses, e.g. `http://127.0.0.1:26001`.
pub fn spawn(rt: &tokio::runtime::Handle, peers: Vec<String>) -> GossipHandle {
    let (sender, mut rx) = mpsc::unbounded_channel::<(SignedTx, usize)>();
    let queued = QueuedBytes::default();
    let taken = queued.clone();
    info!(peers = peers.len(), "tx gossip live (single-hop push, micro-batched)");
    rt.spawn(async move {
        // The batches are cut by `BatchCutter`, which keeps the tx a batch could not take.
        let mut cutter = BatchCutter::default();
        loop {
            // Open a batch — with the tx the last one could not take, or the next to arrive —
            // then micro-batch what arrives within 100 ms.
            let mut more = if cutter.is_open() {
                cutter.has_room()
            } else {
                match rx.recv().await {
                    Some((t, size)) => {
                        taken.release(size);
                        cutter.offer(t)
                    }
                    None => return,
                }
            };
            let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
            while more {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some((t, size))) => {
                        taken.release(size);
                        more = cutter.offer(t);
                    }
                    Ok(None) => return,
                    Err(_) => break, // window elapsed
                }
            }
            let batch = cutter.close();
            // Typed serialization straight from the txs (`gossip_body`), never through a
            // `serde_json::Value`. A batch that does not serialize is dropped with a warning —
            // its txs stay in this node's pool — and the worker carries on.
            let body = match gossip_body(&batch) {
                Ok(body) => body,
                Err(e) => {
                    warn!(%e, txs = batch.len(), "gossip push dropped: the batch did not serialize (its txs stay in this node's pool)");
                    continue;
                }
            };
            for peer in &peers {
                // A peer that answers and does not serve the push is said by `post_checked`
                // itself, once per peer and interval; the txs stay in this node's pool.
                if let Err(e) = post_checked(peer, &body).await {
                    debug!(%peer, %e, "gossip push failed (peer down? best-effort, tx stays local)");
                }
            }
        }
    });
    GossipHandle { tx: sender, queued, max: GOSSIP_QUEUE_MAX_BYTES }
}

/// v0.19.12: cuts the queue's txs, in arrival order, into push batches. A batch closes at
/// `GOSSIP_BATCH_MAX_TXS` txs, or BEFORE a tx that would take its estimate past
/// `GOSSIP_BATCH_MAX_EST`: that tx is kept and opens the next batch, so nothing is dropped or
/// sent twice, and a tx estimated above the bound on its own is a batch of one. The worker
/// (`spawn`) drives it — open, offer while it takes more, close — and the tests drive it the
/// same way.
#[derive(Default)]
struct BatchCutter {
    open: Vec<SignedTx>,
    est: usize,
    carry: Option<SignedTx>,
}

impl BatchCutter {
    /// A batch is open: it holds a tx (the carried one after a `close`).
    fn is_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// The open batch's count is under `GOSSIP_BATCH_MAX_TXS`.
    fn has_room(&self) -> bool {
        self.open.len() < GOSSIP_BATCH_MAX_TXS
    }

    /// The next tx in arrival order. `true` while the batch takes more (the caller keeps
    /// receiving); `false` once it must close — the count is reached, or `t` would take the
    /// estimate past the bound, and `t` is then kept to open the next batch.
    fn offer(&mut self, t: SignedTx) -> bool {
        debug_assert!(self.carry.is_none(), "a tx offered after a carry: close the batch first");
        let e = est_json_size(&t);
        if self.is_open() && self.est.saturating_add(e) > GOSSIP_BATCH_MAX_EST {
            self.carry = Some(t);
            return false;
        }
        self.est = self.est.saturating_add(e);
        self.open.push(t);
        self.has_room()
    }

    /// Hand out the open batch; the carried tx, if any, opens the next one.
    fn close(&mut self) -> Vec<SignedTx> {
        let batch = std::mem::take(&mut self.open);
        self.est = 0;
        if let Some(t) = self.carry.take() {
            self.offer(t);
        }
        batch
    }
}

/// v0.19.12: the `hk_gossipTxs` request, serialized as written — `method`, then
/// `params.txs`.
#[derive(Serialize)]
struct GossipRequest<'a> {
    method: &'static str,
    params: GossipParams<'a>,
}

#[derive(Serialize)]
struct GossipParams<'a> {
    txs: &'a [SignedTx],
}

/// v0.19.12: the push body, by typed serialization (`serde_json::to_string`) straight
/// from the txs, so every `Amount` (a u128) is written as the number it is, whatever its value;
/// a `serde_json::Value` holds integers up to u64::MAX only. The JSON is the one the `json!`
/// form wrote for every tx whose integers fit a u64, up to the order of keys inside each tx,
/// which the receiving door ignores.
fn gossip_body(txs: &[SignedTx]) -> serde_json::Result<String> {
    serde_json::to_string(&GossipRequest { method: "hk_gossipTxs", params: GossipParams { txs } })
}

/// v0.19.12: what `est_json_size` allows for everything in a tx that is not a
/// variable-length field — the field names, the variant tag, the punctuation, the 32-byte ids
/// (a JSON array of 32 numbers, at most 129 characters each) and the integers (a u128 is at
/// most 39 digits). The widest variant, `ShieldedSpend`, needs ≈ 1.3 KB of it with the
/// envelope's own fields; 4 KiB leaves room.
const EST_FIXED_JSON: usize = 4096;

/// An upper bound on one tx's JSON size in an `hk_gossipTxs` body — over-estimating is fine,
/// under-estimating is not (a body past the peer's 8 MiB request cap is refused whole).
/// v0.19.12: every variable-length field of every variant is counted at its widest JSON
/// form — the byte fields at two characters per byte (`hk_state::tx`'s format-aware fields
/// travel as hex in JSON): the Lamport key and signature, the proofs, the stealth ciphertexts,
/// the burn destination; the asset symbol, a `String`, at six characters per byte (the
/// `\u00XX` escape of a control byte) — plus [`EST_FIXED_JSON`] for the rest. The match names
/// every variant, so a new variant does not compile until it is counted here.
fn est_json_size(t: &SignedTx) -> usize {
    use hk_state::tx::Tx;
    let hex = |n: usize| n.saturating_mul(2);
    let var = match &t.payload {
        Tx::ShieldedSpend { proof, stealth_ct, stealth_ct2, .. } => {
            hex(proof.len()).saturating_add(hex(stealth_ct.len())).saturating_add(hex(stealth_ct2.len()))
        }
        Tx::MintToPool { proof, stealth_ct, .. } => hex(proof.len()).saturating_add(hex(stealth_ct.len())),
        Tx::AssetBurn { destination, .. } => hex(destination.len()),
        Tx::AssetRegister { symbol, .. } => symbol.len().saturating_mul(6),
        Tx::Transfer { .. }
        | Tx::MandateCreate { .. }
        | Tx::MandateSpend { .. }
        | Tx::MandateRevoke { .. }
        | Tx::ChannelOpen { .. }
        | Tx::ChannelSettle { .. }
        | Tx::ChannelRefund { .. }
        | Tx::AccountCreate { .. }
        | Tx::AssetMint { .. }
        | Tx::AssetFreeze { .. }
        | Tx::AssetPause { .. } => 0,
    };
    EST_FIXED_JSON
        .saturating_add(hex(t.lamport_pk.len()))
        .saturating_add(hex(t.sig.len()))
        .saturating_add(var)
}

/// What a peer's RPC answered to a push (`post_checked`), read from the status line of its
/// answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PushAnswer {
    /// HTTP 200: the peer ran the call. What it did with the certificate or the transactions
    /// is in the answer's body: `post` reads it, `post_checked` does not.
    Served,
    /// Any other status: the peer did not run the call. 403 is the answer of a peer whose
    /// operator list does not hold the address this push came from (rpc.rs
    /// `operator_call_verdict`).
    Refused(u16),
    /// No status line came back before the push's deadline, or the peer closed the
    /// connection without one.
    Unknown,
}

/// THE DEADLINE OF ONE PUSH: the connect, the write of the request and the read of the answer
/// end within it, counted from the start of the push. A peer that accepts the connection and
/// takes no bytes, or takes them and does not answer, costs the pusher this long and no
/// longer; the gossip worker then goes on to its next peer and its next batch, and the
/// rotation tick to its next peer.
const PUSH_DEADLINE: Duration = Duration::from_secs(5);

/// How long the connect of a push may take, inside `PUSH_DEADLINE`: a peer that is down
/// costs this, not the whole deadline.
const PUSH_CONNECT_WAIT: Duration = Duration::from_secs(2);

/// The most bytes of an answer a push reads while it looks for the status line.
const PUSH_ANSWER_HEAD_MAX: usize = 1024;

/// The most bytes of an answer a push reads when it reads the answer whole, head and body
/// (`post`). The answers this node's RPC gives to a certificate are a few hundred bytes.
const PUSH_ANSWER_MAX: usize = 16 * 1024;

/// The most characters of a peer's own words that a line of this node's log carries
/// (`answer_text`).
const ANSWER_TEXT_MAX: usize = 240;

/// The most (method, peer) pairs whose refusals are named in the log; each is named once per
/// `rpc::OPERATOR_LOG_INTERVAL`. The pairs are this node's own configured peers and the two
/// methods it pushes, so the bound is never met on a real config; it is a bound all the same.
const REFUSED_PUSH_ROWS: usize = 64;

/// Which refusing peers were named in the log, and when (`rpc::RefusalLines`): under load the
/// gossip worker pushes several times a second, and a peer that refuses every push is one
/// line per interval, never one line per push.
static REFUSED_PUSH_LINES: Mutex<crate::rpc::RefusalLines<String>> =
    Mutex::new(crate::rpc::RefusalLines::new(REFUSED_PUSH_ROWS));

/// The status of an HTTP answer, read from its first line (`HTTP/1.1 403 …`). `None` while
/// the line is not whole, and for a first line that is not a status line.
fn http_status(answer: &[u8]) -> Option<u16> {
    let line_end = answer.iter().position(|b| *b == b'\n')?;
    let line = std::str::from_utf8(&answer[..line_end]).ok()?;
    let mut parts = line.split_ascii_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// What a status means for a push: 200 is a served call, every other status a refused one,
/// and no status is unknown.
fn push_answer(status: Option<u16>) -> PushAnswer {
    match status {
        Some(200) => PushAnswer::Served,
        Some(other) => PushAnswer::Refused(other),
        None => PushAnswer::Unknown,
    }
}

/// The method a push body calls, read from the body's text (the bodies this node pushes are
/// written with `method` first). A body that names none is "an operator method".
fn pushed_method(body: &str) -> &str {
    const KEY: &str = "\"method\":\"";
    body.find(KEY)
        .and_then(|at| body[at + KEY.len()..].split('"').next())
        .filter(|method| !method.is_empty())
        .unwrap_or("an operator method")
}

/// What the sender says about a push its peer did not serve. A 403 is the peer's operator
/// gate, and the text names both ways on: the peer's config line, or the hand-carry of the
/// certificate to a seat that answers. Any other status says only what happened: the status,
/// and no cause, because a status alone names none.
fn refused_push_text(method: &str, status: u16) -> String {
    if status == 403 {
        format!("{method}: the peer refused this push: its operator adds this node's address to hk_rpc.operator_allow, or the certificate is handed to a healthy seat on its own machine")
    } else {
        format!("{method}: the peer did not serve this push (HTTP {status}); the next push is a new attempt")
    }
}

/// A peer's own words made fit for one line of this node's log: at most `ANSWER_TEXT_MAX`
/// characters, and every character that is not printable ASCII replaced by `?`. The result
/// holds no line break and no control character, whatever the peer answered.
fn answer_text(text: &str) -> String {
    text.chars()
        .take(ANSWER_TEXT_MAX)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

/// Where the body of an HTTP answer starts, and how many bytes its head says the body has
/// (`content-length`, any case). `None` while the head is not whole.
fn answer_body_span(answer: &[u8]) -> Option<(usize, Option<usize>)> {
    let head_end = answer.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&answer[..head_end]);
    let length = head.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse::<usize>().ok()
        } else {
            None
        }
    });
    Some((head_end, length))
}

/// Whether an answer is whole: its head is, and the body has the length the head names. An
/// answer whose head names no length is whole only when the peer closes the connection.
fn answer_is_whole(answer: &[u8]) -> bool {
    matches!(answer_body_span(answer), Some((start, Some(length))) if answer.len() >= start.saturating_add(length))
}

/// The body of an answer, as far as it was read: the bytes after the head, and no more of
/// them than the head names. Empty while the head is not whole.
fn answer_body(answer: &[u8]) -> &[u8] {
    match answer_body_span(answer) {
        Some((start, Some(length))) => &answer[start..answer.len().min(start.saturating_add(length))],
        Some((start, None)) => &answer[start..],
        None => &[],
    }
}

/// Whether the peer TOOK what a push carried, from its answer: the status and the body.
/// `Ok` only for HTTP 200 with `result.accepted` true (for a certificate: it is queued on the
/// peer, by this push or by an earlier one). Everything else is `Err` with what to say:
///   * HTTP 200 with `accepted` false: the peer's own reason (`answer_text`);
///   * HTTP 200 with an answer that does not say `accepted`: just that;
///   * another status: `refused_push_text`, and for a status other than 403 the error text of
///     the peer's answer when it carries one;
///   * no status: the peer may have taken it or not, which is not a peer that took it.
/// A pure function of its arguments.
fn taken_verdict(method: &str, answer: PushAnswer, body: &[u8]) -> Result<(), String> {
    let said: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    match answer {
        PushAnswer::Unknown => Err(format!(
            "{method}: no answer was read from the peer (it closed the connection, or gave none within {} s), so it is not known whether the peer took it; the next push is a new attempt",
            PUSH_DEADLINE.as_secs()
        )),
        PushAnswer::Refused(status) => {
            let text = refused_push_text(method, status);
            match said.as_ref().and_then(|v| v.get("error")).and_then(|e| e.as_str()) {
                Some(error) if status != 403 => Err(format!("{text}. The peer's answer: {}", answer_text(error))),
                _ => Err(text),
            }
        }
        PushAnswer::Served => {
            let result = said.as_ref().and_then(|v| v.get("result"));
            match result.and_then(|r| r.get("accepted")).and_then(|a| a.as_bool()) {
                Some(true) => Ok(()),
                Some(false) => {
                    let reason = result.and_then(|r| r.get("reason")).and_then(|r| r.as_str()).unwrap_or("it gave no reason");
                    Err(format!("{method}: the peer answered and did not take it: {}", answer_text(reason)))
                }
                None => Err(format!(
                    "{method}: the peer answered HTTP 200 and its answer does not say that it took it; the next push is a new attempt"
                )),
            }
        }
    }
}

/// What one push read of its peer's answer.
struct Pushed {
    /// The answer by its status line.
    answer: PushAnswer,
    /// The bytes of the answer as far as they were read: up to the status line, or the whole
    /// answer when the push asked for it.
    bytes: Vec<u8>,
}

/// ONE PUSH, within `within` from its start: a minimal HTTP/1.1 POST, the client twin of
/// rpc.rs's hand-rolled server. The connect (`PUSH_CONNECT_WAIT` at most), the write of the
/// request and the read of the answer all end by the one deadline. `whole_answer` reads the
/// answer whole (head and body, `PUSH_ANSWER_MAX` bytes at most); without it the read ends
/// at the status line. `Err` is a push that did not reach the peer: no connection, a write
/// that failed, or a request the peer did not take before the deadline. A push the peer did
/// not serve is one WARN that names the method and says what to do, once per method and peer
/// in `rpc::OPERATOR_LOG_INTERVAL` (a DEBUG line in between), so the sender's own log shows a
/// refusal that only the receiver would otherwise know of.
async fn push_within(base: &str, body: &str, within: Duration, whole_answer: bool) -> eyre::Result<Pushed> {
    let deadline = tokio::time::Instant::now() + within;
    let hostport = base
        .trim()
        .strip_prefix("http://")
        .unwrap_or(base.trim())
        .trim_end_matches('/');
    let mut sock =
        tokio::time::timeout(within.min(PUSH_CONNECT_WAIT), TcpStream::connect(hostport)).await??;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    match tokio::time::timeout_at(deadline, sock.write_all(req.as_bytes())).await {
        Ok(written) => written?,
        Err(_) => {
            return Err(eyre::eyre!(
                "the peer did not take the request within {} ms of the start of the push: the push is given up, and the next push is a new attempt",
                within.as_millis()
            ))
        }
    }
    // Read the answer up to its status line, or whole (bounded in bytes and by the deadline).
    let max = if whole_answer { PUSH_ANSWER_MAX } else { PUSH_ANSWER_HEAD_MAX };
    let mut bytes: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    let read = async {
        loop {
            let enough = if whole_answer { answer_is_whole(&bytes) } else { http_status(&bytes).is_some() };
            if enough || bytes.len() >= max {
                return;
            }
            match sock.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            }
        }
    };
    // A read that the deadline ends leaves what was read until then.
    let _ = tokio::time::timeout_at(deadline, read).await;
    let answer = push_answer(http_status(&bytes));
    if let PushAnswer::Refused(status) = answer {
        let method = pushed_method(body);
        let named = REFUSED_PUSH_LINES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .note(format!("{method} {base}"), Instant::now())
            .is_some();
        if named {
            warn!(peer = %base, method, status, "{}", refused_push_text(method, status));
        } else {
            debug!(peer = %base, method, status, "a push was not served by the peer (named in the log once per interval)");
        }
    }
    Ok(Pushed { answer, bytes })
}

/// One push (`push_within`, `PUSH_DEADLINE`) and what the peer answered, by the status line
/// of its answer (`PushAnswer`); the body is not read. `Err` is a push that did not reach
/// the peer. The gossip worker pushes its batches with it.
pub(crate) async fn post_checked(base: &str, body: &str) -> eyre::Result<PushAnswer> {
    Ok(push_within(base, body, PUSH_DEADLINE, false).await?.answer)
}

/// One push (`push_within`, `PUSH_DEADLINE`) for a caller that asks whether the peer TOOK
/// what the push carried: the answer is read whole and judged by `taken_verdict`. `Ok` only
/// for a peer that answered HTTP 200 with `accepted` true. `Err` carries what to say: the
/// peer's own reason for a refusal it answered with HTTP 200, the text of
/// `refused_push_text` for another status, and a sentence of its own for an answer that was
/// not read and for a push that did not reach the peer. `pub(crate)`: the rotation tick
/// pushes its certificates to peer RPCs with it, and counts a peer as one that took the
/// certificate exactly when this answers `Ok`.
pub(crate) async fn post(base: &str, body: &str) -> eyre::Result<()> {
    let pushed = push_within(base, body, PUSH_DEADLINE, true).await?;
    taken_verdict(pushed_method(body), pushed.answer, answer_body(&pushed.bytes)).map_err(|text| eyre::eyre!("{}", text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hk_primitives::H256;
    use hk_state::assets::AssetPolicy;
    use hk_state::tx::Tx;

    const ID: H256 = H256([0xFF; 32]);

    /// Every fixed field at its widest JSON form — 32-byte ids of 0xFF bytes (`[255,…]`, 129
    /// characters), integers at their maximum — under a full Lamport envelope.
    fn widest(payload: Tx) -> SignedTx {
        SignedTx {
            sender: ID,
            nonce: u64::MAX,
            payload,
            next_auth: ID,
            lamport_pk: vec![0xFF; hk_crypto::lamport::PK_LEN],
            sig: vec![0xFF; hk_crypto::lamport::SIG_LEN],
        }
    }

    fn json_len(t: &SignedTx) -> usize {
        serde_json::to_vec(t).unwrap().len()
    }

    /// `b` is `a` with one variable-length field longer: the estimate grows, by at least as much
    /// as the JSON does.
    fn grows(a: &SignedTx, b: &SignedTx) {
        assert!(est_json_size(b) > est_json_size(a));
        assert!(est_json_size(b) - est_json_size(a) >= json_len(b) - json_len(a));
    }

    /// v0.19.12: the estimate bounds the real JSON from above for every variant at its
    /// widest (control bytes in the symbol included), grows with every variable-length field —
    /// symbol, destination, proofs, stealth ciphertexts, key and signature — by at least the
    /// JSON's growth, and a push of estimates under the bound is a body under the estimate.
    /// KILL: drop any field from `est_json_size` (its `grows` fails), or count the symbol at
    /// one character per byte (the control-byte symbol's JSON passes the estimate).
    #[test]
    fn est_json_size_bounds_every_variant_and_grows_with_every_field() {
        let max = u128::MAX;
        let policy = AssetPolicy { mintable: false, freezable: false, pausable: false, pool_eligible: false };
        let variants = vec![
            Tx::Transfer { to: ID, asset: ID, amount: max },
            Tx::MandateCreate {
                id: ID,
                parent: Some(ID),
                holder: ID,
                asset: ID,
                rate_per_sec: max,
                buffer_max: max,
                per_tx_max: max,
                initial_buffer: max,
                expiry: u64::MAX,
                tier: u8::MAX,
            },
            Tx::MandateSpend { leaf: ID, to: ID, amount: max },
            Tx::MandateRevoke { target: ID },
            Tx::ChannelOpen {
                id: ID,
                mandate: ID,
                payee: ID,
                asset: ID,
                tip: ID,
                unit_price: max,
                max_steps: u32::MAX,
                expiry: u64::MAX,
            },
            Tx::ChannelSettle { id: ID, word: ID, step: u32::MAX },
            Tx::ChannelRefund { id: ID },
            Tx::MintToPool { asset: ID, value: max, commitment: ID, proof: vec![0xFF; 1000], stealth_ct: vec![0xFF; 300] },
            Tx::ShieldedSpend {
                anchor: ID,
                nullifier: ID,
                out_commitment: ID,
                out2_commitment: ID,
                fee: max,
                credit: Some(ID),
                mandate: Some(ID),
                proof: vec![0xFF; 1000],
                stealth_ct: vec![0xFF; 300],
                stealth_ct2: vec![0xFF; 300],
            },
            Tx::AccountCreate { id: ID, auth_commit: ID, asset: ID, amount: max },
            Tx::AssetRegister { asset: ID, symbol: "\u{1}".repeat(16), decimals: u8::MAX, policy },
            Tx::AssetMint { asset: ID, to: ID, amount: max },
            Tx::AssetBurn { asset: ID, amount: max, destination: vec![0xFF; 64] },
            Tx::AssetFreeze { asset: ID, account: ID, frozen: false },
            Tx::AssetPause { asset: ID, paused: false },
        ];
        for (i, payload) in variants.into_iter().enumerate() {
            let t = widest(payload);
            assert!(
                est_json_size(&t) >= json_len(&t),
                "variant {i}: estimate {} < JSON {}",
                est_json_size(&t),
                json_len(&t)
            );
        }
        // every variable-length field grows the estimate at least as much as the JSON
        let sym = |s: &str| widest(Tx::AssetRegister { asset: ID, symbol: s.to_string(), decimals: 0, policy });
        grows(&sym(""), &sym("\u{1}".repeat(1000).as_str()));
        grows(&sym("A"), &sym("A".repeat(1000).as_str()));
        let burn = |n: usize| widest(Tx::AssetBurn { asset: ID, amount: 1, destination: vec![0xAB; n] });
        grows(&burn(0), &burn(1000));
        let mint = |proof: usize, ct: usize| {
            widest(Tx::MintToPool { asset: ID, value: 1, commitment: ID, proof: vec![1; proof], stealth_ct: vec![2; ct] })
        };
        grows(&mint(0, 0), &mint(100_000, 0));
        grows(&mint(0, 0), &mint(0, 4096));
        let spend = |proof: usize, ct: usize, ct2: usize| {
            widest(Tx::ShieldedSpend {
                anchor: ID,
                nullifier: ID,
                out_commitment: ID,
                out2_commitment: ID,
                fee: 1,
                credit: None,
                mandate: None,
                proof: vec![1; proof],
                stealth_ct: vec![2; ct],
                stealth_ct2: vec![3; ct2],
            })
        };
        grows(&spend(0, 0, 0), &spend(100_000, 0, 0));
        grows(&spend(0, 0, 0), &spend(0, 4096, 0));
        grows(&spend(0, 0, 0), &spend(0, 0, 4096));
        let mut bare = widest(Tx::ChannelRefund { id: ID });
        bare.lamport_pk.clear();
        bare.sig.clear();
        grows(&bare, &widest(Tx::ChannelRefund { id: ID }));
        // a full push of the widest transfers (u128::MAX amounts): under the push bound, and the
        // body the worker sends — the wrapper and the commas included — under the summed
        // estimate, the amount written as the number it is
        let batch: Vec<SignedTx> =
            (0..GOSSIP_BATCH_MAX_TXS).map(|_| widest(Tx::Transfer { to: ID, asset: ID, amount: max })).collect();
        let est: usize = batch.iter().map(est_json_size).sum();
        assert!(est <= GOSSIP_BATCH_MAX_EST, "{est}");
        let body = gossip_body(&batch).expect("a batch with u128::MAX amounts serializes");
        assert!(body.len() <= est, "{} > {est}", body.len());
        assert!(body.starts_with("{\"method\":\"hk_gossipTxs\",\"params\":{\"txs\":["), "{}", &body[..64]);
        assert!(body.contains(&format!("\"amount\":{max}")));
        let back: serde_json::Value = serde_json::from_str(&body).expect("the body is JSON");
        assert_eq!(back["params"]["txs"].as_array().map(|a| a.len()), Some(GOSSIP_BATCH_MAX_TXS));
    }

    /// The worker's loop over a list instead of a channel and a clock: open a batch (the carried
    /// tx, or the next arrival), offer arrivals while the batch takes more, close it — the calls
    /// `spawn` makes, in its order. Returns the batches.
    fn cut(arrivals: Vec<SignedTx>) -> Vec<Vec<SignedTx>> {
        let mut cutter = BatchCutter::default();
        let mut arrivals = arrivals.into_iter();
        let mut out = Vec::new();
        loop {
            let mut more = if cutter.is_open() {
                cutter.has_room()
            } else {
                match arrivals.next() {
                    Some(t) => cutter.offer(t),
                    None => return out,
                }
            };
            while more {
                match arrivals.next() {
                    Some(t) => more = cutter.offer(t),
                    None => break,
                }
            }
            out.push(cutter.close());
        }
    }

    /// A transfer under a full envelope (estimate 53,248), numbered by its nonce.
    fn small(n: u64) -> SignedTx {
        let mut t = widest(Tx::Transfer { to: ID, asset: ID, amount: 1 });
        t.nonce = n;
        t
    }

    /// A shield whose proof length sets its estimate, numbered by its nonce.
    fn shield(n: u64, proof: usize) -> SignedTx {
        let mut t = widest(Tx::MintToPool { asset: ID, value: 1, commitment: ID, proof: vec![7; proof], stealth_ct: vec![] });
        t.nonce = n;
        t
    }

    fn nonces(batches: &[Vec<SignedTx>]) -> Vec<Vec<u64>> {
        batches.iter().map(|b| b.iter().map(|t| t.nonce).collect()).collect()
    }

    /// v0.19.12: a push batch closes BEFORE the tx that would take its estimate past
    /// `GOSSIP_BATCH_MAX_EST`; that tx opens the next batch; every tx is sent once, in arrival
    /// order; a batch also closes at `GOSSIP_BATCH_MAX_TXS`; a tx estimated above the bound on its
    /// own goes alone. KILL: push the tx before checking the bound (the first batch passes the
    /// bound), drop the carried tx (it is missing from every batch), or keep it in both batches
    /// (it is sent twice).
    #[test]
    fn a_push_batch_closes_before_the_tx_that_would_pass_the_bound() {
        let e_small = est_json_size(&small(0));
        assert_eq!(e_small, 53_248);
        // ten smalls, then a shield that does not fit beside them, then ten more smalls
        let big = shield(10, 1_500_000);
        let e_big = est_json_size(&big);
        assert!(10 * e_small + e_big > GOSSIP_BATCH_MAX_EST && e_big <= GOSSIP_BATCH_MAX_EST);
        let fit_after_big = (GOSSIP_BATCH_MAX_EST - e_big) / e_small;
        assert_eq!(fit_after_big, 8);
        let mut arrivals: Vec<SignedTx> = (0..10).map(small).collect();
        arrivals.push(big);
        arrivals.extend((11..21).map(small));
        let batches = cut(arrivals.clone());
        let got = nonces(&batches);
        assert_eq!(got[0], (0..10).collect::<Vec<u64>>(), "closed before the shield");
        assert_eq!(got[1], std::iter::once(10).chain(11..19).collect::<Vec<u64>>(), "the shield opens the next batch");
        assert_eq!(got[2], vec![19, 20]);
        // nothing lost, nothing sent twice, the order kept
        assert_eq!(got.concat(), arrivals.iter().map(|t| t.nonce).collect::<Vec<_>>());
        // every batch of more than one tx stays within the bound
        for b in &batches {
            let est: usize = b.iter().map(est_json_size).sum();
            assert!(b.len() == 1 || est <= GOSSIP_BATCH_MAX_EST, "{} txs, {est}", b.len());
        }
        // the count cap: 64 smalls fill a batch (within the bound), the 65th opens the next
        assert!(GOSSIP_BATCH_MAX_TXS * e_small <= GOSSIP_BATCH_MAX_EST);
        let many: Vec<SignedTx> = (0..GOSSIP_BATCH_MAX_TXS as u64 + 1).map(small).collect();
        assert_eq!(cut(many).iter().map(|b| b.len()).collect::<Vec<_>>(), vec![GOSSIP_BATCH_MAX_TXS, 1]);
        // a tx estimated above the bound on its own goes alone, between its neighbours
        let huge = shield(1, 1_800_000);
        assert!(est_json_size(&huge) > GOSSIP_BATCH_MAX_EST);
        assert_eq!(nonces(&cut(vec![small(0), huge, small(2)])), vec![vec![0], vec![1], vec![2]]);
    }

    /// v0.19.12: the gossip queue is bounded in bytes — an admission past the bound
    /// is not queued (it stays in the node's pool), the bytes come back as the worker takes txs,
    /// and a send to a stopped worker gives its reservation back. KILL: drop the reservation
    /// (the third tx queues) or a release (the queue stays full).
    #[test]
    fn the_gossip_queue_is_bounded_in_bytes() {
        let t = small(0);
        let size = crate::mempool::tx_encoded_len(&t);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let h = GossipHandle { tx, queued: QueuedBytes::default(), max: 2 * size };
        for _ in 0..3 {
            h.enqueue(t.clone());
        }
        // two fit; the third was not queued
        assert_eq!(h.queued.get(), 2 * size);
        let (_, took) = rx.try_recv().expect("the first is queued");
        assert_eq!(took, size);
        let (_, took2) = rx.try_recv().expect("the second is queued");
        assert!(rx.try_recv().is_err(), "the third is not");
        // the worker took one and gives its bytes back: room for one more
        h.queued.release(took);
        h.enqueue(t.clone());
        assert_eq!(h.queued.get(), 2 * size);
        let (_, took3) = rx.try_recv().expect("queued once there was room");
        h.queued.release(took2);
        h.queued.release(took3);
        assert_eq!(h.queued.get(), 0);
        // a stopped worker: the send fails and the reservation comes back
        drop(rx);
        h.enqueue(t);
        assert_eq!(h.queued.get(), 0);
    }

    /// The status of an answer is read from its first line, once that line is whole.
    #[test]
    fn the_status_of_an_answer_is_read_from_its_first_line() {
        assert_eq!(http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"), Some(200));
        assert_eq!(http_status(b"HTTP/1.1 403 ERR\r\n"), Some(403));
        assert_eq!(http_status(b"HTTP/1.0 503 ERR\n"), Some(503));
        assert_eq!(http_status(b"HTTP/1.1 400\r\n"), Some(400));
        // the line is not whole yet
        assert_eq!(http_status(b""), None);
        assert_eq!(http_status(b"HTTP/1.1 20"), None);
        assert_eq!(http_status(b"HTTP/1.1 200 OK"), None);
        // not a status line
        assert_eq!(http_status(b"\r\n"), None);
        assert_eq!(http_status(b"200 OK\r\n"), None);
        assert_eq!(http_status(b"HTTP/1.1 OK 200\r\n"), None);
        assert_eq!(http_status(b"HTTP/1.1 2000 OK\r\n"), None);
        assert_eq!(http_status(b"HTTP/1.1 +20 OK\r\n"), None);
        assert_eq!(http_status(&[0xFF, 0xFE, b'\n']), None);
        // 200 alone is a served call
        assert_eq!(push_answer(Some(200)), PushAnswer::Served);
        for status in [201u16, 204, 301, 400, 403, 408, 413, 500, 503] {
            assert_eq!(push_answer(Some(status)), PushAnswer::Refused(status));
        }
        assert_eq!(push_answer(None), PushAnswer::Unknown);
    }

    /// The method a push names is read from both bodies this node pushes, and the sender's
    /// text for a 403 names the method, the peer's config key and the hand-carry.
    #[test]
    fn a_refused_push_is_said_with_its_method_and_what_to_do() {
        let gossip = gossip_body(&[small(0)]).expect("a body");
        assert_eq!(pushed_method(&gossip), "hk_gossipTxs");
        // the rotation tick's body: a `serde_json::json!` object, written with sorted keys
        let rotation = serde_json::json!({"method": "hk_submitRotation", "params": {"cert": {"epoch": 7}}}).to_string();
        assert_eq!(pushed_method(&rotation), "hk_submitRotation");
        assert_eq!(pushed_method("{}"), "an operator method");
        assert_eq!(pushed_method("{\"method\":\"\"}"), "an operator method");

        let text = refused_push_text("hk_submitRotation", 403);
        assert!(text.starts_with("hk_submitRotation: the peer refused this push"), "{text}");
        assert!(text.contains("hk_rpc.operator_allow"), "{text}");
        assert!(text.contains("handed to a healthy seat on its own machine"), "{text}");
        // another status says what happened, and does not send the operator to the peer's list
        let other = refused_push_text("hk_gossipTxs", 503);
        assert_eq!(other, "hk_gossipTxs: the peer did not serve this push (HTTP 503); the next push is a new attempt");
        assert!(!other.contains("operator_allow"), "{other}");
        // a status alone names no cause: the text gives none
        for status in [400u16, 404, 408, 413, 500, 503] {
            let text = refused_push_text("hk_submitRotation", status);
            assert!(text.contains(&format!("(HTTP {status})")), "{text}");
            assert!(!text.contains("busy") && !text.contains("did not take the request"), "{text}");
        }
    }

    /// A peer TOOK what a push carried only when it answered HTTP 200 with `accepted` true:
    /// queued by this push, or already queued. An answer of HTTP 200 with `accepted` false is
    /// a refusal and carries the peer's own reason; an answer that does not say `accepted`,
    /// another status, and no answer at all are each not a peer that took it.
    /// Caught mutant: count every HTTP 200 as taken; count an answer that was not read as
    /// taken; drop the peer's reason from the text.
    #[test]
    fn a_peer_took_a_push_only_when_it_answered_200_with_accepted_true() {
        const M: &str = "hk_submitRotation";
        // taken: queued by this push, and already queued
        assert_eq!(taken_verdict(M, PushAnswer::Served, br#"{"result":{"accepted":true,"epoch":7,"queued":true,"note":"x"}}"#), Ok(()));
        assert_eq!(taken_verdict(M, PushAnswer::Served, br#"{"result":{"accepted":true,"epoch":7,"queued":false}}"#), Ok(()));

        // HTTP 200 and not taken: the peer's own reason is kept
        let stale = taken_verdict(
            M,
            PushAnswer::Served,
            br#"{"result":{"accepted":false,"reason":"rotation cert: stale (cert epoch 7, current 7)"}}"#,
        )
        .expect_err("accepted false is not a peer that took it");
        assert_eq!(stale, "hk_submitRotation: the peer answered and did not take it: rotation cert: stale (cert epoch 7, current 7)");
        let no_reason = taken_verdict(M, PushAnswer::Served, br#"{"result":{"accepted":false}}"#).expect_err("not taken");
        assert!(no_reason.ends_with("did not take it: it gave no reason"), "{no_reason}");
        // an answer that does not say `accepted`, in every shape
        for body in [&b""[..], b"{}", br#"{"result":{}}"#, br#"{"result":{"accepted":"true"}}"#, br#"{"result":{"accepted":1}}"#, b"not json", br#"{"accepted":true}"#] {
            let said = taken_verdict(M, PushAnswer::Served, body).expect_err("no accepted true, not taken");
            assert!(said.contains("does not say that it took it"), "{said}");
        }

        // another status: the gate's text for 403; the status and the peer's error text otherwise
        let gate = taken_verdict(M, PushAnswer::Refused(403), br#"{"error":"hk_submitRotation is an operator method"}"#)
            .expect_err("a refused push");
        assert_eq!(gate, refused_push_text(M, 403));
        let busy = taken_verdict(M, PushAnswer::Refused(400), br#"{"error":"busy: 2 root-signature verifications already in flight"}"#)
            .expect_err("a push that was not served");
        assert_eq!(
            busy,
            "hk_submitRotation: the peer did not serve this push (HTTP 400); the next push is a new attempt. The peer's answer: busy: 2 root-signature verifications already in flight"
        );
        assert_eq!(taken_verdict(M, PushAnswer::Refused(503), b""), Err(refused_push_text(M, 503)));
        // a status that is not 200 is never a peer that took it, whatever its body says
        assert!(taken_verdict(M, PushAnswer::Refused(500), br#"{"result":{"accepted":true}}"#).is_err());

        // no answer: not known, so not counted
        let unknown = taken_verdict(M, PushAnswer::Unknown, b"").expect_err("an answer that was not read");
        assert!(unknown.starts_with("hk_submitRotation: no answer was read from the peer"), "{unknown}");
        assert!(taken_verdict(M, PushAnswer::Unknown, br#"{"result":{"accepted":true}}"#).is_err());

        // a peer's words are made fit for one line, and bounded
        let odd = taken_verdict(M, PushAnswer::Served, "{\"result\":{\"accepted\":false,\"reason\":\"line one\\nline two \\u001b[31m\"}}".as_bytes())
            .expect_err("not taken");
        assert!(odd.ends_with("line one?line two ?[31m"), "{odd}");
        let long = format!("{{\"result\":{{\"accepted\":false,\"reason\":\"{}\"}}}}", "a".repeat(5_000));
        let said = taken_verdict(M, PushAnswer::Served, long.as_bytes()).expect_err("not taken");
        assert!(said.ends_with(&"a".repeat(ANSWER_TEXT_MAX)) && !said.ends_with(&"a".repeat(ANSWER_TEXT_MAX + 1)), "{}", said.len());
    }

    /// The body of an answer is read from behind its head, as long as the head names it; an
    /// answer is whole when the named length is there.
    #[test]
    fn the_body_of_an_answer_is_what_follows_its_head_up_to_the_named_length() {
        let whole = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        assert!(answer_is_whole(whole));
        assert_eq!(answer_body(whole), b"{}");
        // the length is read whatever the case of its name, and bytes past it are not the body
        let more = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}trailing";
        assert!(answer_is_whole(more));
        assert_eq!(answer_body(more), b"{}");
        let upper = b"HTTP/1.1 200 OK\r\nCONTENT-LENGTH:2\r\n\r\n{";
        assert!(!answer_is_whole(upper), "one byte of two");
        assert_eq!(answer_body(upper), b"{");
        // no length named: the body is all that came, and only the peer's close ends it
        let open = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"result\":{}}";
        assert!(!answer_is_whole(open));
        assert_eq!(answer_body(open), b"{\"result\":{}}");
        // the head is not whole: no body yet
        for partial in [&b""[..], b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"] {
            assert!(!answer_is_whole(partial));
            assert_eq!(answer_body(partial), b"");
        }
        // an empty body that the head names is whole at the end of the head
        assert!(answer_is_whole(b"HTTP/1.1 503 ERR\r\nContent-Length: 0\r\n\r\n"));
    }

    /// One answer of a peer: a listener on a loopback port takes one connection, reads the
    /// whole request (the head, then the body its content-length names) and writes `answer`.
    /// Returns the request it read.
    async fn answer_once(listener: tokio::net::TcpListener, answer: &'static str) -> Vec<u8> {
        let (mut sock, _) = listener.accept().await.expect("the push connects");
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).await.expect("the request is read");
            if n == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..n]);
            if let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..head_end]).to_lowercase();
                let body_len: usize = head
                    .split("\r\n")
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if request.len() >= head_end + 4 + body_len {
                    break;
                }
            }
        }
        sock.write_all(answer.as_bytes()).await.expect("the answer is written");
        let _ = sock.shutdown().await;
        request
    }

    /// What `post_checked` and `post` say of a push to a peer that answers `answer`, and the
    /// request the peer read.
    fn pushed_to_a_peer_that_answers(answer: &'static str, body: &'static str) -> (PushAnswer, Result<(), String>, Vec<u8>) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let base = format!("http://{}", listener.local_addr().expect("the port"));
            let peer = tokio::spawn(answer_once(listener, answer));
            let checked = post_checked(&base, body).await.expect("the push reaches the peer");
            let request = peer.await.expect("the peer answered");

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let base = format!("http://{}/", listener.local_addr().expect("the port"));
            let peer = tokio::spawn(answer_once(listener, answer));
            let plain = post(&base, body).await.map_err(|e| e.to_string());
            peer.await.expect("the peer answered");
            (checked, plain, request)
        })
    }

    /// An answer of this node's RPC as a peer writes it: the status line, the length of the
    /// body, and the body.
    fn answer_of(status: u16, json: &str) -> &'static str {
        let reason = if status == 200 { "OK" } else { "ERR" };
        Box::leak(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            )
            .into_boxed_str(),
        )
    }

    /// A peer that answers 403 is a refused push for both forms of the posting function, a
    /// peer that answers 200 a served call; any other status is a push that was not served,
    /// and a peer that closes without an answer is unknown. The form that asks whether the
    /// peer took the push passes only an answer of 200 that says `accepted` true: an answer
    /// of 200 with `accepted` false carries the peer's reason, and an answer that was not
    /// read is not a peer that took it. That form reads an answer whole, also one that is
    /// longer than one read takes.
    /// Caught mutant: answer `Served` (or `Ok`) whatever the status line says; pass every
    /// answer of 200, or an answer that was not read, as a peer that took the push; read the
    /// answer of that form up to its status line only (a longer answer is then cut).
    #[test]
    fn a_403_answer_is_a_refused_push_and_a_200_answer_a_served_call() {
        const BODY: &str = "{\"method\":\"hk_submitRotation\",\"params\":{\"cert\":{}}}";

        // 200 and taken: the answer of a peer that queued the certificate
        let (checked, plain, _) = pushed_to_a_peer_that_answers(
            answer_of(200, "{\"result\":{\"accepted\":true,\"epoch\":7,\"queued\":true,\"note\":\"cert rides this node's next proposal\"}}"),
            BODY,
        );
        assert_eq!(checked, PushAnswer::Served);
        assert_eq!(plain, Ok(()));
        // 200 and not taken: a served call, and the peer's reason for the caller that asks
        let (checked, plain, _) = pushed_to_a_peer_that_answers(
            answer_of(200, "{\"result\":{\"accepted\":false,\"reason\":\"rotation cert: no validator with that root identity\"}}"),
            BODY,
        );
        assert_eq!(checked, PushAnswer::Served);
        assert_eq!(
            plain,
            Err("hk_submitRotation: the peer answered and did not take it: rotation cert: no validator with that root identity".to_string())
        );
        // the same answer without a length in its head, read until the peer closes
        let (checked, plain, _) = pushed_to_a_peer_that_answers(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"result\":{\"accepted\":true,\"epoch\":7,\"queued\":false}}",
            BODY,
        );
        assert_eq!((checked, plain), (PushAnswer::Served, Ok(())));
        // an answer longer than one read of the push takes: the form that asks whether the
        // peer took the push reads it whole
        let long = answer_of(
            200,
            &format!("{{\"result\":{{\"accepted\":true,\"epoch\":7,\"queued\":true,\"note\":\"{}\"}}}}", "n".repeat(3000)),
        );
        assert!(long.len() > 2 * PUSH_ANSWER_HEAD_MAX && long.len() < PUSH_ANSWER_MAX);
        let (checked, plain, _) = pushed_to_a_peer_that_answers(long, BODY);
        assert_eq!((checked, plain), (PushAnswer::Served, Ok(())));
        // a 400 with the peer's own words
        let (checked, plain, _) = pushed_to_a_peer_that_answers(answer_of(400, "{\"error\":\"busy: retry in a moment\"}"), BODY);
        assert_eq!(checked, PushAnswer::Refused(400));
        let said = plain.expect_err("a push the peer did not serve");
        assert!(said.contains("(HTTP 400)") && said.ends_with("The peer's answer: busy: retry in a moment"), "{said}");

        let (checked, plain, request) = pushed_to_a_peer_that_answers(
            "HTTP/1.1 403 ERR\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"error\":\"\"}",
            BODY,
        );
        assert_eq!(checked, PushAnswer::Refused(403));
        let said = plain.expect_err("a refused push is not a push that went through");
        assert!(said.starts_with("hk_submitRotation: the peer refused this push"), "{said}");
        assert!(said.contains("hk_rpc.operator_allow"), "{said}");
        // the request is the one the peer's RPC reads: a POST with the body, and no header
        // that marks it as a browser's or a proxy's
        let request = String::from_utf8(request).expect("the request is text");
        assert!(request.starts_with("POST / HTTP/1.1\r\n"), "{request}");
        assert!(request.ends_with(BODY), "{request}");
        let head = request.to_lowercase();
        for marker in [
            "origin:", "x-forwarded-for:", "x-real-ip:", "forwarded:", "via:", "x-forwarded-host:", "x-forwarded-proto:",
            "cf-connecting-ip:", "true-client-ip:", "x-client-ip:",
        ] {
            assert!(!head.contains(marker), "{marker} in {request}");
        }

        // a 200 whose answer does not say that the peer took the push
        let (checked, plain, _) = pushed_to_a_peer_that_answers(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"result\":{}}",
            BODY,
        );
        assert_eq!(checked, PushAnswer::Served);
        let said = plain.expect_err("an answer that does not say accepted is not a peer that took the push");
        assert!(said.contains("does not say that it took it"), "{said}");

        let (checked, plain, _) = pushed_to_a_peer_that_answers(
            "HTTP/1.1 503 ERR\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            BODY,
        );
        assert_eq!(checked, PushAnswer::Refused(503));
        let said = plain.expect_err("a push the peer did not serve is not a push that went through");
        assert!(said.contains("HTTP 503") && !said.contains("operator_allow"), "{said}");
        assert!(!said.contains("busy"), "a status alone names no cause: {said}");

        let (checked, plain, _) = pushed_to_a_peer_that_answers("", BODY);
        assert_eq!(checked, PushAnswer::Unknown);
        let said = plain.expect_err("an answer that was not read is not a peer that took the push");
        assert!(said.starts_with("hk_submitRotation: no answer was read from the peer"), "{said}");
    }

    /// A push has one deadline for its connect, its write and its read. A peer that accepts
    /// the connection and takes no byte ends the push at the deadline with an error, and a
    /// peer that takes the request and gives no answer ends it there as an answer that was
    /// not read; the pusher is free again either way. The deadline of a node's pushes is
    /// five seconds, with at most two of them for the connect.
    /// Caught mutant: write the request without a bound (the push to the peer that takes
    /// nothing does not end); read the answer without a bound (the push to the peer that
    /// says nothing does not end).
    #[test]
    fn a_push_ends_at_its_one_deadline_whatever_the_peer_does() {
        assert_eq!((PUSH_DEADLINE, PUSH_CONNECT_WAIT), (Duration::from_secs(5), Duration::from_secs(2)));
        /// Longer than a push of this test takes on a loaded machine: the bound of a test
        /// that fails.
        const A_LONG_WAIT: Duration = Duration::from_secs(60);
        let within = Duration::from_millis(400);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        rt.block_on(async {
            // a peer that accepts and takes nothing: the request is larger than the socket
            // buffers of both ends hold, so its write cannot end
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let base = format!("http://{}", listener.local_addr().expect("the port"));
            let (release, held) = tokio::sync::oneshot::channel::<()>();
            let deaf = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.expect("the push connects");
                let _ = held.await;
                drop(sock);
            });
            let large = format!("{{\"method\":\"hk_gossipTxs\",\"params\":{{\"txs\":[\"{}\"]}}}}", "0".repeat(64 * 1024 * 1024));
            let started = Instant::now();
            let pushed = tokio::time::timeout(A_LONG_WAIT, push_within(&base, &large, within, false))
                .await
                .expect("a push to a peer that takes nothing ends at its deadline");
            let said = pushed.map(|pushed| pushed.answer).expect_err("the request was not taken").to_string();
            assert!(said.starts_with("the peer did not take the request within 400 ms"), "{said}");
            assert!(started.elapsed() >= within, "not before the deadline: {:?}", started.elapsed());
            let _ = release.send(());
            deaf.await.expect("the peer ends");

            // a peer that takes the request and gives no answer: the read ends at the same
            // deadline, counted from the start of the push
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let base = format!("http://{}", listener.local_addr().expect("the port"));
            let (release, held) = tokio::sync::oneshot::channel::<()>();
            let mute = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.expect("the push connects");
                let mut chunk = [0u8; 4096];
                // the whole small request arrives in the first read or the reads after it;
                // the peer then keeps the connection open and says nothing
                let _ = sock.read(&mut chunk).await;
                let _ = held.await;
                drop(sock);
            });
            let started = Instant::now();
            let pushed = tokio::time::timeout(A_LONG_WAIT, push_within(&base, "{\"method\":\"hk_submitRotation\"}", within, true))
                .await
                .expect("a push to a peer that gives no answer ends at its deadline")
                .expect("the request reached the peer");
            assert_eq!(pushed.answer, PushAnswer::Unknown);
            assert!(pushed.bytes.is_empty());
            let took = started.elapsed();
            assert!(took >= within, "not before the deadline: {took:?}");
            assert!(took < A_LONG_WAIT, "{took:?}");
            let _ = release.send(());
            mute.await.expect("the peer ends");
        });
    }

    /// The worker runs on the runtime it is handed, whichever runtime the caller runs on, and
    /// pushes from there: spawned from inside one runtime with the handle of another, its task
    /// is the other's, and a tx enqueued afterwards reaches the peer while the caller's
    /// runtime is not driven at all.
    /// Caught mutant: spawn the worker on the runtime of the caller (`tokio::spawn`).
    #[test]
    fn the_gossip_worker_runs_and_pushes_on_the_runtime_it_is_handed() {
        use std::io::{Read as _, Write as _};

        let callers = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let workers =
            tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().expect("a runtime");

        // A peer on a loopback port: it takes one push (the head, then the body its
        // content-length names), answers 200 and hands the request to the test.
        let peer = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let base = format!("http://{}", peer.local_addr().expect("the port"));
        let (request_seen, requests) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = peer.accept() else { return };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&chunk[..n]),
                }
                if let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..head_end]).to_lowercase();
                    let body_len: usize = head
                        .split("\r\n")
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if request.len() >= head_end + 4 + body_len {
                        break;
                    }
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = request_seen.send(request);
        });

        // As node.rs calls it: from inside the runtime the caller runs on, with the handle of
        // the runtime the worker is to run on.
        let handle = callers.block_on(async { spawn(workers.handle(), vec![base]) });
        assert_eq!(workers.metrics().num_alive_tasks(), 1, "the worker is a task of the runtime it was handed");
        assert_eq!(callers.metrics().num_alive_tasks(), 0, "and no task of the runtime it was spawned from");

        // The caller's runtime is not driven from here on: the push is the other runtime's work.
        let t = small(7);
        handle.enqueue(t.clone());
        let request = requests.recv_timeout(Duration::from_secs(60)).expect("the tx is pushed to the peer");
        let request = String::from_utf8(request).expect("the push is text");
        assert!(request.starts_with("POST / HTTP/1.1\r\n"), "{}", &request[..request.len().min(64)]);
        let body = gossip_body(&[t]).expect("a body");
        assert!(request.ends_with(&body), "the push carries the tx that was enqueued");
    }
}
