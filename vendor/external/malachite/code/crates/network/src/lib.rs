use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use futures::StreamExt;
use libp2p::metrics::{Metrics, Recorder};
use libp2p::request_response::{InboundRequestId, OutboundRequestId};
use libp2p::swarm::{self, SwarmEvent};
use libp2p::{gossipsub, identify, quic, SwarmBuilder};
use libp2p_broadcast as broadcast;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, error_span, info, trace, warn, Instrument};

use malachitebft_discovery::{self as discovery};
use malachitebft_metrics::SharedRegistry;
use malachitebft_sync::{self as sync};

pub use malachitebft_peer::PeerId;

pub use bytes::Bytes;
pub use libp2p::gossipsub::MessageId;
pub use libp2p::identity::Keypair;
pub use libp2p::Multiaddr;

pub mod behaviour;
pub mod handle;
pub mod hk_limits;
pub mod hk_log;
pub mod pubsub;

mod channel;
pub use channel::{Channel, ChannelNames};

pub use hk_limits::{
    hk_limits_counters, hk_limits_enforcing, hk_p2p_limits, hk_set_p2p_limits, HkLimitsCounters,
    HkP2pLimits, PeerClass,
};

pub use hk_gate::{HkKind, HkLoopView, HkNumbers, HkPeerCounts, HkSwitches, HkSyncBudget};

use behaviour::{Behaviour, NetworkEvent};
use handle::Handle;

const METRICS_PREFIX: &str = "malachitebft_network";
const DISCOVERY_METRICS_PREFIX: &str = "malachitebft_discovery";

// ---------------------------------------------------------------------------
// HK genesis-gate (HashKinetics fork)
//
// A node's genesis digest IS its network identity: two nodes on different
// genesis files are DIFFERENT chains and must never peer. This stops an
// "independent island" (someone running `--fresh` with their own genesis) from
// attaching to the canonical network, and it forces a real joiner to sync OUR
// genesis from block 1. hk-node sets `HK_GENESIS_DIGEST` once at startup from
// SHA-256(genesis.json) (== the published fingerprint) BEFORE the engine spawns;
// we advertise it in identify's `agent_version`, and the identify handler
// disconnects any consensus-protocol peer that advertises a MISMATCHED digest.
//
// Until v0.19.10 a peer that advertised NO HK genesis tag (a pre-gate build, or
// a foreign libp2p node) was GRACED — never disconnected — so the first rolling
// upgrade onto the gate could not partition the live set. Since v0.19.10 the gate
// FAILS CLOSED: every live seat has carried the tag since v0.19.1, and an untagged
// stranger was otherwise admitted to the consensus mesh; a peer on another identify
// protocol version is dropped too (it escaped the gate and the inbound cap before).
// So since v0.19.10 the identify `protocol_version` and the `hashkinetics/1/genesis/`
// tag prefix are compatibility keys: a future release that changes either must roll
// through a graced transition again. `protocol_version` itself is still left
// unchanged by every hk-node release, so a rolling upgrade across node versions
// never partitions the running network.
// ---------------------------------------------------------------------------

/// Our genesis digest, set once by hk-node before `spawn`. `None` until set
/// (gate inert — fail open, never disconnect).
pub static HK_GENESIS_DIGEST: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

/// hk-node calls this once at boot with SHA-256(genesis.json).
pub fn hk_set_genesis_digest(digest: [u8; 32]) {
    let _ = HK_GENESIS_DIGEST.set(digest);
}

pub(crate) fn hk_our_genesis_digest() -> Option<[u8; 32]> {
    HK_GENESIS_DIGEST.get().copied()
}

fn hk_hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

// ---------------------------------------------------------------------------
// HK peer table + version tag (HashKinetics fork, N1 / hk-node v0.15.2)
//
// The swarm loop already learns everything an operator wants to see about the
// network — who is connected, in which direction, from where, on which genesis
// and (since v0.15.2) on which node version. This block keeps a copy of that in
// a process-wide table hk-node's RPC reads (`hk_getPeers`), the same pattern as
// the genesis digest above: hk-node sets `HK_NODE_VERSION` once before `spawn`,
// the tag rides identify's `agent_version` as `…/genesis/<64 hex>/hk-node/<ver>`.
//
// Compatibility: ≤ v0.15.1 parsers require the hex part to be EXACTLY 64 chars,
// so they read the new tag as "no HK tag" and GRACE the peer (fail open — the
// gate is defense in depth, never consensus). ≥ v0.15.2 parses both forms, so
// once the fleet has rolled every seat gates every peer again. Nothing here
// touches consensus, the wire format, or the state commitment.
// ---------------------------------------------------------------------------

/// This node's version string (e.g. `v0.15.2`), set once by hk-node before `spawn`.
pub static HK_NODE_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// hk-node calls this once at boot with its `NODE_VERSION`.
pub fn hk_set_node_version(version: &str) {
    let _ = HK_NODE_VERSION.set(version.to_string());
}

/// The libp2p identify `agent_version` we advertise — carries our genesis digest
/// so peers can gate us, and (v0.15.2) our node version so peers can see it.
/// Untagged (`"hashkinetics/1"`) until the digest is set.
pub(crate) fn hk_agent_version() -> String {
    match (hk_our_genesis_digest(), HK_NODE_VERSION.get()) {
        (Some(d), Some(v)) => format!("hashkinetics/1/genesis/{}/hk-node/{}", hk_hex32(&d), v),
        (Some(d), None) => format!("hashkinetics/1/genesis/{}", hk_hex32(&d)),
        (None, _) => "hashkinetics/1".to_string(),
    }
}

/// Extract a peer's advertised genesis digest from its identify `agent_version`.
/// `None` = the peer advertised no HK genesis tag (legacy/foreign) → do NOT gate.
/// Accepts both `…/genesis/<64 hex>` (≤ v0.15.1) and `…/genesis/<64 hex>/hk-node/<ver>`.
pub fn hk_peer_genesis_digest(agent_version: &str) -> Option<[u8; 32]> {
    let rest = agent_version.strip_prefix("hashkinetics/1/genesis/")?;
    let hexpart = rest.get(..64)?;
    match rest.get(64..) {
        Some("") => {}
        Some(tail) if tail.starts_with('/') => {}
        _ => return None,
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(hexpart.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Extract a peer's advertised node version (`v0.15.2`) from its `agent_version`.
/// `None` = a ≤ v0.15.1 node (genesis tag only), or no HK tag at all.
pub fn hk_peer_node_version(agent_version: &str) -> Option<String> {
    let rest = agent_version.strip_prefix("hashkinetics/1/genesis/")?;
    let tail = rest.get(64..)?;
    let v = tail.strip_prefix("/hk-node/")?;
    if v.is_empty() || v.len() > 32 || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    Some(v.to_string())
}

/// One connected peer as this node's swarm sees it.
#[derive(Clone, Debug)]
pub struct HkPeer {
    /// libp2p peer id (base58).
    pub peer_id: String,
    /// `"inbound"` (they dialed us) or `"outbound"` (we dialed them).
    pub direction: &'static str,
    /// The connection's remote multiaddr: the address we dialed, or an inbound
    /// peer's send-back address (its real source address, not what it claims to listen on).
    pub remote_addr: String,
    /// identify received on the consensus protocol (until then the entry is a bare TCP peer).
    pub identified: bool,
    /// The peer's advertised genesis digest (`None` = untagged ≤ pre-gate build, or not yet identified).
    pub genesis: Option<[u8; 32]>,
    /// The peer's advertised node version (`None` = ≤ v0.15.1 or not yet identified).
    pub node_version: Option<String>,
    /// Unix seconds of the first live connection to this peer.
    pub connected_at: u64,
    /// Live connections to this peer (libp2p may hold more than one).
    pub connections: usize,
    /// v0.19.3: Unix seconds of the LATEST connection established to this peer, and how many
    /// connections were established beyond the first while the entry lived. A peer that
    /// restarts and dials in before its old connection is torn down keeps its entry (it never
    /// hits 0 connections), so `connected_at` alone hid the 2026-09-13 1XP restart; these two
    /// make it visible (`last_connection_at` recent + `reconnects` > 0).
    pub last_connection_at: u64,
    pub reconnects: u32,
    /// HK: whether the peer stands admitted: it identified on our genesis and was placed (it
    /// holds a place for public peers, or it is dialled or listed). Only an admitted peer
    /// exists for gossip and for sync while the gossip gate is on.
    pub admitted: bool,
    /// HK: the class of the peer as last read: dialled, listed or public. For the operator's
    /// view.
    pub class: PeerClass,
    /// HK: what was counted for this peer since its first live connection, by kind. Brought
    /// up to date once per second. For the operator's view.
    pub counts: HkPeerCounts,
}

static HK_PEERS: std::sync::OnceLock<std::sync::Mutex<HashMap<libp2p::PeerId, HkPeer>>> =
    std::sync::OnceLock::new();

/// Consensus-protocol peers refused by the genesis gate since boot (island chains).
pub static HK_ISLANDS_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// v0.19.10: peers disconnected because they advertised NO HK genesis tag, or an
/// identify protocol version other than ours, while our digest was set (the gate
/// fails closed now; until v0.19.10 both were let through).
pub static HK_UNTAGGED_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// v0.19.10: non-Sync frames refused from the broadcast (libp2p-scatter) carrier
/// while consensus runs over gossipsub (see `handle_broadcast_event`).
pub static HK_BROADCAST_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn hk_peer_table() -> &'static std::sync::Mutex<HashMap<libp2p::PeerId, HkPeer>> {
    HK_PEERS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn hk_unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Snapshot of the live peer table, oldest connection first. Read by `hk_getPeers`.
pub fn hk_peers() -> Vec<HkPeer> {
    let table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
    let mut peers: Vec<HkPeer> = table.values().cloned().collect();
    peers.sort_by(|a, b| a.connected_at.cmp(&b.connected_at).then_with(|| a.peer_id.cmp(&b.peer_id)));
    peers
}

/// Island chains refused since boot (see `HK_ISLANDS_REFUSED`).
pub fn hk_islands_refused() -> u64 {
    HK_ISLANDS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// v0.19.10: peers dropped for carrying no HK genesis tag or another identify
/// protocol version (the gate fails closed), since boot.
pub fn hk_untagged_refused() -> u64 {
    HK_UNTAGGED_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// v0.19.10: non-Sync frames refused from the broadcast carrier, since boot.
pub fn hk_broadcast_refused() -> u64 {
    HK_BROADCAST_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// HK bounds of the swarm loop's own tables and lines
//
// The response channel of an inbound sync request waits in a map for the engine's
// reply. That map holds at most `HK_SYNC_CHANNELS_MAX` channels, each for at most
// `HK_SYNC_CHANNEL_MAX_AGE`: a channel leaves it with the reply, when the request
// fails or its response is sent, or by the sweep on the loop's one-second timer.
// The age is three request timeouts, so a request that is still being served is
// never swept. A request that arrives while the map is full of younger channels is
// dropped and never answered; its sender's own request timer paces it.
//
// A log line that a peer can cause is behind a limiter of its own (`hk_log`): the
// first one is written, then one per interval with the number that were held back.
// A peer's own text is printed through `hk_log::peer_text`. The line for a closed
// connection and the line for a failed dial each have two limiters: one for the peers
// this node dials or lists and for its configured persistent addresses, one for every
// other peer, so that the lines about public peers never hold back a line about a
// peer of this node's own config. Both lines carry the class of the peer.
// ---------------------------------------------------------------------------

/// The most response channels of inbound sync requests that wait for the engine's reply.
pub const HK_SYNC_CHANNELS_MAX: usize = 1_024;

/// The longest time a response channel waits for the engine's reply.
pub const HK_SYNC_CHANNEL_MAX_AGE: Duration = Duration::from_secs(30);

/// Response channels dropped by the age sweep since boot.
pub static HK_SYNC_CHANNELS_SWEPT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Inbound sync requests dropped since boot because the map of waiting channels was full.
pub static HK_SYNC_REQUESTS_DROPPED_FULL: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Subscriptions on the broadcast carrier to a topic that is none of our channel names,
/// since boot. Such a subscription is counted; the connection stays.
pub static HK_CARRIER_FOREIGN_TOPICS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Response channels dropped by the age sweep, since boot.
pub fn hk_sync_channels_swept() -> u64 {
    HK_SYNC_CHANNELS_SWEPT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Inbound sync requests dropped because the map of waiting channels was full, since boot.
pub fn hk_sync_requests_dropped_full() -> u64 {
    HK_SYNC_REQUESTS_DROPPED_FULL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Subscriptions on the broadcast carrier to a topic that is none of ours, since boot.
pub fn hk_carrier_foreign_topics() -> u64 {
    HK_CARRIER_FOREIGN_TOPICS.load(std::sync::atomic::Ordering::Relaxed)
}

static HK_LINE_GATE_OTHER_GENESIS: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_GATE_NO_TAG: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_GATE_OTHER_PROTOCOL: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_DIAL_FAILED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_DIAL_FAILED_OWN: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_CONNECTION_CLOSED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_CONNECTION_CLOSED_OWN: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_REPLY_WITHOUT_REQUEST: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_SYNC_CHANNELS_FULL: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_SYNC_CHANNELS_SWEPT: hk_log::LogLimit = hk_log::LogLimit::new();

/// The limiter of the line for a closed connection of a peer of this class: one for the
/// peers this node dials or lists, one for every other peer.
fn hk_line_connection_closed(class: PeerClass) -> &'static hk_log::LogLimit {
    if hk_gate::hk_line_of_its_own(class) {
        &HK_LINE_CONNECTION_CLOSED_OWN
    } else {
        &HK_LINE_CONNECTION_CLOSED
    }
}

/// The limiter of the line for a failed dial that is written under this class
/// (`hk_gate::hk_dial_class`): one for the peers this node dials or lists and for its
/// configured persistent addresses, one for every other dial.
fn hk_line_dial_failed(class: PeerClass) -> &'static hk_log::LogLimit {
    if hk_gate::hk_line_of_its_own(class) {
        &HK_LINE_DIAL_FAILED_OWN
    } else {
        &HK_LINE_DIAL_FAILED
    }
}

/// The addresses a failed dial went to, as far as its error names them: those of a dial
/// that failed on the transport.
fn hk_dial_addresses(error: &swarm::DialError) -> Vec<Multiaddr> {
    match error {
        swarm::DialError::Transport(errors) => {
            errors.iter().map(|(address, _)| address.clone()).collect()
        }
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// HK: the loop's own clock beside the real time
//
// The deadlines of this crate are counted on the loop's own clock, which counts no time
// during which the loop did not run. A loop that is held for long, or for more than
// `hk_gate::HK_TICK_MAX_STEP` at every turn, therefore meets no deadline. `hk_loop_view`
// shows the ticks that clock has counted beside the real time since the loop started, so
// that a clock that stands still can be seen.
// ---------------------------------------------------------------------------

static HK_LOOP_STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static HK_LOOP_TICKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The swarm loop's own clock beside the real time, for the operator's view: the ticks the
/// clock has counted, as the loop published them at its last tick, and the whole seconds
/// since the loop started, read now. On a loop that runs the two stay together; the ticks
/// fall behind by the time the loop did not run. Both are zero until a loop has started.
pub fn hk_loop_view() -> HkLoopView {
    hk_gate::hk_loop_view_at(
        HK_LOOP_STARTED.get().copied(),
        HK_LOOP_TICKS.load(std::sync::atomic::Ordering::Relaxed),
        Instant::now(),
    )
}

/// Drops the response channels that waited `HK_SYNC_CHANNEL_MAX_AGE` for a reply.
///
/// `now` is the time of the loop's own clock (`hk_gate::HkLoopClock::instant`), and so is the
/// time each channel was put in: an age is counted in ticks the loop observed. A time during
/// which the loop did not run ages no channel, so the channel of a request that is still
/// being served is not dropped for it.
fn hk_sweep_sync_channels(state: &mut State, now: Instant) {
    let swept = state.sync_channels.sweep(now);

    // A channel that is gone, by this sweep or by the map's own bound, has no owner any more.
    let channels = &state.sync_channels;
    state
        .hk
        .retain_sync(|request_id| channels.contains_key(request_id));

    // A request that stayed in service after its channel was gone, because the engine still
    // serves it, and that got no reply of the engine leaves the requests in service at the
    // same age, counted on the same clock.
    state.hk.sync_sweep_left(now, HK_SYNC_CHANNEL_MAX_AGE);

    if swept == 0 {
        return;
    }

    HK_SYNC_CHANNELS_SWEPT.fetch_add(swept as u64, std::sync::atomic::Ordering::Relaxed);

    if let Some(held_back) = HK_LINE_SYNC_CHANNELS_SWEPT.admit() {
        debug!(
            swept,
            held_back, "Dropped the response channels of Sync requests that got no reply in time"
        );
    }
}

// ---------------------------------------------------------------------------
// HK: who exists for gossip and sync, and how long a connection may stay unknown
//
// THE GATE OF THIS CRATE. A peer has passed it once one of its connections identified on
// the consensus protocol with our genesis AND discovery placed the peer: it holds one of
// the places for public peers, or it needs none because it is dialled or listed. At that
// moment, and at no other, the peer is admitted in the gossip crate and the engine is told
// of the peer, once. In the connection limiter a connection is marked with the class of its
// peer only once that connection itself has identified and its peer stands admitted: a
// further connection of an admitted peer stays in the limiter's total and in the count of
// its address until it has identified. While the gossip gate is on, a peer that has not passed
// gets nothing of gossip and nothing of it is taken, and its sync status and its sync
// requests are dropped and counted. Whether a peer stands admitted is read from discovery's
// places and from its dialled and listed peers (`hk_is_admitted`), never from the list of
// its connections.
//
// THE DEADLINES. A new connection has a time to identify: `HK_IDENTIFY_TICKS_DIALLED`
// seconds when its peer is one this node dials, `HK_IDENTIFY_TICKS_OTHER` seconds
// otherwise. The time is counted in ticks of the loop's own one-second timer that the loop
// observed (`hk_gate::HkLoopClock`): a time during which the loop did not run ages nothing,
// so no connection is closed and no address cools for it. What follows a deadline is
// decided in `hk_gate::hk_late_unidentified`; what follows an identify error in
// `hk_gate::hk_on_identify_error`. While the gossip gate is on, a connection that has not
// identified by its deadline is closed whenever its peer stands admitted on another
// connection, whatever the class of the peer and whatever the switch of the long deadline
// says: an admitted peer keeps no connection that does not say who it is.
//
// THE CONNECTIONS OF ONE PEER ID. A peer that stands admitted keeps as many connections as
// discovery keeps for its id (`hk_gate::hk_connections_per_peer`). One more may be
// established (`hk_gate::HK_CONNECTION_HEADROOM`): it can identify, and discovery then lets
// the oldest kept connection of the id go for it, so a connection that carries nothing any
// more keeps no peer out. A connection beyond that one is closed at once, before it
// identifies, while the gossip gate is on (`hk_gate::HkBook::extra_connection`); with the
// gate off it is counted and stays. So from the moment a peer stands admitted, and while
// the gate is on, no connection is established and kept for its peer id beyond its number
// and one, counted over the connections of the id for which this crate asked no close.
// The rule closes only the connection that is established last. Connections of a peer id
// that were established before the peer stood admitted stay until each of them identifies,
// when discovery keeps the number of the id and lets the oldest go, or until its deadline
// closes it; for that time the id can have more than its number and one.
//
// THE ONE HOOK. `hk_peer_gone` is called when no connection of a peer is left, and nowhere
// else. Everything that is kept of a peer ends there, but for the place and the charge of
// a sync request of the peer that the engine still serves: those end with that request.
//
// THE SWITCHES. Both are read once, when the network starts:
// - `hk_set_gossip_gate` (default on). Off: every peer is served from its first connection,
//   nothing is dropped for the gate, and both deadlines only count.
// - `hk_set_identify_deadline_closes` (default off). Off: a connection of a peer this node
//   does not dial that passes its deadline is counted and stays open.
//
// A count closes nothing. No rule here closes a connection of a dialled or listed peer,
// but for these: the deadline of a peer this node dials; the deadline of a connection that
// has not identified while its peer stands admitted; and the close of a connection that is
// too many for its peer id: by discovery once a new connection has identified (the oldest
// kept one gives way), and by this crate when one is established beyond the number and its
// one of headroom.
// ---------------------------------------------------------------------------

static HK_GOSSIP_GATE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static HK_IDENTIFY_DEADLINE_CLOSES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static HK_LISTED_PEER_IDS: std::sync::OnceLock<HashSet<libp2p::PeerId>> =
    std::sync::OnceLock::new();
static HK_COUNTS: std::sync::OnceLock<std::sync::Mutex<HkPeerCounts>> =
    std::sync::OnceLock::new();

/// The gossip gate's switch. hk-node calls this once at boot, before `spawn` and before it
/// reads the switch. On (the default): only a peer that passed this crate's gate exists for
/// gossip and for sync. Off: every peer is served from its first connection. Only the
/// first call sets the switch, and only while nothing has read it yet. Returns the value in
/// effect.
pub fn hk_set_gossip_gate(on: bool) -> bool {
    let _ = HK_GOSSIP_GATE.set(on);
    hk_gossip_gate()
}

/// Whether the gossip gate is on. The first read settles the value for the process.
pub fn hk_gossip_gate() -> bool {
    *HK_GOSSIP_GATE.get_or_init(|| true)
}

/// The switch of the long identify deadline. hk-node calls this once at boot, before `spawn`
/// and before it reads the switch. Off (the default): a connection of a peer this node does
/// not dial that has not identified within `hk_gate::HK_IDENTIFY_TICKS_OTHER` seconds is
/// counted and stays open. On: such a connection of a public peer is closed and its source
/// address cools down; the gossip gate must be on as well. One case does not wait for this
/// switch: a connection that has not identified by its deadline while its peer stands
/// admitted on another connection is closed with the gossip gate on, whatever is set here.
/// Only the first call sets the switch, and only while nothing has read it yet. Returns the
/// value in effect.
pub fn hk_set_identify_deadline_closes(on: bool) -> bool {
    let _ = HK_IDENTIFY_DEADLINE_CLOSES.set(on);
    hk_identify_deadline_closes()
}

/// Whether the long identify deadline closes. The first read settles the value for the
/// process.
pub fn hk_identify_deadline_closes() -> bool {
    *HK_IDENTIFY_DEADLINE_CLOSES.get_or_init(|| false)
}

/// The listed peer ids, as text (`hk_p2p.trusted_peer_ids`). hk-node calls this once at
/// boot, before `spawn`. A listed peer needs no place for public peers; the list reserves,
/// it shuts nobody out, and an entry that never connects changes nothing. An entry that is
/// no peer id is left out: the entries left out are returned, cleaned for a log line, and
/// the start goes on. Only the first call sets the list.
pub fn hk_set_listed_peer_ids<S: AsRef<str>>(ids: &[S]) -> Vec<String> {
    let (listed, left_out) = hk_gate::hk_parse_peer_ids(ids);
    let _ = HK_LISTED_PEER_IDS.set(listed);
    left_out
}

/// The listed peer ids in effect, as text, sorted. Empty until they are set.
pub fn hk_listed_peer_ids() -> Vec<String> {
    let mut ids: Vec<String> = HK_LISTED_PEER_IDS
        .get()
        .map(|ids| ids.iter().map(|id| id.to_string()).collect())
        .unwrap_or_default();
    ids.sort();
    ids
}

fn hk_counts_cell() -> &'static std::sync::Mutex<HkPeerCounts> {
    HK_COUNTS.get_or_init(|| std::sync::Mutex::new(HkPeerCounts::default()))
}

/// What this process's swarm loop counted since boot for all peers together, by kind.
/// Brought up to date once per second. The same counts per connected peer are in
/// [`HkPeer::counts`]. For the operator's view.
pub fn hk_counts() -> HkPeerCounts {
    *hk_counts_cell().lock().unwrap_or_else(|e| e.into_inner())
}

static HK_LINE_POOL_FULL: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_IDENTIFY_LATE_CLOSED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_IDENTIFY_LATE_COUNTED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_IDENTIFY_ERROR_CLOSED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_IDENTIFY_ERROR_COUNTED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_OUTSIDE_GATE: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_EXTRA_CONNECTION: hk_log::LogLimit = hk_log::LogLimit::new();

/// The class of a peer as discovery knows it now: dialled, listed or public.
fn hk_class(discovery: &discovery::Discovery<Behaviour>, peer_id: &libp2p::PeerId) -> PeerClass {
    hk_gate::hk_class_of(
        discovery.hk_is_dialled(peer_id),
        discovery.hk_is_listed(peer_id),
    )
}

// ---------------------------------------------------------------------------
// HK: the check before relay, the peer that takes nothing, the sync server's budget, and the
// class of a peer for sync
//
// THE CHECK BEFORE RELAY. With its switch on (`hk_set_relay_check`, the default) the gossip
// crate relays a message only after this crate accepted it, and this crate gives every
// message the gossip crate hands to it exactly one verdict, in one place: the `Message` arm
// of `handle_gossipsub_event`, before anything else is done with the message. A message is
// accepted, relayed and handed to the engine when it has a source, is on one of our
// channels, is inside the budgets of the peer that delivered it and passes the shape check.
// Every other message is ignored: it is not relayed and not handed to the engine, and it is
// counted. No connection is closed for a message. With the switch off the gossip crate
// relays a message when it arrives and asks for no verdict; this crate then runs no check
// and keeps no budget.
//
// The order is: the budgets first, then the shape check. The shape check reads the whole
// frame, and the budgets bound how many frames of a peer are read:
// - A message above a budget is ignored without the shape check being run for it, and its
//   id is released from the gossip crate's cache of seen messages, so that a copy that a
//   peer inside its budgets delivers later is looked at anew.
// - A message inside the budgets is shape-checked. One that does not pass is ignored and
//   has used the budgets it was counted against, and its id stays in the cache of seen
//   messages: a copy of that message has the same bytes whoever delivers it, and the gossip
//   crate drops it as seen before it is read again.
//
// The shape check is a function the node installs once (`hk_set_relay_shape`). While none
// is installed every message passes it. It reads the bytes of one message and nothing else.
// A check that panics on a message has not answered: the message is ignored like one of a
// wrong shape, and it is counted apart and said in a limited ERROR line that names the
// channel, because the fault is then in this node's own check and not in the message.
//
// The budgets hold for a delivering peer that is public or listed; a peer this node dials
// has none (`hk_gate::HkBook::relay_budget`):
// - Messages of the peer's own (their source is the delivering peer): a rate with a burst.
//   A message above it is taken all the same and counted; a peer that stays above it for
//   `hk_gate::HK_OVER_RATE_TICKS` seconds is counted once more. Nothing is closed.
// - Messages the peer forwards: a rate with a burst. A message above it is ignored.
// - Large frames (above `hk_gate::HK_LARGE_FRAME_BYTES`): a number per delivering peer in
//   ten seconds, and one total for all public peers together (`hk_set_large_frames_total`).
//   A frame above either is ignored. The large frames of the peer's own and the large
//   frames it forwards have that number each: the gossip crate checks the signature of
//   every message against its source before it hands the message on, so a peer cannot name
//   another as the source, and what a peer forwards never takes a place of its own frames.
//   The frames of a listed peer are outside the total: they do not count against it and
//   are never held back by it.
//
// THE PEER THAT TAKES NOTHING. The gossip crate keeps, per peer, whether a published or a
// forwarded message waits for the peer and how many entries were handed to a stream of the
// peer. The swarm loop reads both at each tick of its own clock. The time a peer takes
// nothing starts at the first tick at which a message waits for it. It goes on, also
// across ticks at which nothing waits, while no entry was handed to a stream of the peer;
// it ends when an entry was handed over, or when nothing waited for
// `hk_gate::HK_STALL_IDLE_TICKS` ticks in a row. So a peer for which messages wait only now
// and then, as on a chain that stands still, is measured as well. A peer is counted after
// `hk_gate::HK_STALL_TICKS_COUNTED` ticks of such a time, whatever its class. For a peer this node
// dials, after `hk_gate::HK_STALL_TICKS_CLOSED` such ticks its connections are closed, once,
// and at most once per `hk_gate::HK_STALL_CLOSE_AGAIN_TICKS` ticks per peer; discovery dials
// the peer again by its own rule, and no address cools down. This close has a switch of its
// own (`hk_set_stall_close`, default on); off, it is counted and the connections stay. The
// ticks are those the loop observed, so a time during which this loop stood still closes
// nothing. No other rule of this block closes a connection.
//
// THE SYNC SERVER'S BUDGET. A sync request of a peer this node dials is always taken. For
// every other peer (`hk_gate::HkBook::sync_admit`): a number of requests that are taken and
// not yet replied to, for public peers and for listed peers each their own; a budget of
// answer bytes per ten seconds for all public peers together, one of their own for the
// listed peers, which public peers cannot use, and one per public peer. A request is
// charged when it is taken, with an estimate: one part in `hk_gate::HK_SYNC_CHARGE_PARTS`
// of the answer bytes one public peer has per ten seconds, so that the requests a client
// sends at once are all taken. The charge is corrected to the bytes of the reply when the
// engine replies. A request that this node ends without an answer (its channel waited its
// age limit, no channel could be stored for it, or the engine replied with no bytes)
// leaves the requests in service and gets all it was charged back at once. A request that
// fails while its channel still waits (its requester closed the connection, or the time
// the transport gives a request has passed), or whose peer has no connection left, is
// still served by the engine: it stays among the requests in service and stays charged,
// as a request whose answer was sent is, until the engine's reply corrects the charge to
// the bytes of that reply, or until the age limit of its channel has passed
// (`hk_gate::HkBook::sync_failed`, `hk_gate::HkBook::sync_sweep_left`). So the requests in
// service and the answer bytes bound what the engine serves for peers this node does not
// dial, whether a requester waits for its answer or not. A request above a budget is
// dropped before a channel is stored for it, and never answered: its sender's own request
// timer paces it.
//
// THE CLASS OF A PEER FOR SYNC. With its switch on (`hk_set_sync_status_rules`, the
// default) the class of every peer is given to the sync crate
// (`malachitebft_sync::handle::hk_set_peer_class`): when the peer is admitted, before the
// engine is told of it; before the first status of a peer is handed to the engine; at
// every change of its class, looked for when a connection is established and at every
// tick; and as public when no connection of the peer is left. With the switch off no class
// is ever given, and sync follows every peer's status.
//
// Every switch and number here is read once, when the network starts.
// ---------------------------------------------------------------------------

static HK_RELAY_CHECK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static HK_RELAY_SHAPE: std::sync::OnceLock<fn(Channel, &[u8]) -> bool> =
    std::sync::OnceLock::new();
static HK_LARGE_FRAMES_TOTAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static HK_STALL_CLOSE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static HK_SYNC_STATUS_RULES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
static HK_SYNC_BUDGET: std::sync::OnceLock<HkSyncBudget> = std::sync::OnceLock::new();

/// The switch of the check before relay. hk-node calls this once at boot, before `spawn` and
/// before it reads the switch. On (the default): the gossip crate relays a message only
/// after this crate accepted it, and the budgets of the delivering peer and then the shape
/// check decide. Off: the gossip crate relays a message when it arrives, no check runs and
/// no budget is kept. Only the first call sets the switch, and only while nothing has read
/// it yet. Returns the value in effect.
pub fn hk_set_relay_check(on: bool) -> bool {
    let _ = HK_RELAY_CHECK.set(on);
    hk_relay_check()
}

/// Whether the check before relay is on. The first read settles the value for the process.
pub fn hk_relay_check() -> bool {
    *HK_RELAY_CHECK.get_or_init(|| true)
}

/// Installs the shape check of the check before relay: a function that answers whether the
/// bytes of one gossip message on a channel have the shape of a message of that channel.
/// hk-node calls this once at boot, before `spawn`. The function is called at most once per
/// received gossip message, before the message is relayed and before the engine sees it:
/// once for a message that is inside the budgets of the peer that delivered it, and not at
/// all for a message above one of them. While none is installed every message passes. Only
/// the first call installs; returns whether this call did.
pub fn hk_set_relay_shape(check: fn(Channel, &[u8]) -> bool) -> bool {
    HK_RELAY_SHAPE.set(check).is_ok()
}

/// Whether a shape check is installed.
pub fn hk_relay_shape_installed() -> bool {
    HK_RELAY_SHAPE.get().is_some()
}

/// The large gossip frames taken from all public peers together per
/// `hk_gate::HK_LARGE_FRAMES_WINDOW`. hk-node calls this once at boot, before `spawn` and
/// before it reads the number. A number below `hk_gate::HK_LARGE_FRAMES_TOTAL_FLOOR` is
/// raised to it with one ERROR line. Only the first call sets the number, and only while
/// nothing has read it yet. Returns the number in effect.
pub fn hk_set_large_frames_total(frames: usize) -> usize {
    let in_effect = hk_gate::hk_large_frames_total_in_effect(frames);

    if HK_LARGE_FRAMES_TOTAL.set(in_effect).is_ok() && in_effect != frames {
        error!(
            "The large gossip frames taken from all public peers together per 10 s were set \
             to {frames}, below their floor: {in_effect} is in effect (set {in_effect} or more)"
        );
    }

    hk_large_frames_total()
}

/// The large gossip frames taken from all public peers together per
/// `hk_gate::HK_LARGE_FRAMES_WINDOW`: the number set, `hk_gate::HK_LARGE_FRAMES_TOTAL` until
/// then. The first read settles the value for the process.
pub fn hk_large_frames_total() -> usize {
    *HK_LARGE_FRAMES_TOTAL.get_or_init(|| hk_gate::HK_LARGE_FRAMES_TOTAL)
}

/// The switch of the one close of the stall rule. hk-node calls this once at boot, before
/// `spawn` and before it reads the switch. On (the default): the connections of a peer this
/// node dials are closed, once, when messages waited for the peer and it took nothing for
/// `hk_gate::HK_STALL_TICKS_CLOSED` seconds. Off: that is counted and the connections stay.
/// Only the first call sets the switch, and only while nothing has read it yet. Returns the
/// value in effect.
pub fn hk_set_stall_close(on: bool) -> bool {
    let _ = HK_STALL_CLOSE.set(on);
    hk_stall_close()
}

/// Whether the stall rule closes. The first read settles the value for the process.
pub fn hk_stall_close() -> bool {
    *HK_STALL_CLOSE.get_or_init(|| true)
}

/// The switch of the status rules of sync. hk-node calls this once at boot, before `spawn`
/// and before it reads the switch. On (the default): this crate gives the class of every
/// peer to the sync crate, whose rules then hold from the first class given. Off: no class
/// is ever given, and sync follows every peer's status. Only the first call sets the
/// switch, and only while nothing has read it yet. Returns the value in effect.
pub fn hk_set_sync_status_rules(on: bool) -> bool {
    let _ = HK_SYNC_STATUS_RULES.set(on);
    hk_sync_status_rules()
}

/// Whether the class of a peer is given to the sync crate. The first read settles the value
/// for the process.
pub fn hk_sync_status_rules() -> bool {
    *HK_SYNC_STATUS_RULES.get_or_init(|| true)
}

/// The numbers of the sync server's budget. hk-node calls this once at boot, before `spawn`
/// and before it reads them. A number below its floor is raised to the floor with one ERROR
/// line; the start is never refused. Only the first call sets the numbers, and only while
/// nothing has read them yet. Returns the numbers in effect.
pub fn hk_set_sync_budget(budget: HkSyncBudget) -> HkSyncBudget {
    let (budget, lines) = budget.with_floors();

    if HK_SYNC_BUDGET.set(budget).is_ok() {
        for line in &lines {
            error!("{line}");
        }
    }

    hk_sync_budget()
}

/// The numbers of the sync server's budget in effect: those set, the defaults until then.
/// The first read settles them for the process.
pub fn hk_sync_budget() -> HkSyncBudget {
    *HK_SYNC_BUDGET.get_or_init(HkSyncBudget::default)
}

static HK_LINE_RELAY_SHAPE: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_RELAY_SHAPE_PANICKED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_RELAY_BUDGET: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_STALL_COUNTED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_STALL_CLOSED: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_STALL_HELD: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_SYNC_OVER_BUDGET: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_PERSISTENT_WITHOUT: hk_log::LogLimit = hk_log::LogLimit::new();
static HK_LINE_DIALLED_OUTSIDE: hk_log::LogLimit = hk_log::LogLimit::new();

/// Gives the class of a peer to the sync rules of this process. Called only for what
/// `hk_gate::HkBook` answers as due, which is nothing while the status rules are switched
/// off.
fn hk_tell_sync(peer_id: &libp2p::PeerId, class: PeerClass) {
    sync::handle::hk_set_peer_class(PeerId::from_libp2p(peer_id), hk_gate::hk_sync_class(class));
}

/// Reads the class of every peer the sync rules know of, and gives the sync rules each
/// class that is not the one they were given last. Called when a connection is established
/// (a dial of ours that is answered is what makes a peer the dialled one) and at every tick
/// of the loop's timer.
fn hk_refresh_sync_classes(state: &mut State) {
    let due = {
        let discovery = &state.discovery;
        state
            .hk
            .sync_classes_due(|peer_id| hk_class(discovery, peer_id))
    };

    for (peer_id, class) in due {
        hk_tell_sync(&peer_id, class);
    }
}

/// Carries out the stall rule (`hk_gate::HkBook::stall_observed`) for every connected peer.
/// `now_tick` is the tick count of the loop's own clock.
fn hk_sweep_stalled(swarm: &mut swarm::Swarm<Behaviour>, state: &mut State, now_tick: u64) {
    // Whether a message waits is read before the number of entries taken: an entry that is
    // taken between the two reads then starts the measure anew.
    let observed: Vec<(libp2p::PeerId, bool, u64)> = match swarm.behaviour().gossipsub.as_ref() {
        Some(gossipsub) => state
            .hk
            .peer_ids()
            .into_iter()
            .map(|peer_id| {
                (
                    peer_id,
                    gossipsub.hk_stalled_since(&peer_id).is_some(),
                    gossipsub.hk_entries_taken(&peer_id),
                )
            })
            .collect(),
        None => return,
    };

    for (peer_id, waiting, taken) in observed {
        let class = hk_class(&state.discovery, &peer_id);
        let step = state
            .hk
            .stall_observed(&peer_id, class, waiting, taken, now_tick);

        if step.counted_now {
            if let Some(held_back) = HK_LINE_STALL_COUNTED.admit() {
                info!(
                    peer = %peer_id,
                    ticks = step.stalled_ticks,
                    held_back,
                    "Gossip messages wait for a peer that has taken none for 30 s; it is \
                     counted and its connections stay. No action unless the peer is a node \
                     you operate: then check its host, its load and the link to it"
                );
            }
        }

        match step.close {
            hk_gate::HkStallClose::No => {}

            hk_gate::HkStallClose::Held => {
                if let Some(held_back) = HK_LINE_STALL_HELD.admit() {
                    info!(
                        peer = %peer_id,
                        ticks = step.stalled_ticks,
                        held_back,
                        "Gossip messages wait for a peer this node dials that has taken none \
                         for 120 s; its connections stay: the close is switched off, or the \
                         connections of this peer were closed for it in the last 10 minutes. \
                         Check that peer's host, its load and the link to it"
                    );
                }
            }

            hk_gate::HkStallClose::Close => {
                if let Some(held_back) = HK_LINE_STALL_CLOSED.admit() {
                    warn!(
                        peer = %peer_id,
                        ticks = step.stalled_ticks,
                        held_back,
                        "Gossip messages wait for a peer this node dials that has taken none \
                         for 120 s: its connections are closed once and the peer is dialled \
                         again. If this repeats, check that peer's host, its load and the \
                         link to it"
                    );
                }

                for connection_id in state.hk.connections_of(&peer_id) {
                    let _ = swarm.close_connection(connection_id);
                }
            }
        }
    }

    state.hk.stall_forget(now_tick);
}

/// The line for a configured persistent address that has had no admitted connection for
/// `hk_gate::HK_PERSISTENT_WITHOUT_TICKS` ticks of the loop's own clock: once, and again
/// every `hk_gate::HK_OPERATOR_LINE_AGAIN_TICKS` ticks while it lasts. `watch` holds one
/// entry per configured address, in the order of the config.
fn hk_watch_persistent(
    config: &Config,
    state: &State,
    watch: &mut [hk_gate::HkWithout],
    now_tick: u64,
) {
    for (address, without) in config.persistent_peers.iter().zip(watch.iter_mut()) {
        let admitted = state
            .discovery
            .hk_dialled_id_at(address)
            .is_some_and(|peer_id| state.hk.is_admitted(&peer_id));

        let Some(ticks) = without.observe(admitted, now_tick) else {
            continue;
        };

        // A line that is held back now stays due, and is written at a later tick.
        if let Some(held_back) = HK_LINE_PERSISTENT_WITHOUT.admit() {
            warn!(
                %address,
                secs = ticks,
                held_back,
                "A persistent peer address of this node's config has no admitted connection. \
                 Check the address, that the node there is running and can be reached on \
                 its p2p port, and that it is on this network's genesis"
            );
            without.told(now_tick);
        }
    }
}

/// The line for a peer this node dials that is connected and has not been admitted for
/// `hk_gate::HK_DIALLED_OUTSIDE_TICKS` ticks of the loop's own clock: once per such time.
fn hk_watch_dialled(state: &mut State, now_tick: u64) {
    let due = {
        let discovery = &state.discovery;
        state
            .hk
            .dialled_outside(now_tick, |peer_id| hk_class(discovery, peer_id))
    };

    for (peer_id, ticks) in due {
        // A line that is held back now stays due, and is written at a later tick.
        if let Some(held_back) = HK_LINE_DIALLED_OUTSIDE.admit() {
            warn!(
                peer = %peer_id,
                secs = ticks,
                held_back,
                "A peer this node dials is connected and has not been admitted. Check that \
                 the node at that persistent address runs a release of this network on the \
                 same genesis file, and that it is not overloaded"
            );
            state.hk.dialled_outside_told(&peer_id);
        }
    }
}

/// Marks the inbound connections of an admitted peer that have themselves identified in the
/// connection limiter, with the class the peer has now. Called when the class of a peer
/// may have changed. A connection that has not identified is not marked, whoever its peer
/// is: it stays in the limiter's total and in the count of its address until it identifies
/// (`hk_admit` marks it then). A peer that does not stand admitted is left as it is.
fn hk_mark_peer(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    peer_id: &libp2p::PeerId,
) {
    if !state.discovery.hk_is_admitted(peer_id) {
        return;
    }

    let class = hk_class(&state.discovery, peer_id);
    state.hk.set_class(peer_id, class);

    for connection_id in state.hk.identified_inbound_connections_of(peer_id) {
        swarm
            .behaviour_mut()
            .hk_limits
            .mark_admitted(connection_id, *peer_id, class);
    }
}

/// [`hk_mark_peer`] for every connected peer. Called when a dial of ours is answered: the
/// peer that answers at a persistent address becomes the dialled one for that address, and
/// a peer that was the dialled one before may be public again.
fn hk_mark_all(swarm: &mut swarm::Swarm<Behaviour>, state: &mut State) {
    for peer_id in state.hk.peer_ids() {
        hk_mark_peer(swarm, state, &peer_id);
    }
}

/// A peer passed this crate's gate: its inbound connections that have themselves identified
/// are marked in the limiter, it is admitted in the gossip crate, and the peer table says
/// so. Called each time a connection of the peer identifies while the peer stands admitted,
/// so a further connection is marked when it identifies and not before. Returns whether the
/// engine is to be told of the peer now: once per admitted peer.
fn hk_admit(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    peer_id: &libp2p::PeerId,
) -> bool {
    let class = hk_class(&state.discovery, peer_id);

    for connection_id in state.hk.identified_inbound_connections_of(peer_id) {
        swarm
            .behaviour_mut()
            .hk_limits
            .mark_admitted(connection_id, *peer_id, class);
    }

    let admit = state.hk.admit(peer_id, class);

    // HK: the sync rules are given the class of the peer here, before the engine is told of
    // the peer and before a status of it passes the gate, so that no admitted peer exists
    // for sync before its class does. Nothing is due while the status rules are off.
    if let Some(class) = state.hk.sync_class_due(peer_id, class) {
        hk_tell_sync(peer_id, class);
    }

    // The gossip crate marks a peer once; a second call changes nothing there.
    if let Some(gossipsub) = swarm.behaviour_mut().gossipsub.as_mut() {
        gossipsub.hk_admit_peer(peer_id);
    }

    hk_peer_standing(peer_id, true, class);

    admit.announce
}

/// A peer that identified is refused by the genesis gate and is about to be disconnected:
/// it leaves this crate's gate and the gossip crate's at once, and the source address of a
/// public peer's inbound connection cools down. An address in the limiter's reserve (a
/// configured persistent address, or the one last seen for a dialled or listed peer) is not
/// cooled, whoever was refused from it: the limiter counts that instead.
fn hk_gate_refused(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    peer_id: &libp2p::PeerId,
    connection_id: swarm::ConnectionId,
) {
    let class = hk_class(&state.discovery, peer_id);

    if state.hk.leave(peer_id) {
        if let Some(gossipsub) = swarm.behaviour_mut().gossipsub.as_mut() {
            gossipsub.hk_unadmit_peer(peer_id);
        }
        hk_peer_standing(peer_id, false, class);
    }

    if hk_gate::hk_cools_after_refusal(class) {
        if let Some(key) = state.hk.inbound_address(&connection_id) {
            swarm.behaviour_mut().hk_limits.cool_key(key);
        }
    }
}

/// A peer that identified on our genesis got no place. Discovery has queued the close of
/// the connection for after its grace; here the refusal is counted, the source address of a
/// public peer's inbound connection cools down, and the operator gets a limited line. An
/// address in the limiter's reserve is not cooled: the limiter counts that instead. The
/// peer is not admitted and the engine is not told of it.
fn hk_pool_refused(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    peer_id: &libp2p::PeerId,
    connection_id: swarm::ConnectionId,
) {
    let class = hk_class(&state.discovery, peer_id);

    state
        .hk
        .count(peer_id, |counts| hk_gate::bump(&mut counts.pool_refused));

    if hk_gate::hk_cools_after_refusal(class) {
        if let Some(key) = state.hk.inbound_address(&connection_id) {
            swarm.behaviour_mut().hk_limits.cool_key(key);
        }
    }

    if let Some(held_back) = HK_LINE_POOL_FULL.admit() {
        warn!(
            peer = %peer_id,
            taken = state.discovery.hk_pool_len(),
            places = state.discovery.hk_pool_size(),
            held_back,
            "All places for public peers are taken and a peer got none: raise \
             hk_p2p.public_peers, or list the peer's id in hk_p2p.trusted_peer_ids"
        );
    }
}

/// Carries out what `hk_gate::HkBook::sweep` decided for the connections that have not
/// identified. `now_tick` is the tick count of the loop's own clock.
fn hk_sweep_unidentified(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    now_tick: u64,
) {
    let late = {
        let discovery = &state.discovery;
        state
            .hk
            .sweep(now_tick, |peer_id| hk_class(discovery, peer_id))
    };

    for entry in late {
        match entry.act {
            hk_gate::HkLate::Wait => {}

            hk_gate::HkLate::Count => {
                if let Some(held_back) = HK_LINE_IDENTIFY_LATE_COUNTED.admit() {
                    info!(
                        peer = %entry.peer,
                        connection_id = %entry.connection,
                        ticks = entry.age_ticks,
                        held_back,
                        "A connection has not identified within its time; it is counted and \
                         stays open"
                    );
                }
            }

            hk_gate::HkLate::Close | hk_gate::HkLate::CloseAndCool => {
                if entry.act == hk_gate::HkLate::CloseAndCool {
                    if let Some(key) = entry.addr {
                        swarm.behaviour_mut().hk_limits.cool_key(key);
                    }
                }

                if let Some(held_back) = HK_LINE_IDENTIFY_LATE_CLOSED.admit() {
                    warn!(
                        peer = %entry.peer,
                        connection_id = %entry.connection,
                        class = entry.class.name(),
                        ticks = entry.age_ticks,
                        held_back,
                        "A connection has not identified within its time and is closed. A \
                         peer this node dials is dialled again; a further connection of a \
                         peer that stands admitted on another one is not opened again by \
                         this node. Check that the peer's node is running and not \
                         overloaded if this repeats for a peer this node dials"
                    );
                }

                let _ = swarm.close_connection(entry.connection);
            }
        }
    }
}

/// THE ONE HOOK: no connection of `peer_id` is left. Called from the `ConnectionClosed` arm
/// when the last connection of a peer is gone, and nowhere else. A second call for the same
/// peer changes nothing.
///
/// Released here: the peer's place and everything discovery keeps of it
/// (`Discovery::hk_peer_gone`); its mark in the gossip crate, the topics kept aside for it
/// and its counts there (the gossip behaviour's `hk_peer_gone`); and what this crate keeps:
/// its admission, its place in the set of peers the engine was told of, its class, its
/// counts, the records of its connections with their marks, and the response channels of
/// its sync requests. The connection limiter drops a connection with its mark when that
/// connection closes, so it holds none of this peer by now; the address it keeps for a
/// dialled or listed peer stays by intent, as the reserve for the peer's return. What is
/// kept per peer as a budget or a counter ends in `hk_gate::HkBook::peer_gone`.
///
/// Not released here: the place among the requests in service, and the charge to the peers
/// of its class together, of a sync request of the peer that the engine still serves. Both
/// end with the engine's reply for that request or with the age limit of its channel.
///
/// Returns whether the engine is to be told that the peer is gone: only when it was told of
/// the peer before.
fn hk_peer_gone(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    peer_id: &libp2p::PeerId,
) -> bool {
    state.discovery.hk_peer_gone(*peer_id);

    if let Some(gossipsub) = swarm.behaviour_mut().gossipsub.as_mut() {
        gossipsub.hk_peer_gone(peer_id);
    }

    // HK: the sync rules keep a class only for a peer that has a connection: a peer that
    // was given to them as dialled or listed is given as public here. Its next admission
    // gives its class anew, before it exists for sync again.
    if let Some(class) = state.hk.sync_class_at_end(peer_id) {
        hk_tell_sync(peer_id, class);
    }

    let gone = state.hk.peer_gone(peer_id);
    hk_gate::hk_release_channels(&mut state.sync_channels, &gone.sync_requests);

    hk_peer_closed(peer_id, 0);

    gone.tell_engine
}

/// Brings the operator's view up to date: the standing, the class and the counts of every
/// connected peer in the peer table, and the counts of all peers together. Called on the
/// loop's one-second timer.
fn hk_publish(swarm: &swarm::Swarm<Behaviour>, state: &mut State) {
    // What the gossip crate's own gate held back is read from it, not counted twice.
    if let Some(gossipsub) = swarm.behaviour().gossipsub.as_ref() {
        hk_gate::hk_set_gossip_outside(state.hk.totals_mut(), gossipsub.hk_gate_counts());

        // HK: what the gossip crate keeps of each peer's queue is read here as well. It
        // keeps these numbers with the queue of a connected peer, so they are copied at
        // every tick and not when the peer is gone.
        let mut hk_waiting_publish_bytes = 0u64;
        let mut hk_waiting_forward_bytes = 0u64;

        for peer_id in state.hk.peer_ids() {
            let hk_queue = hk_gate::HkGossipQueue {
                publishes_over_bound: gossipsub.hk_publishes_over_bound_of(&peer_id),
                forwards_over_bound: gossipsub.hk_forwards_over_bound_of(&peer_id),
                handlers_stopped: gossipsub.hk_handlers_stopped_of(&peer_id),
                waiting_publish_bytes: gossipsub.hk_waiting_publish_bytes(&peer_id) as u64,
                waiting_forward_bytes: gossipsub.hk_waiting_forward_bytes(&peer_id) as u64,
            };
            hk_waiting_publish_bytes =
                hk_waiting_publish_bytes.saturating_add(hk_queue.waiting_publish_bytes);
            hk_waiting_forward_bytes =
                hk_waiting_forward_bytes.saturating_add(hk_queue.waiting_forward_bytes);

            if let Some(counts) = state.hk.peer_counts_mut(&peer_id) {
                hk_gate::hk_set_gossip_outside(counts, gossipsub.hk_gate_counts_of(&peer_id));
                hk_gate::hk_set_gossip_queue(counts, hk_queue);
            }
        }

        hk_gate::hk_set_gossip_queue(
            state.hk.totals_mut(),
            hk_gate::HkGossipQueue {
                publishes_over_bound: gossipsub.hk_publishes_over_bound(),
                forwards_over_bound: gossipsub.hk_forwards_over_bound(),
                handlers_stopped: gossipsub.hk_handlers_stopped(),
                waiting_publish_bytes: hk_waiting_publish_bytes,
                waiting_forward_bytes: hk_waiting_forward_bytes,
            },
        );
    }

    let views = state.hk.views();

    {
        let mut table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
        for (peer_id, view) in &views {
            if let Some(entry) = table.get_mut(peer_id) {
                entry.admitted = view.admitted;
                entry.class = view.class;
                entry.counts = view.counts;
            }
        }
    }

    *hk_counts_cell().lock().unwrap_or_else(|e| e.into_inner()) = state.hk.totals();
}

fn hk_peer_standing(peer_id: &libp2p::PeerId, admitted: bool, class: PeerClass) {
    let mut table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = table.get_mut(peer_id) {
        entry.admitted = admitted;
        entry.class = class;
    }
}

fn hk_peer_connected(peer_id: &libp2p::PeerId, direction: &'static str, remote_addr: String, connections: usize) {
    let mut table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
    let now = hk_unix_now();
    let mut fresh = false;
    let entry = table.entry(*peer_id).or_insert_with(|| {
        fresh = true;
        HkPeer {
            peer_id: peer_id.to_string(),
            direction,
            remote_addr: remote_addr.clone(),
            identified: false,
            genesis: None,
            node_version: None,
            connected_at: now,
            connections: 0,
            last_connection_at: now,
            reconnects: 0,
            admitted: false,
            class: PeerClass::Public,
            counts: HkPeerCounts::default(),
        }
    });
    if !fresh {
        // An additional connection to a peer we already hold — a mutual dial (the founders do
        // both directions) or a restarted process dialing in before its old socket died.
        entry.reconnects = entry.reconnects.saturating_add(1);
        entry.last_connection_at = now;
        entry.remote_addr = remote_addr;
    }
    entry.connections = connections.max(1);
}

fn hk_peer_identified(peer_id: &libp2p::PeerId, agent_version: &str) {
    let mut table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = table.get_mut(peer_id) {
        entry.identified = true;
        entry.genesis = hk_peer_genesis_digest(agent_version);
        entry.node_version = hk_peer_node_version(agent_version);
    }
}

fn hk_peer_closed(peer_id: &libp2p::PeerId, remaining: usize) {
    let mut table = hk_peer_table().lock().unwrap_or_else(|e| e.into_inner());
    if remaining == 0 {
        table.remove(peer_id);
    } else if let Some(entry) = table.get_mut(peer_id) {
        entry.connections = remaining;
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProtocolNames {
    pub consensus: String,
    pub discovery_kad: String,
    pub discovery_regres: String,
    pub sync: String,
}

impl Default for ProtocolNames {
    fn default() -> Self {
        Self {
            consensus: "/malachitebft-core-consensus/v1beta1".to_string(),
            discovery_kad: "/malachitebft-discovery/kad/v1beta1".to_string(),
            discovery_regres: "/malachitebft-discovery/reqres/v1beta1".to_string(),
            sync: "/malachitebft-sync/v1beta1".to_string(),
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub enum PubSubProtocol {
    /// GossipSub: a pubsub protocol based on epidemic broadcast trees
    #[default]
    GossipSub,

    /// Broadcast: a simple broadcast protocol
    Broadcast,
}

impl PubSubProtocol {
    pub fn is_gossipsub(&self) -> bool {
        matches!(self, Self::GossipSub)
    }

    pub fn is_broadcast(&self) -> bool {
        matches!(self, Self::Broadcast)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct GossipSubConfig {
    pub mesh_n: usize,
    pub mesh_n_high: usize,
    pub mesh_n_low: usize,
    pub mesh_outbound_min: usize,
}

impl Default for GossipSubConfig {
    fn default() -> Self {
        // Tests use these defaults.
        Self {
            mesh_n: 6,
            mesh_n_high: 12,
            mesh_n_low: 4,
            mesh_outbound_min: 2,
        }
    }
}

pub type BoxError = Box<dyn Error + Send + Sync + 'static>;

pub type DiscoveryConfig = discovery::Config;
pub type BootstrapProtocol = discovery::config::BootstrapProtocol;
pub type Selector = discovery::config::Selector;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen_addr: Multiaddr,
    pub persistent_peers: Vec<Multiaddr>,
    pub discovery: DiscoveryConfig,
    pub idle_connection_timeout: Duration,
    pub transport: TransportProtocol,
    pub gossipsub: GossipSubConfig,
    pub pubsub_protocol: PubSubProtocol,
    pub channel_names: ChannelNames,
    pub rpc_max_size: usize,
    pub pubsub_max_size: usize,
    pub enable_consensus: bool,
    pub enable_sync: bool,
    pub protocol_names: ProtocolNames,
}

impl Config {
    fn apply_to_swarm(&self, cfg: swarm::Config) -> swarm::Config {
        cfg.with_idle_connection_timeout(self.idle_connection_timeout)
    }

    fn apply_to_quic(&self, mut cfg: quic::Config) -> quic::Config {
        // NOTE: This is set low due to quic transport not properly resetting
        // connection state when reconnecting before connection timeout.
        // See https://github.com/libp2p/rust-libp2p/issues/5097
        cfg.max_idle_timeout = 300;
        cfg.keep_alive_interval = Duration::from_millis(100);
        cfg
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportProtocol {
    Tcp,
    Quic,
}

impl TransportProtocol {
    pub fn from_multiaddr(multiaddr: &Multiaddr) -> Option<TransportProtocol> {
        for protocol in multiaddr.protocol_stack() {
            match protocol {
                "tcp" => return Some(TransportProtocol::Tcp),
                "quic" | "quic-v1" => return Some(TransportProtocol::Quic),
                _ => {}
            }
        }
        None
    }
}

/// sync event details:
///
/// peer1: sync                  peer2: network                    peer2: sync              peer1: network
/// CtrlMsg::SyncRequest       --> Event::Sync      -----------> CtrlMsg::SyncReply ------> Event::Sync
/// (peer_id, height)             (RawMessage::Request           (request_id, height)       RawMessage::Response
///                           {request_id, peer_id, request}                                {request_id, response}
///
///
/// An event that can be emitted by the gossip layer
#[derive(Clone, Debug)]
pub enum Event {
    Listening(Multiaddr),
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    ConsensusMessage(Channel, PeerId, Bytes),
    LivenessMessage(Channel, PeerId, Bytes),
    Sync(sync::RawMessage),
}

#[derive(Debug)]
pub enum CtrlMsg {
    Publish(Channel, Bytes),
    Broadcast(Channel, Bytes),
    SyncRequest(PeerId, Bytes, oneshot::Sender<OutboundRequestId>),
    SyncReply(InboundRequestId, Bytes),
    Shutdown,
}

#[derive(Debug)]
pub struct State {
    /// The response channels of inbound sync requests that wait for the engine's reply:
    /// at most `HK_SYNC_CHANNELS_MAX`, each for at most `HK_SYNC_CHANNEL_MAX_AGE`.
    pub sync_channels: hk_limits::TimedMap<InboundRequestId, sync::ResponseChannel>,
    pub discovery: discovery::Discovery<Behaviour>,
    /// HK: what this crate keeps of each connection and each connected peer: which
    /// connections have identified, which peers passed the gate, which peers the engine was
    /// told of, whose sync request each waiting channel is, and the counts by peer and kind.
    /// All of a peer ends in `hk_peer_gone`.
    pub hk: hk_gate::HkBook<swarm::ConnectionId, libp2p::PeerId, InboundRequestId>,
    /// HK: the loop's own clock: it counts the ticks of the one-second timer that the loop
    /// observed.
    pub hk_clock: hk_gate::HkLoopClock,
}

impl State {
    fn new(discovery: discovery::Discovery<Behaviour>) -> Self {
        // HK: the operator's switches are read here, once.
        let switches = HkSwitches {
            gate: hk_gossip_gate(),
            close_at_long_deadline: hk_identify_deadline_closes(),
        };

        // HK: and so are the switches and the numbers of the check before relay, of the stall
        // rule, of the sync server's budget and of the status rules of sync. The gossip
        // config reads the same settled switch of the check before relay
        // (`Behaviour::new_with_metrics`), so the gossip crate asks for a verdict exactly
        // when this loop gives one. The largest answer of a sync request is set from the
        // config when the loop starts.
        let mut hk = hk_gate::HkBook::new(switches);
        hk.set_numbers(HkNumbers {
            relay_check: hk_relay_check(),
            large_frames_total: hk_large_frames_total(),
            stall_close: hk_stall_close(),
            sync_status_rules: hk_sync_status_rules(),
            sync: hk_sync_budget(),
            sync_estimate: hk_gate::HK_SYNC_ESTIMATE_DEFAULT,
        });

        Self {
            sync_channels: hk_limits::TimedMap::new(HK_SYNC_CHANNELS_MAX, HK_SYNC_CHANNEL_MAX_AGE),
            discovery,
            hk,
            hk_clock: hk_gate::HkLoopClock::new(Instant::now()),
        }
    }
}

pub async fn spawn(
    keypair: Keypair,
    config: Config,
    registry: SharedRegistry,
) -> Result<Handle, eyre::Report> {
    let swarm = registry.with_prefix(METRICS_PREFIX, |registry| -> Result<_, eyre::Report> {
        let builder = SwarmBuilder::with_existing_identity(keypair.clone()).with_tokio();
        match config.transport {
            TransportProtocol::Tcp => {
                let behaviour = Behaviour::new_with_metrics(&config, &keypair, registry)?;
                Ok(builder
                    .with_tcp(
                        libp2p::tcp::Config::new().nodelay(true), // Disable Nagle's algorithm
                        libp2p::noise::Config::new,
                        libp2p::yamux::Config::default,
                    )?
                    .with_dns()?
                    .with_bandwidth_metrics(registry)
                    .with_behaviour(|_| behaviour)?
                    .with_swarm_config(|cfg| config.apply_to_swarm(cfg))
                    .build())
            }
            TransportProtocol::Quic => {
                let behaviour = Behaviour::new_with_metrics(&config, &keypair, registry)?;
                Ok(builder
                    .with_quic_config(|cfg| config.apply_to_quic(cfg))
                    .with_dns()?
                    .with_bandwidth_metrics(registry)
                    .with_behaviour(|_| behaviour)?
                    .with_swarm_config(|cfg| config.apply_to_swarm(cfg))
                    .build())
            }
        }
    })?;

    let metrics = registry.with_prefix(METRICS_PREFIX, Metrics::new);

    let (tx_event, rx_event) = mpsc::channel(32);
    let (tx_ctrl, rx_ctrl) = mpsc::channel(32);

    let mut discovery: discovery::Discovery<Behaviour> =
        registry.with_prefix(DISCOVERY_METRICS_PREFIX, |reg| {
            discovery::Discovery::new(config.discovery, config.persistent_peers.clone(), reg)
        });

    // HK: the places for public peers come from the numbers in effect (`hk_p2p.public_peers`).
    // With discovery enabled no place is given or refused, and its own bound stays.
    if !discovery.is_enabled() {
        discovery.hk_set_pool_size(hk_p2p_limits().public_peers);
    }

    // HK: the listed peer ids. A listed peer needs no place.
    discovery.hk_set_listed_ids(HK_LISTED_PEER_IDS.get().cloned().unwrap_or_default());

    let state = State::new(discovery);

    let peer_id = PeerId::from_libp2p(swarm.local_peer_id());
    let span = error_span!("network");

    info!(parent: span.clone(), %peer_id, "Starting network service");

    let task_handle =
        tokio::task::spawn(run(config, metrics, state, swarm, rx_ctrl, tx_event).instrument(span));

    Ok(Handle::new(peer_id, tx_ctrl, rx_event, task_handle))
}

async fn run(
    config: Config,
    metrics: Metrics,
    mut state: State,
    mut swarm: swarm::Swarm<Behaviour>,
    mut rx_ctrl: mpsc::Receiver<CtrlMsg>,
    tx_event: mpsc::Sender<Event>,
) {
    // HK: from here on the connection limiter carries out what its rules decide before the
    // handshake. This loop marks in it every connection of an admitted peer that has itself
    // identified (`hk_admit`, `hk_mark_peer`), which is what the rules count on.
    swarm.behaviour_mut().hk_limits.set_enforcing(true);

    // HK: the operator's view shows the ticks of the loop's own clock beside the real time
    // since this moment (`hk_loop_view`).
    let _ = HK_LOOP_STARTED.set(state.hk_clock.base());

    let hk_switches = state.hk.switches();
    info!(
        gossip_gate = hk_switches.gate,
        identify_deadline_closes = hk_switches.close_at_long_deadline,
        identify_secs_dialled = hk_gate::HK_IDENTIFY_TICKS_DIALLED,
        identify_secs_other = hk_gate::HK_IDENTIFY_TICKS_OTHER,
        public_places = state.discovery.hk_pool_size(),
        listed_peer_ids = state.discovery.hk_listed_ids().len(),
        "HK p2p: the gate, the identify deadlines and the places in effect"
    );

    // HK: the largest answer a sync request can get is the frame of a sync response. It is
    // kept with the numbers and shown in the line below. A request of a peer this node
    // does not dial is charged less when it is taken (`hk_gate::HkBook::sync_charge`), and
    // the bytes of its reply when the engine replies.
    state.hk.set_sync_estimate(config.rpc_max_size as u64);

    let hk_numbers = state.hk.numbers();
    info!(
        relay_check = hk_numbers.relay_check,
        relay_shape_installed = hk_relay_shape_installed(),
        large_frame_bytes = hk_gate::HK_LARGE_FRAME_BYTES,
        large_frames_per_peer = hk_gate::HK_LARGE_FRAMES_PER_PEER,
        large_frames_total = hk_numbers.large_frames_total,
        stall_close = hk_numbers.stall_close,
        stall_secs_counted = hk_gate::HK_STALL_TICKS_COUNTED,
        stall_secs_closed = hk_gate::HK_STALL_TICKS_CLOSED,
        sync_status_rules = hk_numbers.sync_status_rules,
        sync_public_in_service = hk_numbers.sync.public_in_service,
        sync_listed_in_service = hk_numbers.sync.listed_in_service,
        sync_public_bytes = hk_numbers.sync.public_bytes,
        sync_listed_bytes = hk_numbers.sync.listed_bytes,
        sync_peer_bytes = hk_numbers.sync.peer_bytes,
        sync_request_charge_bytes = state.hk.sync_charge(),
        sync_largest_answer_bytes = hk_numbers.sync_estimate,
        "HK p2p: the check before relay, the stall rule, the sync server's budget and the \
         status rules of sync in effect"
    );

    // HK: one entry per configured persistent address, for the line that names an address
    // without an admitted connection.
    let mut hk_persistent = vec![hk_gate::HkWithout::default(); config.persistent_peers.len()];

    // HK: a connection that has not identified is kept open by the swarm's idle timeout
    // alone, so that timeout has to be longer than both identify deadlines.
    if !hk_gate::hk_idle_timeout_covers_deadlines(config.idle_connection_timeout) {
        warn!(
            idle_connection_timeout_secs = config.idle_connection_timeout.as_secs(),
            identify_secs_other = hk_gate::HK_IDENTIFY_TICKS_OTHER,
            "The idle connection timeout is not longer than the identify deadline: a connection \
             may be closed as idle before it has identified"
        );
    }

    if let Err(e) = swarm.listen_on(config.listen_addr.clone()) {
        error!("Error listening on {}: {e}", config.listen_addr);
        return;
    }

    if config.enable_consensus {
        if let Err(e) = pubsub::subscribe(
            &mut swarm,
            config.pubsub_protocol,
            Channel::consensus(),
            config.channel_names,
        ) {
            error!("Error subscribing to consensus channels: {e}");
            return;
        };
    }

    if config.enable_sync {
        if let Err(e) = pubsub::subscribe(
            &mut swarm,
            PubSubProtocol::Broadcast,
            &[Channel::Sync],
            config.channel_names,
        ) {
            error!("Error subscribing to Sync channel: {e}");
            return;
        };
    }

    // Timer to periodically try reconnecting to persistent peers
    // TODO: Using 1 second for now, for faster reconnection during testing
    // Maybe adjust via config in the future
    let mut persistent_peer_timer = tokio::time::interval(std::time::Duration::from_secs(1));

    loop {
        let result = tokio::select! {
            event = swarm.select_next_some() => {
                handle_swarm_event(event, &config, &metrics, &mut swarm, &mut state, &tx_event).await
            }

            Some(connection_data) = state.discovery.controller.dial.recv(), if state.discovery.can_dial() => {
                state.discovery.dial_peer(&mut swarm, connection_data);
                ControlFlow::Continue(())
            }

            Some(request_data) = state.discovery.controller.peers_request.recv(), if state.discovery.can_peers_request() => {
                state.discovery.peers_request_peer(&mut swarm, request_data);
                ControlFlow::Continue(())
            }

            Some(request_data) = state.discovery.controller.connect_request.recv(), if state.discovery.can_connect_request() => {
                state.discovery.connect_request_peer(&mut swarm, request_data);
                ControlFlow::Continue(())
            }

            Some((peer_id, connection_id)) = state.discovery.controller.close.recv(), if state.discovery.can_close() => {
                state.discovery.close_connection(&mut swarm, peer_id, connection_id);
                ControlFlow::Continue(())
            }

            Some(ctrl) = rx_ctrl.recv() => {
                handle_ctrl_msg(&mut swarm, &mut state, &config, ctrl).await
            }

            _ = persistent_peer_timer.tick() => {
                // Periodically attempt to dial bootstrap nodes
                state.discovery.dial_bootstrap_nodes(&swarm);

                // HK: the loop's own clock counts this tick. The interval keeps the
                // library's default for missed ticks; the clock counts no time for a tick
                // that comes after a time without ticks, and next to none for the ticks
                // that are made up at once after it.
                let hk_ticks = state.hk_clock.observe(Instant::now());
                let hk_loop_time = state.hk_clock.instant();
                HK_LOOP_TICKS.store(hk_ticks, std::sync::atomic::Ordering::Relaxed);

                // HK: no response channel waits for a reply longer than its age limit.
                hk_sweep_sync_channels(&mut state, hk_loop_time);

                // HK: the connections that have not identified within their time.
                hk_sweep_unidentified(&mut swarm, &mut state, hk_ticks);

                // HK: the class of every peer the sync rules know of, as it is now.
                hk_refresh_sync_classes(&mut state);

                // HK: the peers for which gossip messages wait and that take none.
                hk_sweep_stalled(&mut swarm, &mut state, hk_ticks);

                // HK: a configured persistent address without an admitted connection, and
                // a peer this node dials that is connected and not admitted.
                hk_watch_persistent(&config, &state, &mut hk_persistent, hk_ticks);
                hk_watch_dialled(&mut state, hk_ticks);

                // HK: the operator's view of the peers and the counts.
                hk_publish(&swarm, &mut state);

                ControlFlow::Continue(())
            }
        };

        match result {
            ControlFlow::Continue(()) => continue,
            ControlFlow::Break(()) => break,
        }
    }
}

async fn handle_ctrl_msg(
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    config: &Config,
    msg: CtrlMsg,
) -> ControlFlow<()> {
    match msg {
        CtrlMsg::Publish(channel, data) => {
            let msg_size = data.len();
            let result = pubsub::publish(
                swarm,
                config.pubsub_protocol,
                channel,
                config.channel_names,
                data,
            );

            match result {
                Ok(()) => debug!(%channel, size = %msg_size, "Published message"),
                Err(e) => error!(%channel, "Error publishing message: {e}"),
            }

            ControlFlow::Continue(())
        }

        CtrlMsg::Broadcast(channel, data) => {
            if channel == Channel::Sync && !config.enable_sync {
                trace!("Ignoring broadcast message to Sync channel: Sync not enabled");
                return ControlFlow::Continue(());
            }

            // HK: what this node sends on the carrier, its own sync status, is NOT gated: it
            // goes to every connected peer that subscribed there, admitted or not. The gate
            // of this crate covers what is RECEIVED on the carrier (`handle_broadcast_event`).
            let msg_size = data.len();
            let result = pubsub::publish(
                swarm,
                PubSubProtocol::Broadcast,
                channel,
                config.channel_names,
                data,
            );

            match result {
                Ok(()) => debug!(%channel, size = %msg_size, "Broadcasted message"),
                Err(e) => error!(%channel, "Error broadcasting message: {e}"),
            }

            ControlFlow::Continue(())
        }

        CtrlMsg::SyncRequest(peer_id, request, reply_to) => {
            let Some(sync) = swarm.behaviour_mut().sync.as_mut() else {
                error!("Cannot request Sync from peer: Sync not enabled");
                return ControlFlow::Continue(());
            };

            let request_id = sync.send_request(peer_id.to_libp2p(), request);

            if let Err(e) = reply_to.send(request_id) {
                error!(%peer_id, "Error sending Sync request: {e}");
            }

            ControlFlow::Continue(())
        }

        CtrlMsg::SyncReply(request_id, data) => {
            let Some(sync) = swarm.behaviour_mut().sync.as_mut() else {
                error!("Cannot send Sync response to peer: Sync not enabled");
                return ControlFlow::Continue(());
            };

            // HK: a reply may come for a request whose channel is gone already (the request
            // failed, its channel waited its age limit, or no connection of its peer is
            // left). It is dropped; the line is limited.
            //
            // HK: the engine's reply is where a request of a peer this node does not dial
            // leaves the requests in service, and where what it was charged is corrected to
            // the bytes of the reply. That holds as well for a request that failed while
            // its channel waited, or whose peer has no connection left: its reply can no
            // longer be sent, and it is charged the bytes of that reply. For a request
            // that this node ended, or whose age limit has passed, nothing is left to
            // correct.
            state.hk.sync_replied(&request_id, data.len() as u64);
            state.hk.release_sync(&request_id);
            let Some(channel) = state.sync_channels.remove(&request_id) else {
                if let Some(held_back) = HK_LINE_REPLY_WITHOUT_REQUEST.admit() {
                    warn!(
                        %request_id,
                        held_back, "Received a Sync reply for a request that is no longer held"
                    );
                }
                return ControlFlow::Continue(());
            };

            let result = sync.send_response(channel, data);

            match result {
                Ok(()) => debug!(%request_id, "Replied to Sync request"),
                Err(e) => error!(%request_id, "Error replying to Sync request: {e}"),
            }

            ControlFlow::Continue(())
        }

        CtrlMsg::Shutdown => ControlFlow::Break(()),
    }
}

async fn handle_swarm_event(
    event: SwarmEvent<NetworkEvent>,
    config: &Config,
    metrics: &Metrics,
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    tx_event: &mpsc::Sender<Event>,
) -> ControlFlow<()> {
    if let SwarmEvent::Behaviour(NetworkEvent::GossipSub(e)) = &event {
        metrics.record(e);
    } else if let SwarmEvent::Behaviour(NetworkEvent::Identify(e)) = &event {
        metrics.record(e.as_ref());
    }

    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            debug!(%address, "Node is listening");

            if let Err(e) = tx_event.send(Event::Listening(address)).await {
                error!("Error sending listening event to handle: {e}");
                return ControlFlow::Break(());
            }
        }

        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            num_established,
            ..
        } => {
            trace!("Connected to {peer_id} with connection id {connection_id}",);

            // HK peer table: who, which way, from where (before discovery consumes the endpoint).
            let (direction, remote_addr) = match &endpoint {
                libp2p::core::ConnectedPoint::Dialer { address, .. } => ("outbound", address.to_string()),
                libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } => {
                    ("inbound", send_back_addr.to_string())
                }
            };
            hk_peer_connected(&peer_id, direction, remote_addr, num_established.get() as usize);

            // HK: the source address of an inbound connection, as the limiter keys it.
            let (hk_inbound, hk_addr) = match &endpoint {
                libp2p::core::ConnectedPoint::Dialer { .. } => (false, None),
                libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } => {
                    (true, hk_limits::AddrKey::of_multiaddr(send_back_addr))
                }
            };

            state
                .discovery
                .handle_connection(swarm, peer_id, connection_id, endpoint);

            // HK: the connection has its time to identify from this tick on.
            state.hk.connection_established(
                connection_id,
                peer_id,
                hk_inbound,
                hk_addr,
                state.hk_clock.ticks(),
            );

            // HK: a peer that stands admitted keeps as many connections as discovery keeps
            // for its peer id, and one more may be established so that it can identify
            // and take the place of the oldest kept one. A connection beyond that one is
            // closed here, at once and before it identifies, while the gossip gate is on;
            // with the gate off it is counted and stays.
            let hk_class_now = hk_class(&state.discovery, &peer_id);
            let hk_most = hk_gate::hk_connections_per_peer(
                hk_class_now,
                config.discovery.max_connections_per_peer,
                !state.discovery.is_enabled(),
            );
            let hk_extra = state.hk.extra_connection(&connection_id, hk_most);
            if hk_extra != hk_gate::HkExtra::Within {
                let hk_closed = hk_extra == hk_gate::HkExtra::Close;

                if let Some(held_back) = HK_LINE_EXTRA_CONNECTION.admit() {
                    info!(
                        peer = %peer_id,
                        %connection_id,
                        class = hk_class_now.name(),
                        most = hk_most,
                        closed = hk_closed,
                        inbound = hk_inbound,
                        held_back,
                        "A connection was established for a peer that stands admitted, \
                         beyond the number its peer id keeps and the one that may take the \
                         place of an old one: it is counted, and closed at once unless the \
                         gossip gate is off. The peer opened it when inbound is true; \
                         otherwise this node dialled it. No action unless the peer opened \
                         it and is a node you operate: then check that only one node runs \
                         with its key"
                    );
                }

                if hk_closed {
                    let _ = swarm.close_connection(connection_id);
                }
            }

            // HK: a connection is marked in the limiter only once it has itself identified
            // (`hk_admit`); until then it stays in the limiter's total and in the count of
            // its address, also when its peer stands admitted. Discovery reads the dialled
            // peers from our own dials, so after a dial of ours is answered the class of
            // every admitted peer is read again, and the marks of its identified
            // connections follow it.
            if hk_inbound {
                hk_mark_peer(swarm, state, &peer_id);
            } else {
                hk_mark_all(swarm, state);
            }

            // HK: and the sync rules are given every class that changed by it.
            hk_refresh_sync_classes(state);
        }

        SwarmEvent::OutgoingConnectionError {
            connection_id,
            peer_id,
            error,
            ..
        } => {
            // HK: the line carries the class of the peer that was dialled. A dial at a
            // configured persistent address, and a dial of a peer this node dials or lists,
            // is written through a limiter of its own, which the failed dials of other
            // peers cannot use up.
            let hk_class_dialled = hk_gate::hk_dial_class(
                peer_id
                    .as_ref()
                    .map(|peer_id| hk_class(&state.discovery, peer_id)),
                hk_gate::hk_at_persistent_address(
                    &hk_dial_addresses(&error),
                    &config.persistent_peers,
                ),
            );
            if let Some(held_back) = hk_line_dial_failed(hk_class_dialled).admit() {
                error!(
                    held_back,
                    class = hk_class_dialled.name(),
                    "Error dialing peer: {error}"
                );
            }

            state
                .discovery
                .handle_failed_connection(swarm, connection_id, error);
        }

        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            num_established,
            cause,
            ..
        } => {
            debug!(
                "SwarmEvent::ConnectionClosed: peer_id={}, connection_id={}, num_established={}",
                peer_id, connection_id, num_established
            );
            // HK: the line carries the class of the peer. The line about a peer this node
            // dials or lists is written through a limiter of its own, which the closed
            // connections of other peers cannot use up.
            let hk_class_closed = hk_class(&state.discovery, &peer_id);
            if let Some(held_back) = hk_line_connection_closed(hk_class_closed).admit() {
                if let Some(cause) = cause {
                    warn!(
                        held_back,
                        class = hk_class_closed.name(),
                        "Connection closed with {peer_id}, reason: {cause}"
                    );
                } else {
                    warn!(
                        held_back,
                        class = hk_class_closed.name(),
                        "Connection closed with {peer_id}, reason: unknown"
                    );
                }
            }

            state
                .discovery
                .handle_closed_connection(swarm, peer_id, connection_id);

            // HK: the record of this connection ends with it.
            state.hk.connection_closed(&connection_id);

            // HK peer table: drop the entry when the last connection goes.
            hk_peer_closed(&peer_id, num_established as usize);

            if num_established == 0 {
                // HK: no connection of the peer is left: the one hook releases all that is
                // kept of it. The engine hears that a peer is gone only when it was told of
                // that peer before.
                let hk_tell_engine = hk_peer_gone(swarm, state, &peer_id);

                if hk_tell_engine {
                    if let Err(e) = tx_event
                        .send(Event::PeerDisconnected(PeerId::from_libp2p(&peer_id)))
                        .await
                    {
                        error!("Error sending peer disconnected event to handle: {e}");
                        return ControlFlow::Break(());
                    }
                }
            }
        }

        SwarmEvent::Behaviour(NetworkEvent::Identify(event)) => match *event {
            identify::Event::Sent { peer_id, .. } => {
                trace!("Sent identity to {peer_id}");
            }

            identify::Event::Received {
                connection_id,
                peer_id,
                info,
            } => {
                trace!(
                    "Received identity from {peer_id}: protocol={:?}",
                    info.protocol_version
                );

                if info.protocol_version == config.protocol_names.consensus {
                    trace!(
                        "Peer {peer_id} is using compatible protocol version: {:?}",
                        info.protocol_version
                    );

                    // HK genesis-gate: a consensus-protocol peer must be on OUR genesis.
                    // If it advertises a DIFFERENT genesis digest it is an independent
                    // chain — drop the connection instead of admitting it. v0.19.10: the
                    // gate FAILS CLOSED — a peer that advertises NO HK genesis tag is
                    // dropped too (every live seat has carried the tag since v0.19.1; the
                    // grace period for pre-gate builds is over, and an untagged stranger
                    // was otherwise admitted to the consensus mesh). The gate stays inert
                    // only while OUR digest is unset.
                    if let Some(ours) = hk_our_genesis_digest() {
                        match hk_peer_genesis_digest(&info.agent_version) {
                            Some(theirs) if theirs == ours => {}
                            Some(_) => {
                                if let Some(held_back) = HK_LINE_GATE_OTHER_GENESIS.admit() {
                                    warn!(
                                        held_back,
                                        "HK genesis-gate: peer {peer_id} is on a DIFFERENT genesis \
                                         (agent={}) — refusing island chain, disconnecting",
                                        hk_log::peer_text(&info.agent_version)
                                    );
                                }
                                HK_ISLANDS_REFUSED
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                hk_gate_refused(swarm, state, &peer_id, connection_id);
                                hk_peer_closed(&peer_id, 0);
                                let _ = swarm.disconnect_peer_id(peer_id);
                                return ControlFlow::Continue(());
                            }
                            None => {
                                if let Some(held_back) = HK_LINE_GATE_NO_TAG.admit() {
                                    warn!(
                                        held_back,
                                        "HK genesis-gate: peer {peer_id} advertises no HK genesis tag \
                                         (agent={}) — the gate fails closed since v0.19.10, disconnecting",
                                        hk_log::peer_text(&info.agent_version)
                                    );
                                }
                                HK_UNTAGGED_REFUSED
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                hk_gate_refused(swarm, state, &peer_id, connection_id);
                                hk_peer_closed(&peer_id, 0);
                                let _ = swarm.disconnect_peer_id(peer_id);
                                return ControlFlow::Continue(());
                            }
                        }
                    }

                    // HK peer table: genesis tag + node version, now that identify arrived.
                    hk_peer_identified(&peer_id, &info.agent_version);

                    // HK: this connection said who it is, on our genesis: its time to identify
                    // is over.
                    state.hk.identified(&connection_id);

                    // HK: discovery places the peer: a place for a public peer, no place
                    // needed for a dialled or listed one, or no place left. A connection
                    // that is not kept is closed by discovery itself after its grace.
                    let hk_answer = state.discovery.hk_handle_new_peer(
                        swarm,
                        connection_id,
                        peer_id,
                        info.clone(),
                    );

                    match hk_gate::hk_placement(
                        hk_answer.admission,
                        state.discovery.hk_is_admitted(&peer_id),
                    ) {
                        hk_gate::HkPlacement::Inside => {
                            // HK: the peer has passed the gate. The engine is told once per
                            // admitted peer, whichever of its connections identified first
                            // and whatever was answered for an earlier one.
                            let hk_announce = hk_admit(swarm, state, &peer_id);

                            if hk_announce {
                                if let Err(e) = tx_event
                                    .send(Event::PeerConnected(PeerId::from_libp2p(&peer_id)))
                                    .await
                                {
                                    error!("Error sending peer connected event to handle: {e}");
                                    return ControlFlow::Break(());
                                }
                            }
                        }

                        hk_gate::HkPlacement::Refused => {
                            hk_pool_refused(swarm, state, &peer_id, connection_id);
                        }

                        hk_gate::HkPlacement::Outside => {}
                    }
                } else {
                    // v0.19.10: a peer on another identify protocol version is not one
                    // of ours. Until now it was only traced — and so escaped both the
                    // genesis gate and discovery's inbound cap while gossipsub and the
                    // broadcast carrier kept working on its connection. Once our
                    // genesis digest is set, drop it.
                    if hk_our_genesis_digest().is_some() {
                        if let Some(held_back) = HK_LINE_GATE_OTHER_PROTOCOL.admit() {
                            warn!(
                                held_back,
                                "Peer {peer_id} is using an incompatible protocol version {:?} \
                                 (agent={}) — disconnecting (v0.19.10: the gate fails closed)",
                                hk_log::peer_text(&info.protocol_version),
                                hk_log::peer_text(&info.agent_version)
                            );
                        }
                        HK_UNTAGGED_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        hk_gate_refused(swarm, state, &peer_id, connection_id);
                        hk_peer_closed(&peer_id, 0);
                        let _ = swarm.disconnect_peer_id(peer_id);
                        return ControlFlow::Continue(());
                    }
                    trace!(
                        "Peer {peer_id} is using incompatible protocol version: {:?}",
                        info.protocol_version
                    );
                }
            }

            // HK: identify failed on a connection. For a connection that has not identified
            // yet and whose peer this node dials, the connection is closed at once and
            // discovery dials the peer again; in every other case the error is counted and
            // the connection stays (`hk_gate::hk_on_identify_error`).
            identify::Event::Error {
                connection_id,
                peer_id,
                error,
            } => {
                let hk_class_now = hk_class(&state.discovery, &peer_id);

                match state.hk.identify_error(&connection_id, hk_class_now) {
                    Some(hk_gate::HkOnError::Close) => {
                        if let Some(held_back) = HK_LINE_IDENTIFY_ERROR_CLOSED.admit() {
                            warn!(
                                peer = %peer_id,
                                %connection_id,
                                held_back,
                                "Identify failed on a connection of a peer this node dials \
                                 ({error:?}); the connection is closed and the peer is dialled \
                                 again"
                            );
                        }

                        let _ = swarm.close_connection(connection_id);
                    }

                    Some(hk_gate::HkOnError::Count) | None => {
                        if let Some(held_back) = HK_LINE_IDENTIFY_ERROR_COUNTED.admit() {
                            debug!(
                                peer = %peer_id,
                                %connection_id,
                                held_back,
                                "Identify failed on a connection ({error:?}); it is counted \
                                 and the connection stays"
                            );
                        }
                    }
                }
            }

            // Ignore other identify events
            _ => (),
        },

        SwarmEvent::Behaviour(NetworkEvent::Ping(event)) => {
            match &event.result {
                Ok(rtt) => {
                    trace!("Received pong from {} in {rtt:?}", event.peer);
                }
                Err(e) => {
                    trace!("Received pong from {} with error: {e}", event.peer);
                }
            }

            // Record metric for round-trip time sending a ping and receiving a pong
            metrics.record(&event);
        }

        SwarmEvent::Behaviour(NetworkEvent::GossipSub(event)) => {
            return handle_gossipsub_event(event, config, metrics, swarm, state, tx_event).await;
        }

        SwarmEvent::Behaviour(NetworkEvent::Broadcast(event)) => {
            return handle_broadcast_event(event, config, metrics, swarm, state, tx_event).await;
        }

        SwarmEvent::Behaviour(NetworkEvent::Sync(event)) => {
            return handle_sync_event(event, metrics, swarm, state, tx_event).await;
        }

        SwarmEvent::Behaviour(NetworkEvent::Discovery(network_event)) => {
            state.discovery.on_network_event(swarm, *network_event);
        }

        swarm_event => {
            metrics.record(&swarm_event);
        }
    }

    ControlFlow::Continue(())
}

async fn handle_gossipsub_event(
    event: gossipsub::Event,
    config: &Config,
    _metrics: &Metrics,
    swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    tx_event: &mpsc::Sender<Event>,
) -> ControlFlow<()> {
    match event {
        gossipsub::Event::Subscribed { peer_id, topic } => {
            if !Channel::has_gossipsub_topic(&topic, config.channel_names) {
                trace!("Peer {peer_id} tried to subscribe to unknown topic: {topic}");
                return ControlFlow::Continue(());
            }

            trace!("Peer {peer_id} subscribed to {topic}");
        }

        gossipsub::Event::Unsubscribed { peer_id, topic } => {
            if !Channel::has_gossipsub_topic(&topic, config.channel_names) {
                trace!("Peer {peer_id} tried to unsubscribe from unknown topic: {topic}");
                return ControlFlow::Continue(());
            }

            trace!("Peer {peer_id} unsubscribed from {topic}");
        }

        gossipsub::Event::Message {
            propagation_source,
            message_id,
            message,
            ..
        } => {
            let hk_channel =
                Channel::from_gossipsub_topic_hash(&message.topic, config.channel_names);
            let hk_kind = hk_channel.map(HkKind::of_channel);
            let hk_check_on = state.hk.numbers().relay_check;

            // HK: THE VERDICT. Every message the gossip crate hands to this crate comes
            // through this arm (`handle_swarm_event` passes every gossip event on, and no
            // other arm takes a message). What follows for it is decided here, by one
            // function that answers for every message, and it is carried out right below,
            // before anything that can return or wait. With the check switched off a
            // message with a source on one of our channels is handed on: no check runs and
            // no budget is touched. With it on, the budgets of the delivering peer are
            // asked first, and the shape check, which reads the whole frame, runs only for
            // a message inside them. A shape check that panics has given no answer: the
            // message is ignored like one of a wrong shape, and that is kept here to be
            // counted and said apart.
            let mut hk_shape_panicked = false;
            let hk_verdict = {
                let hk_own = message.source == Some(propagation_source);
                let hk_class_now = hk_class(&state.discovery, &propagation_source);
                let hk_bytes = message.data.as_slice();
                let hk_now = Instant::now();
                let hk_now_tick = state.hk_clock.ticks();
                let hk_book = &mut state.hk;
                let hk_panicked = &mut hk_shape_panicked;

                hk_gate::hk_relay_decide(
                    hk_check_on,
                    message.source.is_some(),
                    hk_channel.is_some(),
                    || match hk_channel {
                        Some(channel) => {
                            let hk_shape = hk_gate::hk_shape_answer(
                                HK_RELAY_SHAPE.get().copied(),
                                channel,
                                hk_bytes,
                            );
                            *hk_panicked = hk_shape == hk_gate::HkShape::Panicked;
                            hk_shape == hk_gate::HkShape::Passes
                        }
                        None => false,
                    },
                    || {
                        hk_book.relay_budget(
                            &propagation_source,
                            hk_class_now,
                            hk_own,
                            hk_bytes.len(),
                            hk_now,
                            hk_now_tick,
                        )
                    },
                )
            };
            let hk_act = hk_gate::hk_relay_act(hk_check_on, hk_verdict);

            // HK: the one verdict of this message, given to the gossip crate exactly once
            // while the check is on: accept, and the gossip crate relays it; or ignore. The
            // id of a message ignored for a budget is then released from the cache of seen
            // messages; the id of every other ignored message stays there, and the gossip
            // crate drops a later copy of it as seen. With the check off the gossip crate
            // has relayed the message already and asks for nothing.
            let hk_acceptance = match hk_act.report {
                hk_gate::HkReport::NotAsked => None,
                hk_gate::HkReport::Accept => Some(gossipsub::MessageAcceptance::Accept),
                hk_gate::HkReport::Ignore => Some(gossipsub::MessageAcceptance::Ignore),
            };
            if let Some(hk_acceptance) = hk_acceptance {
                if let Some(hk_gossip) = swarm.behaviour_mut().gossipsub.as_mut() {
                    hk_gossip.report_message_validation_result(
                        &message_id,
                        &propagation_source,
                        hk_acceptance,
                    );
                    if hk_act.release {
                        hk_gossip.hk_release_message_id(&message_id);
                    }
                }
            }

            // HK: a message handed to the engine is counted for the peer that delivered it,
            // by its kind; with the check on, a message that is not handed on is counted
            // for that peer by its kind and by the reason. The gossip crate delivers
            // nothing of a peer outside its gate.
            if hk_act.deliver || hk_check_on {
                state
                    .hk
                    .relay_counted(&propagation_source, hk_kind, hk_verdict);
            }

            // HK: a message on which the shape check panicked is counted apart as well.
            if hk_shape_panicked {
                state.hk.shape_panicked(&propagation_source);
            }

            if !hk_act.deliver {
                match hk_verdict {
                    hk_gate::HkRelay::Shape if hk_shape_panicked => {
                        if let Some(held_back) = HK_LINE_RELAY_SHAPE_PANICKED.admit() {
                            error!(
                                peer = %propagation_source,
                                channel = hk_kind.map(HkKind::name).unwrap_or("unknown"),
                                bytes = message.data.len(),
                                held_back,
                                "The shape check of a gossip channel panicked on a message: \
                                 the message is not relayed and not handed on, and it is \
                                 counted apart; the connection stays. The fault is in this \
                                 node's own check of that channel: report this line with the \
                                 node's version"
                            );
                        }
                    }

                    hk_gate::HkRelay::Shape => {
                        if let Some(held_back) = HK_LINE_RELAY_SHAPE.admit() {
                            warn!(
                                peer = %propagation_source,
                                kind = hk_kind.map(HkKind::name).unwrap_or("unknown"),
                                bytes = message.data.len(),
                                held_back,
                                "A gossip message did not pass the shape check of its channel: \
                                 it is not relayed and not handed on, and it is counted; the \
                                 connection stays. No action unless the peer is a node you \
                                 operate: then check its release"
                            );
                        }
                    }

                    hk_gate::HkRelay::ForwardBudget
                    | hk_gate::HkRelay::LargeFramesOfPeer
                    | hk_gate::HkRelay::LargeFramesTotal => {
                        if let Some(held_back) = HK_LINE_RELAY_BUDGET.admit() {
                            info!(
                                peer = %propagation_source,
                                kind = hk_kind.map(HkKind::name).unwrap_or("unknown"),
                                budget = hk_verdict.name(),
                                bytes = message.data.len(),
                                held_back,
                                "A gossip message is above a budget of the peer that delivered \
                                 it: it is not relayed and not handed on, and it is counted; \
                                 the connection stays, and a copy that another peer delivers \
                                 is looked at anew. No action unless the peer is a node you \
                                 operate: then make it a persistent peer of this node"
                            );
                        }
                    }

                    hk_gate::HkRelay::Accept
                    | hk_gate::HkRelay::NoSource
                    | hk_gate::HkRelay::UnknownChannel => {
                        trace!(
                            "Received message {message_id} from {propagation_source} without \
                             a source or on a different channel: {}",
                            message.topic
                        );
                    }
                }

                return ControlFlow::Continue(());
            }

            // HK: only an accepted message is handed on, and an accepted message has a
            // source and a channel.
            let (Some(peer_id), Some(channel)) = (message.source, hk_channel) else {
                return ControlFlow::Continue(());
            };

            trace!(
                "Received message {message_id} from {peer_id} on channel {channel} of {} bytes",
                message.data.len()
            );

            let peer_id = PeerId::from_libp2p(&peer_id);

            let event = if channel == Channel::Liveness {
                Event::LivenessMessage(channel, peer_id, Bytes::from(message.data))
            } else {
                Event::ConsensusMessage(channel, peer_id, Bytes::from(message.data))
            };

            if let Err(e) = tx_event.send(event).await {
                error!("Error sending message to handle: {e}");
                return ControlFlow::Break(());
            }
        }

        gossipsub::Event::SlowPeer {
            peer_id,
            failed_messages,
        } => {
            trace!(
                "Slow peer detected: {peer_id}, total failed messages: {}",
                failed_messages.total()
            );

            // HK: what could not be sent to the peer is counted for it; nothing follows
            // from the count here.
            let hk_queue_full = failed_messages.total_queue_full() as u64;
            let hk_timeout = failed_messages.timeout as u64;
            state.hk.count(&peer_id, |counts| {
                counts.send_queue_full = counts.send_queue_full.saturating_add(hk_queue_full);
                counts.send_timeout = counts.send_timeout.saturating_add(hk_timeout);
            });
        }

        gossipsub::Event::GossipsubNotSupported { peer_id } => {
            trace!("Peer does not support GossipSub: {peer_id}");
        }
    }

    ControlFlow::Continue(())
}

async fn handle_broadcast_event(
    event: broadcast::Event,
    config: &Config,
    _metrics: &Metrics,
    _swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    tx_event: &mpsc::Sender<Event>,
) -> ControlFlow<()> {
    match event {
        broadcast::Event::Subscribed(peer_id, topic) => {
            if !Channel::has_broadcast_topic(&topic, config.channel_names) {
                // HK: a topic that is none of our channel names is counted when a public
                // peer names it; the connection stays. For a dialled or listed peer
                // nothing is counted.
                if hk_class(&state.discovery, &peer_id) == PeerClass::Public {
                    HK_CARRIER_FOREIGN_TOPICS
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.hk.count(&peer_id, |counts| {
                        hk_gate::bump(&mut counts.carrier_foreign_topics)
                    });
                }
                trace!("Peer {peer_id} tried to subscribe to unknown topic: {topic:?}");
                return ControlFlow::Continue(());
            }

            trace!("Peer {peer_id} subscribed to {topic:?}");
        }

        broadcast::Event::Unsubscribed(peer_id, topic) => {
            if !Channel::has_broadcast_topic(&topic, config.channel_names) {
                trace!("Peer {peer_id} tried to unsubscribe from unknown topic: {topic:?}");
                return ControlFlow::Continue(());
            }

            trace!("Peer {peer_id} unsubscribed from {topic:?}");
        }

        broadcast::Event::Received(peer_id, topic, message) => {
            let Some(channel) = Channel::from_broadcast_topic(&topic, config.channel_names) else {
                trace!("Received message from {peer_id} on different channel: {topic:?}");
                return ControlFlow::Continue(());
            };

            trace!(
                "Received message from {peer_id} on channel {channel} of {} bytes",
                message.len()
            );

            // HK (v0.19.10): when consensus runs over gossipsub, the broadcast
            // (libp2p-scatter) carrier is here only for Sync — yet it raised
            // Received for ANY topic a directly connected peer sent, with no
            // subscription check and no relay: a one-hop side door for consensus,
            // liveness and proposal-part frames that bypassed the gossipsub mesh
            // entirely. Accept only the Sync channel from it in that mode.
            if config.pubsub_protocol.is_gossipsub() && channel != Channel::Sync {
                HK_BROADCAST_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.hk.refused(&peer_id, HkKind::of_channel(channel));
                trace!(
                    "Refusing a {channel} frame from {peer_id} on the broadcast carrier: \
                     consensus runs over gossipsub, the broadcast carrier is Sync-only"
                );
                return ControlFlow::Continue(());
            }

            // HK: with the gossip gate on, a frame on the carrier is taken only from a peer
            // that passed this crate's gate; under gossip that frame is its sync status.
            // The frame of any other peer is dropped and counted. This covers what is
            // RECEIVED: this node's own status goes out on the carrier to every connected
            // peer that subscribed there, admitted or not.
            let hk_kind = HkKind::of_channel(channel);
            if !state.hk.gate(&peer_id, hk_kind) {
                if let Some(held_back) = HK_LINE_OUTSIDE_GATE.admit() {
                    debug!(
                        peer = %peer_id,
                        kind = hk_kind.name(),
                        held_back,
                        "Dropped a frame of a peer that has not passed the gate"
                    );
                }
                return ControlFlow::Continue(());
            }

            // HK: counted for the peer by its kind. The engine keeps a peer of which it
            // took a status until it hears that the peer is gone, so the peer is one the
            // engine was told of from here on.
            state.hk.accepted(&peer_id, hk_kind);
            if hk_kind == HkKind::SyncStatus {
                state.hk.engine_told(&peer_id);

                // HK: the sync rules have the class of a peer before its first status
                // reaches the engine. An admitted peer's class was given at its admission;
                // with the gossip gate off a status is taken from a peer that is not
                // admitted, and its class is given here. Nothing is due while the status
                // rules are off.
                let hk_class_now = hk_class(&state.discovery, &peer_id);
                if let Some(class) = state.hk.sync_class_due(&peer_id, hk_class_now) {
                    hk_tell_sync(&peer_id, class);
                }
            }

            let peer_id = PeerId::from_libp2p(&peer_id);

            let event = if channel == Channel::Liveness {
                Event::LivenessMessage(channel, peer_id, message)
            } else {
                Event::ConsensusMessage(channel, peer_id, message)
            };

            if let Err(e) = tx_event.send(event).await {
                error!("Error sending message to handle: {e}");
                return ControlFlow::Break(());
            }
        }
    }

    ControlFlow::Continue(())
}

async fn handle_sync_event(
    event: sync::Event,
    _metrics: &Metrics,
    _swarm: &mut swarm::Swarm<Behaviour>,
    state: &mut State,
    tx_event: &mpsc::Sender<Event>,
) -> ControlFlow<()> {
    match event {
        sync::Event::Message { peer, message, .. } => {
            match message {
                libp2p::request_response::Message::Request {
                    request_id,
                    request,
                    channel,
                } => {
                    // HK: with the gossip gate on, a sync request is taken only from a peer
                    // that passed this crate's gate. The request of any other peer is
                    // dropped before a channel is stored for it, never answered, and
                    // counted. A sync RESPONSE is always taken: this node asked for it.
                    if !state.hk.gate(&peer, HkKind::SyncRequest) {
                        if let Some(held_back) = HK_LINE_OUTSIDE_GATE.admit() {
                            debug!(
                                %peer,
                                kind = HkKind::SyncRequest.name(),
                                held_back,
                                "Dropped a frame of a peer that has not passed the gate"
                            );
                        }
                        return ControlFlow::Continue(());
                    }

                    // HK: the sync server's budget. A request of a peer this node dials is
                    // always taken. A request of any other peer is taken only inside the
                    // requests in service and the answer bytes of its class and, for a
                    // public peer, of the peer itself; it is charged here with an estimate,
                    // one part in `hk_gate::HK_SYNC_CHARGE_PARTS` of the answer bytes one
                    // public peer has per ten seconds (`hk_gate::HkBook::sync_charge`),
                    // which stands until the engine's reply shows the true size. A request
                    // above a budget is dropped before a channel is stored for it, never
                    // answered, and counted.
                    let hk_class_now = hk_class(&state.discovery, &peer);
                    let hk_served =
                        state
                            .hk
                            .sync_admit(request_id, &peer, hk_class_now, Instant::now());
                    if !hk_served.serves() {
                        state.hk.refused(&peer, HkKind::SyncRequest);
                        if let Some(held_back) = HK_LINE_SYNC_OVER_BUDGET.admit() {
                            info!(
                                %peer,
                                budget = hk_served.name(),
                                held_back,
                                "Dropped a Sync request above the budget for peers this node \
                                 does not dial; it is not answered and its sender asks again \
                                 by its own timer. No action unless the peer is a node you \
                                 operate: then make it a persistent peer of this node"
                            );
                        }
                        return ControlFlow::Continue(());
                    }

                    // HK: the map of waiting channels is bounded. A request that arrives
                    // while it is full of younger channels is dropped, never answered.
                    // The channel is put in at the time of the loop's own clock.
                    let hk_loop_time = state.hk_clock.instant();
                    if state
                        .sync_channels
                        .insert(request_id, channel, hk_loop_time)
                        .is_err()
                    {
                        // HK: the request is not served: what it was charged is given back.
                        state.hk.sync_cancel(&request_id);
                        state.hk.refused(&peer, HkKind::SyncRequest);
                        HK_SYNC_REQUESTS_DROPPED_FULL
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Some(held_back) = HK_LINE_SYNC_CHANNELS_FULL.admit() {
                            warn!(
                                held_back,
                                "Dropped a Sync request from {peer}: {HK_SYNC_CHANNELS_MAX} \
                                 requests wait for a reply"
                            );
                        }
                        return ControlFlow::Continue(());
                    }

                    // HK: the channel is the peer's until its reply, its failure, its age
                    // limit, or the end of the peer's last connection. The age of the
                    // request is counted from the time its channel was stored.
                    state.hk.hold_sync_since(request_id, peer, hk_loop_time);
                    state.hk.accepted(&peer, HkKind::SyncRequest);

                    let _ = tx_event
                        .send(Event::Sync(sync::RawMessage::Request {
                            request_id,
                            peer: PeerId::from_libp2p(&peer),
                            body: request.0,
                        }))
                        .await
                        .map_err(|e| {
                            error!("Error sending Sync request to handle: {e}");
                        });
                }

                libp2p::request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    state.hk.accepted(&peer, HkKind::SyncResponse);

                    let _ = tx_event
                        .send(Event::Sync(sync::RawMessage::Response {
                            request_id,
                            peer: PeerId::from_libp2p(&peer),
                            body: response.0,
                        }))
                        .await
                        .map_err(|e| {
                            error!("Error sending Sync response to handle: {e}");
                        });
                }
            }

            ControlFlow::Continue(())
        }

        // HK: a request whose response is sent, or that failed, holds no channel any more.
        sync::Event::ResponseSent { request_id, .. } => {
            state.sync_channels.remove(&request_id);
            state.hk.release_sync(&request_id);
            ControlFlow::Continue(())
        }

        sync::Event::OutboundFailure { .. } => ControlFlow::Continue(()),

        // HK: a request that fails while its response channel still waits is still served
        // by the engine: its requester closed the connection, or the time the transport
        // gives a request has passed. Its channel is dropped; the request stays among the
        // requests in service and stays charged until the engine's reply or the end of its
        // age (`hk_gate::HkBook::sync_failed`). A failure that is reported for a request
        // whose channel this node took away before changes nothing more.
        sync::Event::InboundFailure { request_id, .. } => {
            let hk_waited = state.sync_channels.remove(&request_id).is_some();
            state.hk.sync_failed(&request_id, hk_waited);
            ControlFlow::Continue(())
        }
    }
}

pub trait PeerIdExt {
    fn to_libp2p(&self) -> libp2p::PeerId;
    fn from_libp2p(peer_id: &libp2p::PeerId) -> Self;
}

impl PeerIdExt for PeerId {
    fn to_libp2p(&self) -> libp2p::PeerId {
        libp2p::PeerId::from_bytes(&self.to_bytes()).expect("valid PeerId")
    }

    fn from_libp2p(peer_id: &libp2p::PeerId) -> Self {
        Self::from_bytes(&peer_id.to_bytes()).expect("valid PeerId")
    }
}

/// HK: the rules of this crate's gate, of the time a connection has to identify, and of the
/// counts by peer and kind.
///
/// Everything here is decided on values that are passed in: a peer class, a tick count, a
/// switch. Nothing here holds a swarm or reads a clock. The swarm loop keeps one
/// [`hk_gate::HkBook`] and one [`hk_gate::HkLoopClock`] and carries out what they answer.
pub mod hk_gate {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::hash::Hash;
    use std::time::{Duration, Instant};

    use malachitebft_discovery::HkAdmission;

    use crate::hk_limits::{AddrKey, PeerClass, TimedMap};
    use crate::Channel;

    /// The period of the swarm loop's timer: one tick.
    pub const HK_TICK: Duration = Duration::from_secs(1);

    /// The longest time between two ticks that counts as time the loop ran. After a longer
    /// time without a tick the loop's clock counts nothing for that time.
    pub const HK_TICK_MAX_STEP: Duration = Duration::from_secs(2);

    /// The ticks a connection has to identify when its peer is one this node dials.
    pub const HK_IDENTIFY_TICKS_DIALLED: u64 = 10;

    /// The ticks every other connection has to identify, that of a listed peer included:
    /// this node does not dial a listed peer.
    pub const HK_IDENTIFY_TICKS_OTHER: u64 = 30;

    /// The number of message kinds: the length of the counts by kind.
    pub const HK_KINDS: usize = 6;

    // -----------------------------------------------------------------------
    // The loop's own clock
    // -----------------------------------------------------------------------

    /// The clock of the swarm loop. It counts the ticks of the loop's one-second timer that
    /// the loop observed, and no other time.
    ///
    /// At each tick the clock takes the time since the tick before. A time of at most
    /// [`HK_TICK_MAX_STEP`] is counted; whole ticks of it are added to the count and the
    /// rest is carried to the next tick. A longer time means that the loop did not run: it
    /// counts for nothing. The ticks that a timer makes up at once after such a time lie
    /// next to no time apart, so they count for next to nothing as well.
    ///
    /// An age measured on this clock is the time during which the loop ran and could take
    /// what its peers sent. A deadline on this clock is never met by a time during which
    /// the loop itself stood still.
    #[derive(Copy, Clone, Debug)]
    pub struct HkLoopClock {
        base: Instant,
        last: Option<Instant>,
        carry: Duration,
        ticks: u64,
    }

    impl HkLoopClock {
        /// A clock at tick 0. `base` is the instant that stands for tick 0 in
        /// [`HkLoopClock::instant`].
        pub fn new(base: Instant) -> Self {
            Self {
                base,
                last: None,
                carry: Duration::ZERO,
                ticks: 0,
            }
        }

        /// The loop observed a tick of its timer at `now`. Returns the ticks counted so far.
        pub fn observe(&mut self, now: Instant) -> u64 {
            if let Some(last) = self.last {
                let step = now.saturating_duration_since(last);

                if step <= HK_TICK_MAX_STEP {
                    self.carry += step;
                    while self.carry >= HK_TICK {
                        self.carry -= HK_TICK;
                        self.ticks = self.ticks.saturating_add(1);
                    }
                } else {
                    // The loop did not run for this time: nothing of it is counted.
                    self.carry = Duration::ZERO;
                }
            }

            self.last = Some(now);
            self.ticks
        }

        /// The ticks counted so far.
        pub fn ticks(&self) -> u64 {
            self.ticks
        }

        /// The instant that stands for tick 0: when the clock was made.
        pub fn base(&self) -> Instant {
            self.base
        }

        /// The time of this clock as an instant: `base` plus one second per counted tick.
        /// For a structure that keeps instants, such as the map of waiting sync channels.
        pub fn instant(&self) -> Instant {
            self.base
                .checked_add(Duration::from_secs(self.ticks))
                .unwrap_or(self.base)
        }
    }

    /// The loop's own clock beside the real time, for the operator's view.
    ///
    /// The clock counts only the time during which the loop ran, so its ticks fall behind
    /// the real time by every time the loop stood still, and they stop for good when every
    /// turn of the loop takes longer than [`HK_TICK_MAX_STEP`]. No deadline of this module
    /// is met while the ticks stand still. The two numbers side by side show it.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct HkLoopView {
        /// The ticks the loop's clock has counted: the seconds during which the loop ran.
        pub ticks: u64,
        /// The whole seconds of real time since the loop started.
        pub uptime_secs: u64,
    }

    impl HkLoopView {
        /// The seconds of real time that the loop's clock did not count.
        pub fn uncounted_secs(&self) -> u64 {
            self.uptime_secs.saturating_sub(self.ticks)
        }
    }

    /// The view of a loop that started at `started` and has counted `ticks`, read at
    /// `now`. Before a loop has started both numbers are zero.
    pub fn hk_loop_view_at(started: Option<Instant>, ticks: u64, now: Instant) -> HkLoopView {
        match started {
            Some(started) => HkLoopView {
                ticks,
                uptime_secs: now.saturating_duration_since(started).as_secs(),
            },
            None => HkLoopView::default(),
        }
    }

    /// Whether the swarm's idle connection timeout is longer than the long identify
    /// deadline. A connection that has not identified carries no gossip stream, so the idle
    /// timeout alone keeps it open until it identifies or meets its deadline.
    pub fn hk_idle_timeout_covers_deadlines(idle_connection_timeout: Duration) -> bool {
        idle_connection_timeout > Duration::from_secs(HK_IDENTIFY_TICKS_OTHER + 1)
    }

    // -----------------------------------------------------------------------
    // The switches, the classes and the decisions
    // -----------------------------------------------------------------------

    /// The operator's switches, as the swarm loop read them once at its start.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkSwitches {
        /// The gossip gate. On: only a peer that passed this crate's gate exists for gossip
        /// and sync, and a connection of a peer this node dials is closed when it does not
        /// identify in time. Off: every peer is served from its first connection, nothing is
        /// dropped for the gate, and the deadlines and the connections beyond a peer's number only count.
        pub gate: bool,
        /// Whether a connection of a public peer that passed the long identify deadline is
        /// closed. Off: it is counted and stays open, unless its peer stands admitted on
        /// another connection: such a connection is closed at its deadline whatever this
        /// switch says, while the gossip gate is on.
        pub close_at_long_deadline: bool,
    }

    impl Default for HkSwitches {
        fn default() -> Self {
            Self {
                gate: true,
                close_at_long_deadline: false,
            }
        }
    }

    /// The class of a peer from what discovery says of it. A peer that is both dialled and
    /// listed is dialled.
    pub fn hk_class_of(dialled: bool, listed: bool) -> PeerClass {
        if dialled {
            PeerClass::Dialled
        } else if listed {
            PeerClass::Listed
        } else {
            PeerClass::Public
        }
    }

    /// The ticks a connection of a peer of this class has to identify.
    pub const fn hk_identify_ticks(class: PeerClass) -> u64 {
        match class {
            PeerClass::Dialled => HK_IDENTIFY_TICKS_DIALLED,
            PeerClass::Listed | PeerClass::Public => HK_IDENTIFY_TICKS_OTHER,
        }
    }

    /// What follows for a connection that has not identified.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkLate {
        /// The connection is inside its time.
        Wait,
        /// The connection passed its time: it is counted and stays open.
        Count,
        /// The connection passed its time: it is closed, and no address cools down. Its
        /// peer is one this node dials, which discovery dials again, or one that stands
        /// admitted on another connection.
        Close,
        /// The connection passed its time: it is closed and its source address cools down.
        CloseAndCool,
    }

    /// What follows for a connection that has not identified, `age_ticks` ticks after it
    /// was established.
    ///
    /// A connection is inside its time while no more than its number of ticks have been
    /// observed since it was established: the first tick may follow the connection at
    /// once, so only one tick more than that number says that the whole time has passed.
    ///
    /// Past its time:
    /// - a connection of a peer this node dials is closed, when the gossip gate is on;
    /// - a connection of a listed peer is counted, never closed;
    /// - a connection of a public peer is counted; it is closed, and its address cools,
    ///   only when the gossip gate is on and the long deadline's own switch is on.
    pub fn hk_late_to_identify(class: PeerClass, age_ticks: u64, switches: HkSwitches) -> HkLate {
        if age_ticks <= hk_identify_ticks(class) {
            return HkLate::Wait;
        }

        match class {
            PeerClass::Dialled if switches.gate => HkLate::Close,
            PeerClass::Public if switches.gate && switches.close_at_long_deadline => {
                HkLate::CloseAndCool
            }
            PeerClass::Dialled | PeerClass::Listed | PeerClass::Public => HkLate::Count,
        }
    }

    /// [`hk_late_to_identify`] for a connection whose peer may stand admitted on another
    /// connection (`stands_admitted`). An admitted peer keeps no connection that does not
    /// say who it is: past its time such a connection is closed while the gossip gate is
    /// on, whatever the class of the peer and whatever the switch of the long deadline
    /// says, and no address cools for it. Where [`hk_late_to_identify`] closes already,
    /// its answer stands. With the gossip gate off nothing is closed here either.
    pub fn hk_late_unidentified(
        class: PeerClass,
        age_ticks: u64,
        switches: HkSwitches,
        stands_admitted: bool,
    ) -> HkLate {
        match hk_late_to_identify(class, age_ticks, switches) {
            HkLate::Count if stands_admitted && switches.gate => HkLate::Close,
            act => act,
        }
    }

    /// The connections a peer of this class keeps for its peer id, as discovery keeps
    /// them when a connection identifies: `configured` (discovery's
    /// `max_connections_per_peer`) for a dialled or listed peer, and no more than
    /// `HK_POOL_CONNECTIONS_PER_PEER` of them for a peer that holds a place for public
    /// peers. `places` says whether places are given at all: they are not while
    /// discovery is enabled, and every peer then keeps `configured`.
    pub fn hk_connections_per_peer(class: PeerClass, configured: usize, places: bool) -> usize {
        match class {
            PeerClass::Public if places => {
                configured.min(malachitebft_discovery::HK_POOL_CONNECTIONS_PER_PEER)
            }
            PeerClass::Dialled | PeerClass::Listed | PeerClass::Public => configured,
        }
    }

    /// The connections a peer that stands admitted may have established above the number
    /// its peer id keeps ([`hk_connections_per_peer`]): one. That one can identify, and
    /// discovery then lets the oldest kept connection of the id go for it, so a connection
    /// that carries nothing any more keeps no peer out. When it does not identify it is
    /// closed at its deadline ([`hk_late_unidentified`]); a connection beyond it is closed
    /// at once ([`HkBook::extra_connection`]).
    pub const HK_CONNECTION_HEADROOM: usize = 1;

    /// What follows for a connection that was established for a peer that may stand
    /// admitted already ([`HkBook::extra_connection`]).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkExtra {
        /// Nothing: the peer does not stand admitted, or the connection is inside the
        /// number its peer id keeps and the one of headroom.
        Within,
        /// The connection is beyond the number of its peer id and the one of headroom: it
        /// is counted and stays, because the gossip gate is off.
        Count,
        /// The connection is beyond the number of its peer id and the one of headroom: it
        /// is counted and closed at once.
        Close,
    }

    /// Whether the lines about a peer of this class are written through a limiter of
    /// their own: for a peer this node dials or lists. The lines about public peers share
    /// one limiter and cannot hold these back.
    pub fn hk_line_of_its_own(class: PeerClass) -> bool {
        class != PeerClass::Public
    }

    /// The class under which the line of a failed dial is written. A dial at a configured
    /// persistent address is a dial of a peer this node dials, also before any peer has
    /// answered there; every other dial has the class of the peer that was dialled, and a
    /// dial without a known peer is public.
    pub fn hk_dial_class(peer_class: Option<PeerClass>, at_persistent_address: bool) -> PeerClass {
        if at_persistent_address {
            PeerClass::Dialled
        } else {
            peer_class.unwrap_or(PeerClass::Public)
        }
    }

    /// `address` without a peer id in it.
    pub fn hk_address_without_peer_id(address: &libp2p::Multiaddr) -> libp2p::Multiaddr {
        address
            .iter()
            .filter(|protocol| !matches!(protocol, libp2p::core::multiaddr::Protocol::P2p(_)))
            .collect()
    }

    /// Whether one of the addresses a dial went to is one of the configured persistent
    /// addresses. Two addresses are the same when they differ only in a peer id.
    pub fn hk_at_persistent_address(
        dialled: &[libp2p::Multiaddr],
        persistent: &[libp2p::Multiaddr],
    ) -> bool {
        dialled.iter().any(|address| {
            let address = hk_address_without_peer_id(address);
            persistent
                .iter()
                .any(|configured| hk_address_without_peer_id(configured) == address)
        })
    }

    /// What follows an identify error on a connection that has not identified.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkOnError {
        /// The error is counted and the connection stays; its deadline decides.
        Count,
        /// The connection is closed at once; discovery dials the peer again.
        Close,
    }

    /// What follows an identify error on a connection that has not identified: closed at
    /// once when its peer is one this node dials and the gossip gate is on, counted in
    /// every other case.
    pub fn hk_on_identify_error(class: PeerClass, switches: HkSwitches) -> HkOnError {
        if class == PeerClass::Dialled && switches.gate {
            HkOnError::Close
        } else {
            HkOnError::Count
        }
    }

    /// Where a peer stands after one of its connections identified on our genesis and
    /// discovery answered for it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkPlacement {
        /// The peer has passed the gate: it holds a place, or it needs none.
        Inside,
        /// The peer got no place. Discovery closes the connection after its grace.
        Refused,
        /// Discovery named a standing that its own places do not confirm: nobody is
        /// admitted and nothing else follows.
        Outside,
    }

    /// Where a peer stands. `admission` is discovery's answer for the connection that
    /// identified; `stands_admitted` is what discovery's places and its dialled and listed
    /// peers say of the peer (`Discovery::hk_is_admitted`).
    pub fn hk_placement(admission: HkAdmission, stands_admitted: bool) -> HkPlacement {
        match admission {
            HkAdmission::Refused => HkPlacement::Refused,
            HkAdmission::Admitted | HkAdmission::Exempt if stands_admitted => HkPlacement::Inside,
            HkAdmission::Admitted | HkAdmission::Exempt => HkPlacement::Outside,
        }
    }

    /// Whether the source address of an inbound connection cools down after its peer was
    /// refused a place, was refused by the genesis gate, or was closed at the long
    /// deadline: for a public peer only, never for a dialled or listed one.
    pub fn hk_cools_after_refusal(class: PeerClass) -> bool {
        class == PeerClass::Public
    }

    /// The peer ids among `entries`, and the entries that are no peer id, each cleaned for
    /// a log line. Space around an entry is not part of it.
    pub fn hk_parse_peer_ids<S: AsRef<str>>(
        entries: &[S],
    ) -> (HashSet<libp2p::PeerId>, Vec<String>) {
        let mut ids = HashSet::new();
        let mut left_out = Vec::new();

        for entry in entries {
            let text = entry.as_ref().trim();
            match text.parse::<libp2p::PeerId>() {
                Ok(id) => {
                    ids.insert(id);
                }
                Err(_) => left_out.push(crate::hk_log::peer_text(text)),
            }
        }

        (ids, left_out)
    }

    /// Takes the response channels of `requests` out of the map of waiting channels.
    /// Returns how many were there.
    pub fn hk_release_channels<R: Eq + Hash, V>(
        channels: &mut TimedMap<R, V>,
        requests: &[R],
    ) -> usize {
        let mut released = 0;
        for request in requests {
            if channels.remove(request).is_some() {
                released += 1;
            }
        }
        released
    }

    // -----------------------------------------------------------------------
    // The counts
    // -----------------------------------------------------------------------

    /// The kinds of message this crate tells apart.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub enum HkKind {
        /// A message on the consensus channel.
        Consensus,
        /// A message on the channel of proposal parts.
        ProposalParts,
        /// A message on the liveness channel.
        Liveness,
        /// A sync status: a message on the sync channel.
        SyncStatus,
        /// A sync request.
        SyncRequest,
        /// A sync response.
        SyncResponse,
    }

    impl HkKind {
        /// Every kind, in the order of [`HkKind::index`].
        pub const ALL: [HkKind; HK_KINDS] = [
            HkKind::Consensus,
            HkKind::ProposalParts,
            HkKind::Liveness,
            HkKind::SyncStatus,
            HkKind::SyncRequest,
            HkKind::SyncResponse,
        ];

        /// The place of this kind in a count by kind.
        pub const fn index(self) -> usize {
            match self {
                Self::Consensus => 0,
                Self::ProposalParts => 1,
                Self::Liveness => 2,
                Self::SyncStatus => 3,
                Self::SyncRequest => 4,
                Self::SyncResponse => 5,
            }
        }

        /// A short name of this kind, for a field name or a log line.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Consensus => "consensus",
                Self::ProposalParts => "proposal_parts",
                Self::Liveness => "liveness",
                Self::SyncStatus => "sync_status",
                Self::SyncRequest => "sync_request",
                Self::SyncResponse => "sync_response",
            }
        }

        /// The kind of a message on a pubsub channel.
        pub fn of_channel(channel: Channel) -> Self {
            match channel {
                Channel::Consensus => Self::Consensus,
                Channel::ProposalParts => Self::ProposalParts,
                Channel::Liveness => Self::Liveness,
                Channel::Sync => Self::SyncStatus,
            }
        }
    }

    /// Counts for one peer, or for all peers together. These are numbers to read: no
    /// connection is closed and nothing is dropped because a count reached a value.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct HkPeerCounts {
        /// Messages handed to the engine, by kind ([`HkKind::index`]). A gossip message is
        /// counted for the peer that delivered it.
        pub accepted: [u64; HK_KINDS],
        /// Messages refused by a rule of this crate other than the gate, by kind.
        pub refused: [u64; HK_KINDS],
        /// Messages dropped by this crate because their peer had not passed the gate, by
        /// kind: a frame on the sync carrier, a sync request.
        pub outside_gate: [u64; HK_KINDS],
        /// Connections that passed their time to identify.
        pub identify_late: u64,
        /// Of those, the connections that were closed for it.
        pub identify_late_closed: u64,
        /// Identify errors on a connection of the peer.
        pub identify_errors: u64,
        /// Of those, the errors for which the connection was closed.
        pub identify_error_closed: u64,
        /// Connections that identified on our genesis and got no place.
        pub pool_refused: u64,
        /// Connections that were established while the peer stood admitted and were
        /// beyond the number of its peer id and the one of headroom.
        pub connections_over_bound: u64,
        /// Of those, the connections that were closed for it, at once.
        pub connections_over_bound_closed: u64,
        /// Subscriptions of a public peer on the sync carrier to a topic that is none of
        /// our channel names.
        pub carrier_foreign_topics: u64,
        /// Gossip entries that were not queued for the peer because its queue was full.
        pub send_queue_full: u64,
        /// Gossip entries for the peer that waited their time in its queue and were dropped.
        pub send_timeout: u64,
        /// What the gossip crate's own gate held back, as that crate counts it:
        /// subscription entries received from the peer while it was outside the gate.
        pub gossip_outside_subscriptions: u64,
        /// Messages received from the peer while it was outside the gossip crate's gate.
        pub gossip_outside_messages: u64,
        /// Control entries received from the peer while it was outside the gossip crate's
        /// gate.
        pub gossip_outside_control: u64,
        /// Entries of this node that were not queued for the peer while it was outside the
        /// gossip crate's gate.
        pub gossip_outside_sends: u64,
        /// Gossip messages the peer delivered inside its budgets that did not pass the shape
        /// check: ignored, not relayed. Each is also in `refused`, by its kind, as is every
        /// other gossip message that the check before relay ignored.
        pub relay_shape: u64,
        /// Of those, the messages on which the shape check panicked: it gave no answer, and
        /// the fault is in this node's own check, not in the message.
        pub relay_shape_panicked: u64,
        /// Gossip messages the peer forwarded above its budget of forwarded messages:
        /// ignored, not relayed, and the shape check was not run for them.
        pub relay_forward_budget: u64,
        /// Large gossip frames the peer delivered above its number per window, that of its
        /// own frames or that of the frames it forwards: ignored, not relayed, and the
        /// shape check was not run for them.
        pub relay_large_of_peer: u64,
        /// Large gossip frames a public peer delivered above the total of all public peers
        /// together per window: ignored, not relayed, and the shape check was not run for
        /// them.
        pub relay_large_total: u64,
        /// Gossip messages without a source: ignored, not relayed.
        pub relay_without_source: u64,
        /// Gossip messages on a topic that is none of our channels: ignored, not relayed.
        pub relay_unknown_channel: u64,
        /// Gossip messages of the peer's own above its rate. They were taken all the same.
        pub own_above_rate: u64,
        /// The times the peer stayed above the rate of its own messages for
        /// [`HK_OVER_RATE_TICKS`] seconds. It is counted and nothing follows from it.
        pub own_above_rate_sustained: u64,
        /// The times gossip messages waited for the peer while it took none for
        /// [`HK_STALL_TICKS_COUNTED`] seconds.
        pub stalled: u64,
        /// The times the connections of the peer, one this node dials, were closed after
        /// it took nothing for [`HK_STALL_TICKS_CLOSED`] seconds.
        pub stall_closed: u64,
        /// The times that close was due and was not carried out: its switch is off, or the
        /// connections of the peer were closed for it less than
        /// [`HK_STALL_CLOSE_AGAIN_TICKS`] seconds before.
        pub stall_close_held: u64,
        /// Sync requests of the peer dropped because the requests in service of its class
        /// were at their number. Each dropped sync request is also in `refused`.
        pub sync_over_in_service: u64,
        /// Sync requests of the peer, a public one, dropped because the peer was at its
        /// own budget of answer bytes.
        pub sync_over_peer_bytes: u64,
        /// Sync requests of the peer dropped because the peers of its class together were
        /// at their budget of answer bytes.
        pub sync_over_pool_bytes: u64,
        /// The bytes of the sync answers the engine gave for requests of the peer, while
        /// the peer was not one this node dials.
        pub sync_answer_bytes: u64,
        /// As the gossip crate counts it: published messages that were not queued for the
        /// peer because the published messages waiting for it were at their byte bound.
        pub gossip_publishes_over_bound: u64,
        /// As the gossip crate counts it: forwarded messages that were not queued for the
        /// peer because the forwarded messages waiting for it were at their byte bound.
        pub gossip_forwards_over_bound: u64,
        /// As the gossip crate counts it: connection handlers of the peer that stopped for
        /// the life of their connection.
        pub gossip_handlers_stopped: u64,
        /// As the gossip crate holds it now: the payload bytes of the published messages
        /// that wait for the peer. Not a count: it falls when the peer takes them.
        pub gossip_waiting_publish_bytes: u64,
        /// As the gossip crate holds it now: the payload bytes of the forwarded messages
        /// that wait for the peer. Not a count: it falls when the peer takes them.
        pub gossip_waiting_forward_bytes: u64,
    }

    impl HkPeerCounts {
        /// Messages of this kind handed to the engine.
        pub fn accepted_of(&self, kind: HkKind) -> u64 {
            self.accepted[kind.index()]
        }

        /// Messages of this kind refused by a rule of this crate other than the gate.
        pub fn refused_of(&self, kind: HkKind) -> u64 {
            self.refused[kind.index()]
        }

        /// Messages of this kind dropped because their peer had not passed the gate.
        pub fn outside_gate_of(&self, kind: HkKind) -> u64 {
            self.outside_gate[kind.index()]
        }
    }

    /// Adds one to a count.
    pub fn bump(count: &mut u64) {
        *count = count.saturating_add(1);
    }

    /// Sets the four counts of the gossip crate's gate to what that crate holds now.
    pub fn hk_set_gossip_outside(
        counts: &mut HkPeerCounts,
        outside: libp2p::gossipsub::HkGateCounts,
    ) {
        counts.gossip_outside_subscriptions = outside.subscriptions;
        counts.gossip_outside_messages = outside.messages;
        counts.gossip_outside_control = outside.control;
        counts.gossip_outside_sends = outside.sends;
    }

    /// What the gossip crate keeps of the queue of one peer, or of the queues of all peers
    /// together.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct HkGossipQueue {
        pub publishes_over_bound: u64,
        pub forwards_over_bound: u64,
        pub handlers_stopped: u64,
        pub waiting_publish_bytes: u64,
        pub waiting_forward_bytes: u64,
    }

    /// Sets the five numbers of the gossip crate's queues to what that crate holds now.
    pub fn hk_set_gossip_queue(counts: &mut HkPeerCounts, queue: HkGossipQueue) {
        counts.gossip_publishes_over_bound = queue.publishes_over_bound;
        counts.gossip_forwards_over_bound = queue.forwards_over_bound;
        counts.gossip_handlers_stopped = queue.handlers_stopped;
        counts.gossip_waiting_publish_bytes = queue.waiting_publish_bytes;
        counts.gossip_waiting_forward_bytes = queue.waiting_forward_bytes;
    }

    // -----------------------------------------------------------------------
    // The check before relay
    // -----------------------------------------------------------------------

    /// A gossip frame of more bytes than this is a large frame.
    pub const HK_LARGE_FRAME_BYTES: usize = 64 * 1024;

    /// The large frames taken from one public or listed delivering peer per
    /// [`HK_LARGE_FRAMES_WINDOW`]: this number of the peer's own frames, and this number of
    /// the frames it forwards. A proposer delivers two of its own per turn: its value as a
    /// part, and its value inside its signed proposal.
    pub const HK_LARGE_FRAMES_PER_PEER: usize = 4;

    /// The window of both large-frame budgets.
    pub const HK_LARGE_FRAMES_WINDOW: Duration = Duration::from_secs(10);

    /// The large frames taken from all public peers together per
    /// [`HK_LARGE_FRAMES_WINDOW`], unless the node sets another number: what two peers may
    /// deliver. The frames of a listed peer and of a peer this node dials are outside it.
    pub const HK_LARGE_FRAMES_TOTAL: usize = 8;

    /// The floor of that total: what one peer may deliver.
    pub const HK_LARGE_FRAMES_TOTAL_FLOOR: usize = 4;

    /// The rate of the messages of a public or listed peer's own, per second, and its burst.
    /// A message above it is taken all the same.
    pub const HK_OWN_PER_SECOND: u64 = 8;
    pub const HK_OWN_BURST: u64 = 32;

    /// The rate of the messages a public or listed peer forwards, per second, and its
    /// burst. A message above it is ignored.
    pub const HK_FORWARD_PER_SECOND: u64 = 8;
    pub const HK_FORWARD_BURST: u64 = 64;

    /// The ticks for which a peer stays above the rate of its own messages before that is
    /// counted once more.
    pub const HK_OVER_RATE_TICKS: u64 = 10;

    /// The total of large frames in effect for a number the node set: never below
    /// [`HK_LARGE_FRAMES_TOTAL_FLOOR`].
    pub fn hk_large_frames_total_in_effect(frames: usize) -> usize {
        frames.max(HK_LARGE_FRAMES_TOTAL_FLOOR)
    }

    /// What the check before relay answers for one gossip message.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub enum HkRelay {
        /// The message is relayed and handed to the engine.
        Accept,
        /// The message has no source.
        NoSource,
        /// The message is on a topic that is none of our channels.
        UnknownChannel,
        /// The message did not pass the shape check of its channel.
        Shape,
        /// The message was forwarded by a peer that is above its budget of forwarded
        /// messages.
        ForwardBudget,
        /// The message is a large frame above the number of its delivering peer.
        LargeFramesOfPeer,
        /// The message is a large frame of a public peer above the total of all public
        /// peers together.
        LargeFramesTotal,
    }

    impl HkRelay {
        /// Every answer.
        pub const ALL: [HkRelay; 7] = [
            HkRelay::Accept,
            HkRelay::NoSource,
            HkRelay::UnknownChannel,
            HkRelay::Shape,
            HkRelay::ForwardBudget,
            HkRelay::LargeFramesOfPeer,
            HkRelay::LargeFramesTotal,
        ];

        /// A short name of this answer, for a field of a log line.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Accept => "accept",
                Self::NoSource => "no_source",
                Self::UnknownChannel => "unknown_channel",
                Self::Shape => "shape",
                Self::ForwardBudget => "forward_budget",
                Self::LargeFramesOfPeer => "large_frames_of_peer",
                Self::LargeFramesTotal => "large_frames_total",
            }
        }

        /// Whether this answer says that the message is above a budget: of the peer that
        /// delivered it, or of all public peers together. Such a message was not read.
        pub const fn over_budget(self) -> bool {
            matches!(
                self,
                Self::ForwardBudget | Self::LargeFramesOfPeer | Self::LargeFramesTotal
            )
        }
    }

    /// The answer of the check before relay for one gossip message. It answers for every
    /// message: there is no input for which nothing is decided.
    ///
    /// A message without a source, or on a topic that is none of our channels, is not
    /// handed on, with the check on or off. With the check off every other message is
    /// accepted, and neither `budget` nor `shape` is called. With the check on `budget` is
    /// called, once, and it is called first; only a message for which it answers
    /// [`HkRelay::Accept`] is then answered by `shape`, called once. For a message above a
    /// budget `shape` is never called: the frame is not read.
    ///
    /// `budget` answers [`HkRelay::Accept`] or the budget the message is above
    /// ([`HkBook::relay_budget`]), and takes from the budgets what the message uses; a
    /// message that then does not pass `shape` has used it. `shape` answers whether the
    /// bytes have the shape of a message of their channel.
    pub fn hk_relay_decide(
        check_on: bool,
        has_source: bool,
        channel_known: bool,
        shape: impl FnOnce() -> bool,
        budget: impl FnOnce() -> HkRelay,
    ) -> HkRelay {
        if !has_source {
            return HkRelay::NoSource;
        }

        if !channel_known {
            return HkRelay::UnknownChannel;
        }

        if !check_on {
            return HkRelay::Accept;
        }

        // The budgets first: the shape check reads the whole frame, and a frame above a
        // budget is not read.
        let within = budget();
        if within != HkRelay::Accept {
            return within;
        }

        if !shape() {
            return HkRelay::Shape;
        }

        HkRelay::Accept
    }

    /// What the gossip crate is told about one message.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkReport {
        /// Nothing: the gossip crate asks for no verdict and has relayed the message.
        NotAsked,
        /// The message is accepted: the gossip crate relays it.
        Accept,
        /// The message is ignored: the gossip crate drops it and relays nothing.
        Ignore,
    }

    /// What is done with one gossip message after [`hk_relay_decide`] answered for it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkRelayAct {
        /// What the gossip crate is told.
        pub report: HkReport,
        /// Whether the id of the message is released from the gossip crate's cache of seen
        /// messages, so that a later copy is looked at anew. Only for a message that was
        /// ignored for a budget.
        pub release: bool,
        /// Whether the message is handed to the engine.
        pub deliver: bool,
    }

    /// What is done with one gossip message. With the check on the gossip crate is told
    /// exactly one verdict for every answer: accept for an accepted message, which is then
    /// handed to the engine; ignore for every other, which is not handed on. Of the ignored
    /// messages only one that is above a budget ([`HkRelay::over_budget`]) is released: it
    /// was not read, and a copy that a peer inside its budgets delivers later is looked at
    /// anew. The id of every other ignored message stays in the cache of seen messages: a
    /// message that does not pass the shape check has the same bytes whoever delivers it,
    /// and while its id is held the gossip crate drops each copy as seen, before it is
    /// read again. With the check off the gossip crate is told nothing and nothing is
    /// released; an accepted message is handed to the engine.
    pub fn hk_relay_act(check_on: bool, verdict: HkRelay) -> HkRelayAct {
        let accepted = verdict == HkRelay::Accept;

        if !check_on {
            return HkRelayAct {
                report: HkReport::NotAsked,
                release: false,
                deliver: accepted,
            };
        }

        if accepted {
            HkRelayAct {
                report: HkReport::Accept,
                release: false,
                deliver: true,
            }
        } else {
            HkRelayAct {
                report: HkReport::Ignore,
                release: verdict.over_budget(),
                deliver: false,
            }
        }
    }

    /// What the installed shape check answered for the bytes of one gossip message.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkShape {
        /// The bytes have the shape of a message of their channel, or no check is
        /// installed.
        Passes,
        /// The bytes do not have that shape.
        Fails,
        /// The check panicked: it gave no answer. For the verdict this counts as an answer
        /// of no; it is counted and said apart, because the fault is in the check.
        Panicked,
    }

    /// What the installed shape check answers for the bytes of a gossip message. While no
    /// check is installed every message passes. A panic of the check is caught here and
    /// answered as [`HkShape::Panicked`].
    pub fn hk_shape_answer(
        check: Option<fn(Channel, &[u8]) -> bool>,
        channel: Channel,
        bytes: &[u8],
    ) -> HkShape {
        match check {
            None => HkShape::Passes,
            Some(check) => match std::panic::catch_unwind(|| check(channel, bytes)) {
                Ok(true) => HkShape::Passes,
                Ok(false) => HkShape::Fails,
                Err(_) => HkShape::Panicked,
            },
        }
    }

    /// Whether the bytes of a gossip message pass the installed shape check. While no check
    /// is installed every message passes. A check that does not come to an answer counts as
    /// an answer of no ([`hk_shape_answer`] tells the two apart).
    pub fn hk_shape_passes(
        check: Option<fn(Channel, &[u8]) -> bool>,
        channel: Channel,
        bytes: &[u8],
    ) -> bool {
        hk_shape_answer(check, channel, bytes) == HkShape::Passes
    }

    /// The whole milliseconds from `then` to `now`; zero when `now` is not after `then`.
    fn hk_millis_between(then: Instant, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(then).as_millis()).unwrap_or(u64::MAX)
    }

    /// A budget of messages: a rate per second with a burst. It starts full.
    #[derive(Copy, Clone, Debug, Default)]
    pub struct HkTokens {
        /// Thousandths of a message that may be taken now.
        milli: u64,
        /// The time up to which `milli` is filled. `None` before the first take.
        filled_to: Option<Instant>,
    }

    impl HkTokens {
        /// Takes one message from the budget at `now`. Returns whether the budget had one.
        pub fn take(&mut self, now: Instant, per_second: u64, burst: u64) -> bool {
            let full = burst.saturating_mul(1_000);

            match self.filled_to {
                None => {
                    self.milli = full;
                    self.filled_to = Some(now);
                }
                Some(filled_to) => {
                    // One millisecond fills `per_second` thousandths of a message. Only
                    // whole milliseconds are counted, and the rest of the time stays for
                    // the next take.
                    let millis = hk_millis_between(filled_to, now);
                    if millis > 0 {
                        self.milli = self
                            .milli
                            .saturating_add(millis.saturating_mul(per_second))
                            .min(full);
                        self.filled_to = Some(
                            filled_to
                                .checked_add(Duration::from_millis(millis))
                                .unwrap_or(now),
                        );
                    }
                }
            }

            if self.milli >= 1_000 {
                self.milli -= 1_000;
                true
            } else {
                false
            }
        }
    }

    /// A budget of a number of takes per window of time.
    #[derive(Clone, Debug, Default)]
    pub struct HkWindow {
        /// The times of the takes that are still inside the window, oldest first.
        taken: VecDeque<Instant>,
    }

    impl HkWindow {
        /// The takes that are less than `window` old at `now`.
        pub fn held(&mut self, now: Instant, window: Duration) -> usize {
            while let Some(oldest) = self.taken.front() {
                if now.saturating_duration_since(*oldest) >= window {
                    self.taken.pop_front();
                } else {
                    break;
                }
            }

            self.taken.len()
        }

        /// Whether one more take fits at `now`: fewer than `most` takes are inside the
        /// window. Takes nothing.
        pub fn admits(&mut self, now: Instant, most: usize, window: Duration) -> bool {
            self.held(now, window) < most
        }

        /// Takes one at `now`.
        pub fn take(&mut self, now: Instant) {
            self.taken.push_back(now);
        }
    }

    /// A time during which a peer is above the rate of its own messages.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkOverRate {
        /// The tick of the first message above the rate.
        pub since_tick: u64,
        /// The tick of the latest message above the rate.
        pub last_tick: u64,
        /// The time was counted as one that lasted [`HK_OVER_RATE_TICKS`].
        pub counted: bool,
    }

    /// A message of a peer's own is above the rate at `now_tick`. Returns the time the peer
    /// is above its rate, and whether it is counted now as one that lasted
    /// [`HK_OVER_RATE_TICKS`]: once per such time. The time goes on while no tick passes
    /// without a message above the rate, and a new one starts after that.
    pub fn hk_over_rate(before: Option<HkOverRate>, now_tick: u64) -> (HkOverRate, bool) {
        let mut over = match before {
            Some(over) if now_tick.saturating_sub(over.last_tick) <= 1 => over,
            _ => HkOverRate {
                since_tick: now_tick,
                last_tick: now_tick,
                counted: false,
            },
        };

        over.last_tick = now_tick;

        let counted_now =
            !over.counted && now_tick.saturating_sub(over.since_tick) >= HK_OVER_RATE_TICKS;
        if counted_now {
            over.counted = true;
        }

        (over, counted_now)
    }

    // -----------------------------------------------------------------------
    // The peer that takes nothing
    // -----------------------------------------------------------------------

    /// The observed ticks after which a peer is counted: a published or a forwarded
    /// message waited for the peer at the first of them and waits at this one, and no
    /// entry was handed to a stream of it in between.
    pub const HK_STALL_TICKS_COUNTED: u64 = 30;

    /// The observed ticks in a row without a message waiting for a peer that end the time
    /// the peer took nothing. Shorter times without a waiting message do not end it: a
    /// message that waited its time in the queue of the peer and was dropped there leaves
    /// the queue empty until the next one comes.
    pub const HK_STALL_IDLE_TICKS: u64 = 30;

    /// The observed ticks after which the connections of a peer this node dials are closed
    /// for the same.
    pub const HK_STALL_TICKS_CLOSED: u64 = 120;

    /// The observed ticks that pass before the connections of the same peer are closed for
    /// it again.
    pub const HK_STALL_CLOSE_AGAIN_TICKS: u64 = 600;

    /// What follows for the connections of a peer that takes nothing.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkStallClose {
        /// Nothing.
        No,
        /// The connections of the peer are closed, once. Discovery dials the peer again by
        /// its own rule; no address cools down.
        Close,
        /// The close is due and is not carried out: its switch is off, or the connections
        /// of this peer were closed for it less than [`HK_STALL_CLOSE_AGAIN_TICKS`] ticks
        /// before. The connections stay.
        Held,
    }

    /// What follows for the connections of a peer of this class that took nothing for
    /// `stalled_ticks` observed ticks while messages waited for it. Only for a peer this
    /// node dials, and only from [`HK_STALL_TICKS_CLOSED`] ticks on: a close, when its
    /// switch is on and the connections of the peer were not closed for it in the last
    /// [`HK_STALL_CLOSE_AGAIN_TICKS`] ticks. A public or a listed peer is never closed
    /// here.
    pub fn hk_stall_follows(
        class: PeerClass,
        stalled_ticks: u64,
        close_on: bool,
        last_close_tick: Option<u64>,
        now_tick: u64,
    ) -> HkStallClose {
        if class != PeerClass::Dialled || stalled_ticks < HK_STALL_TICKS_CLOSED {
            return HkStallClose::No;
        }

        let closed_lately = last_close_tick
            .is_some_and(|at| now_tick.saturating_sub(at) < HK_STALL_CLOSE_AGAIN_TICKS);

        if close_on && !closed_lately {
            HkStallClose::Close
        } else {
            HkStallClose::Held
        }
    }

    /// The answer of [`HkBook::stall_observed`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkStallStep {
        /// The observed ticks for which messages waited for the peer and it took nothing.
        pub stalled_ticks: u64,
        /// The peer is counted now for [`HK_STALL_TICKS_COUNTED`] such ticks: once per such
        /// time.
        pub counted_now: bool,
        /// What follows for the connections of the peer now. [`HkStallClose::Close`] and
        /// [`HkStallClose::Held`] are each answered once per such time.
        pub close: HkStallClose,
    }

    /// A time during which messages wait for a peer and it takes nothing.
    #[derive(Copy, Clone, Debug)]
    struct StallEpisode {
        /// The number of entries handed to a stream of the peer, as it stands since the
        /// time began.
        taken: u64,
        /// The tick at which the time was first observed.
        since_tick: u64,
        /// The first of the latest ticks in a row at which nothing waited for the peer, if
        /// nothing waited at the tick before this one.
        idle_since: Option<u64>,
        counted: bool,
        held: bool,
        closed: bool,
    }

    // -----------------------------------------------------------------------
    // The sync server's budget
    // -----------------------------------------------------------------------

    /// The window of the budgets of answer bytes.
    pub const HK_SYNC_BYTES_WINDOW: Duration = Duration::from_secs(10);

    /// The largest answer of a sync request until the loop sets it from its config: the
    /// frame of a sync response as the node configures it.
    pub const HK_SYNC_ESTIMATE_DEFAULT: u64 = 32 * 1024 * 1024;

    /// A sync request that is taken is charged one part in this number of the answer bytes
    /// one public peer has per [`HK_SYNC_BYTES_WINDOW`], until its reply shows its true
    /// size ([`HkBook::sync_charge`]).
    pub const HK_SYNC_CHARGE_PARTS: u64 = 8;

    /// The numbers of the sync server's budget for requests of peers this node does not
    /// dial. Build it with `..Default::default()`, so that a number added later keeps its
    /// default.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkSyncBudget {
        /// The requests of public peers that are taken and not yet replied to, at most.
        /// A request leaves them with the engine's reply. Before that reply it leaves them
        /// only when no channel could be stored for it, so that it was never handed to the
        /// engine, or when the age limit of its channel has passed. A request that failed
        /// while its channel waited, or whose peer has no connection left, stays among
        /// them until the engine's reply or that age limit. The engine serves requests one
        /// after the other, so while it replies inside the age limit this number, with
        /// `listed_in_service`, is how many requests of peers this node does not dial a
        /// request of a dialled peer waits behind at most. The default is one more than
        /// the requests a client with the default settings sends at once.
        pub public_in_service: usize,
        /// The requests of listed peers that are taken and not yet replied to, at most.
        /// Their own number: public peers cannot use it.
        pub listed_in_service: usize,
        /// The answer bytes for all public peers together per [`HK_SYNC_BYTES_WINDOW`].
        pub public_bytes: u64,
        /// The answer bytes for all listed peers together per [`HK_SYNC_BYTES_WINDOW`].
        /// Their own share: public peers cannot use it.
        pub listed_bytes: u64,
        /// The answer bytes for one public peer per [`HK_SYNC_BYTES_WINDOW`].
        pub peer_bytes: u64,
    }

    impl HkSyncBudget {
        /// The floor of both numbers of requests in service.
        pub const FLOOR_IN_SERVICE: usize = 1;
        /// The floor of each of the three budgets of answer bytes.
        pub const FLOOR_BYTES: u64 = 1024 * 1024;

        /// These numbers with each at or above its floor, and one line for each number that
        /// was raised.
        pub fn with_floors(mut self) -> (Self, Vec<String>) {
            fn raise(lines: &mut Vec<String>, what: &str, value: &mut u64, floor: u64) {
                if *value < floor {
                    lines.push(format!(
                        "The sync server's budget: {what} = {value} is below its floor: \
                         {floor} is in effect (set {floor} or more)"
                    ));
                    *value = floor;
                }
            }

            let mut lines = Vec::new();

            let mut public_in_service = self.public_in_service as u64;
            let mut listed_in_service = self.listed_in_service as u64;
            raise(
                &mut lines,
                "requests of public peers in service",
                &mut public_in_service,
                Self::FLOOR_IN_SERVICE as u64,
            );
            raise(
                &mut lines,
                "requests of listed peers in service",
                &mut listed_in_service,
                Self::FLOOR_IN_SERVICE as u64,
            );
            self.public_in_service = self.public_in_service.max(Self::FLOOR_IN_SERVICE);
            self.listed_in_service = self.listed_in_service.max(Self::FLOOR_IN_SERVICE);

            raise(
                &mut lines,
                "answer bytes for public peers",
                &mut self.public_bytes,
                Self::FLOOR_BYTES,
            );
            raise(
                &mut lines,
                "answer bytes for listed peers",
                &mut self.listed_bytes,
                Self::FLOOR_BYTES,
            );
            raise(
                &mut lines,
                "answer bytes for one public peer",
                &mut self.peer_bytes,
                Self::FLOOR_BYTES,
            );

            (self, lines)
        }
    }

    impl Default for HkSyncBudget {
        fn default() -> Self {
            Self {
                public_in_service: 6,
                listed_in_service: 6,
                public_bytes: 64 * 1024 * 1024,
                listed_bytes: 64 * 1024 * 1024,
                peer_bytes: 32 * 1024 * 1024,
            }
        }
    }

    /// A budget of bytes per [`HK_SYNC_BYTES_WINDOW`], kept as what is owed. A charge adds
    /// to what is owed, time pays it off at the rate of the budget, and more is taken only
    /// while less than one window's budget is owed.
    #[derive(Copy, Clone, Debug, Default)]
    pub struct HkBytes {
        owed: u64,
        /// The time up to which `owed` is paid off. `None` before the first use.
        paid_to: Option<Instant>,
    }

    impl HkBytes {
        /// The bytes owed at `now`, for a budget of `per_window` bytes per window.
        pub fn owed(&mut self, now: Instant, per_window: u64) -> u64 {
            match self.paid_to {
                None => self.paid_to = Some(now),
                Some(paid_to) => {
                    // Only whole milliseconds are counted, and the rest of the time stays
                    // for the next call.
                    let millis = hk_millis_between(paid_to, now);
                    if millis > 0 {
                        let window_millis = HK_SYNC_BYTES_WINDOW.as_millis().max(1);
                        let paid = u128::from(per_window) * u128::from(millis) / window_millis;
                        self.owed = self
                            .owed
                            .saturating_sub(u64::try_from(paid).unwrap_or(u64::MAX));
                        self.paid_to = Some(
                            paid_to
                                .checked_add(Duration::from_millis(millis))
                                .unwrap_or(now),
                        );
                    }
                }
            }

            self.owed
        }

        /// Whether more is taken at `now`: less than one window's budget is owed.
        pub fn admits(&mut self, now: Instant, per_window: u64) -> bool {
            self.owed(now, per_window) < per_window
        }

        /// Adds `bytes` to what is owed.
        pub fn charge(&mut self, bytes: u64) {
            self.owed = self.owed.saturating_add(bytes);
        }

        /// Puts `sent` in the place of an earlier charge of `charged` bytes.
        pub fn correct(&mut self, charged: u64, sent: u64) {
            self.owed = self.owed.saturating_sub(charged).saturating_add(sent);
        }
    }

    /// What the sync server's budget answers for one request.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HkSyncAdmit {
        /// The request is of a peer this node dials: it is taken, and nothing is counted
        /// or charged for it.
        Exempt,
        /// The request is taken and charged.
        Taken,
        /// Dropped: the requests in service of the peer's class are at their number.
        InService,
        /// Dropped: the peer, a public one, is at its own budget of answer bytes.
        PeerBytes,
        /// Dropped: the peers of its class together are at their budget of answer bytes.
        PoolBytes,
    }

    impl HkSyncAdmit {
        /// Whether the request is handed to the engine.
        pub const fn serves(self) -> bool {
            matches!(self, Self::Exempt | Self::Taken)
        }

        /// A short name of this answer, for a field of a log line.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Exempt => "exempt",
                Self::Taken => "taken",
                Self::InService => "in_service",
                Self::PeerBytes => "peer_bytes",
                Self::PoolBytes => "pool_bytes",
            }
        }
    }

    /// What a request in service was charged.
    #[derive(Copy, Clone, Debug)]
    struct SyncCharge<P> {
        peer: P,
        /// The request counts among those of listed peers; otherwise among those of public
        /// peers.
        listed: bool,
        bytes: u64,
        /// The time of the loop's own clock at which the response channel of the request
        /// was stored, once it is known. The age of the request is counted from it.
        since: Option<Instant>,
        /// No answer can be sent for the request any more and the engine still serves it:
        /// it failed while its response channel waited, or no connection of its peer is
        /// left. It stays in service and charged until the engine's reply or the end of
        /// its age.
        left: bool,
    }

    // -----------------------------------------------------------------------
    // The class of a peer for sync, the lines for the operator, the numbers
    // -----------------------------------------------------------------------

    /// The class of a peer as the sync crate names it.
    pub fn hk_sync_class(class: PeerClass) -> malachitebft_sync::handle::HkPeerClass {
        match class {
            PeerClass::Dialled => malachitebft_sync::handle::HkPeerClass::Dialled,
            PeerClass::Listed => malachitebft_sync::handle::HkPeerClass::Listed,
            PeerClass::Public => malachitebft_sync::handle::HkPeerClass::Public,
        }
    }

    /// The observed ticks without an admitted connection after which a configured
    /// persistent address is named in a line.
    pub const HK_PERSISTENT_WITHOUT_TICKS: u64 = 60;

    /// The observed ticks after which a peer this node dials that is connected and not
    /// admitted is named in a line.
    pub const HK_DIALLED_OUTSIDE_TICKS: u64 = 10;

    /// The observed ticks after which the line of a persistent address is written again
    /// while the address is still without an admitted connection.
    pub const HK_OPERATOR_LINE_AGAIN_TICKS: u64 = 600;

    /// How long one configured persistent address has been without an admitted connection,
    /// in ticks the loop observed.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct HkWithout {
        since_tick: Option<u64>,
        told_tick: Option<u64>,
    }

    impl HkWithout {
        /// The address is looked at, at `now_tick`. `admitted` says whether the peer that
        /// answered this node's dial at the address stands admitted now. Returns the ticks
        /// without an admitted connection when a line is due: from
        /// [`HK_PERSISTENT_WITHOUT_TICKS`] on, until [`HkWithout::told`], and again
        /// [`HK_OPERATOR_LINE_AGAIN_TICKS`] after that.
        pub fn observe(&mut self, admitted: bool, now_tick: u64) -> Option<u64> {
            if admitted {
                *self = Self::default();
                return None;
            }

            let since = *self.since_tick.get_or_insert(now_tick);
            let ticks = now_tick.saturating_sub(since);
            if ticks < HK_PERSISTENT_WITHOUT_TICKS {
                return None;
            }

            let told_lately = self
                .told_tick
                .is_some_and(|told| now_tick.saturating_sub(told) < HK_OPERATOR_LINE_AGAIN_TICKS);

            if told_lately {
                None
            } else {
                Some(ticks)
            }
        }

        /// The line was written at `now_tick`.
        pub fn told(&mut self, now_tick: u64) {
            self.told_tick = Some(now_tick);
        }
    }

    /// The switches and numbers of the check before relay, of the stall rule, of the sync
    /// server's budget and of the status rules of sync, as the swarm loop read them once at
    /// its start.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkNumbers {
        /// The check before relay. Off: the gossip crate relays on arrival, no check runs
        /// and no budget of the check is kept.
        pub relay_check: bool,
        /// The large frames taken from all public peers together per
        /// [`HK_LARGE_FRAMES_WINDOW`].
        pub large_frames_total: usize,
        /// Whether the stall rule closes the connections of a peer this node dials. Off:
        /// it is counted and the connections stay.
        pub stall_close: bool,
        /// Whether the class of a peer is given to the sync crate. Off: none ever is.
        pub sync_status_rules: bool,
        /// The numbers of the sync server's budget.
        pub sync: HkSyncBudget,
        /// The largest answer a sync request can get: the frame of a sync response. A
        /// request is charged less than this when it is taken ([`HkBook::sync_charge`]) and
        /// the bytes of its reply when the engine replies.
        pub sync_estimate: u64,
    }

    impl Default for HkNumbers {
        fn default() -> Self {
            Self {
                relay_check: true,
                large_frames_total: HK_LARGE_FRAMES_TOTAL,
                stall_close: true,
                sync_status_rules: true,
                sync: HkSyncBudget::default(),
                sync_estimate: HK_SYNC_ESTIMATE_DEFAULT,
            }
        }
    }

    // -----------------------------------------------------------------------
    // The book
    // -----------------------------------------------------------------------

    #[derive(Clone, Debug)]
    struct Connection<P> {
        peer: P,
        inbound: bool,
        /// The key of the source address of an inbound connection.
        addr: Option<AddrKey>,
        /// The tick count of the loop's clock when the connection was established.
        since_tick: u64,
        /// The connection said who it is, on our genesis.
        identified: bool,
        /// The connection passed its time to identify and was counted for it.
        late: bool,
        /// A close of the connection was asked for.
        closing: bool,
    }

    #[derive(Clone, Debug)]
    struct Peer {
        admitted: bool,
        announced: bool,
        engine_knows: bool,
        class: PeerClass,
        counts: HkPeerCounts,
        /// The budget of the gossip messages of the peer's own.
        own: HkTokens,
        /// The budget of the gossip messages the peer forwards.
        forward: HkTokens,
        /// The large gossip frames of the peer's own taken from it inside the window.
        large: HkWindow,
        /// The large gossip frames the peer forwarded taken from it inside the window.
        large_forwarded: HkWindow,
        /// The time the peer is above the rate of its own messages, if it is.
        over_rate: Option<HkOverRate>,
        /// The time gossip messages wait for the peer and it takes nothing, if they do.
        stall: Option<StallEpisode>,
        /// The answer bytes the peer, a public one, owes to its own budget of them.
        sync_bytes: HkBytes,
        /// The class of the peer that was given to the sync rules last, if one was.
        sync_class: Option<PeerClass>,
        /// Since which tick the peer, one this node dials, is connected and not admitted.
        outside_since: Option<u64>,
        /// The line that names the peer for that was written.
        outside_told: bool,
    }

    impl Peer {
        /// What is kept of a peer at its first connection.
        fn new() -> Self {
            Self {
                admitted: false,
                announced: false,
                engine_knows: false,
                class: PeerClass::Public,
                counts: HkPeerCounts::default(),
                own: HkTokens::default(),
                forward: HkTokens::default(),
                large: HkWindow::default(),
                large_forwarded: HkWindow::default(),
                over_rate: None,
                stall: None,
                sync_bytes: HkBytes::default(),
                sync_class: None,
                outside_since: None,
                outside_told: false,
            }
        }
    }

    /// What the book says of one connected peer.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkPeerView {
        /// The peer has passed the gate and has not left it.
        pub admitted: bool,
        /// The engine was told that the peer is connected.
        pub announced: bool,
        /// The class of the peer as last read.
        pub class: PeerClass,
        /// The counts of the peer.
        pub counts: HkPeerCounts,
    }

    /// The answer of [`HkBook::admit`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkAdmit {
        /// The peer was outside the gate until this call.
        pub newly_admitted: bool,
        /// The engine is to be told now that the peer is connected. True once per peer,
        /// until all that is kept of the peer has ended.
        pub announce: bool,
    }

    /// One connection that passed its time to identify, with what follows for it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HkLateConnection<K, P> {
        pub connection: K,
        pub peer: P,
        /// The class of the peer when the connection was looked at.
        pub class: PeerClass,
        /// [`HkLate::Count`], [`HkLate::Close`] or [`HkLate::CloseAndCool`].
        pub act: HkLate,
        /// The key of the source address, for an inbound connection.
        pub addr: Option<AddrKey>,
        /// The ticks observed since the connection was established.
        pub age_ticks: u64,
    }

    /// The answer of [`HkBook::peer_gone`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HkGone<R> {
        /// Something was kept of the peer until this call.
        pub held: bool,
        /// The engine is to be told that the peer is gone: it was told of the peer before.
        pub tell_engine: bool,
        /// The sync requests of the peer whose response channels still wait.
        pub sync_requests: Vec<R>,
    }

    /// What this crate keeps of each established connection and of each connected peer,
    /// over connection ids `K`, peer ids `P` and sync request ids `R`.
    ///
    /// Of a connection: its peer, its direction, its source address, when it was
    /// established on the loop's clock, and whether it has identified. Of a peer: whether
    /// it has passed the gate, whether the engine was told of it, its class, and its
    /// counts. Of a sync request whose response channel waits: its peer.
    ///
    /// A peer has an entry from its first connection until [`HkBook::peer_gone`], which is
    /// the one place where all of it ends. Whatever a later rule keeps per peer, a budget
    /// or a further count, belongs into that entry, so that it ends there too.
    ///
    /// The budgets of the check before relay, the time a peer takes nothing, the answer
    /// bytes a public peer owes and the class given to the sync rules are in that entry.
    /// Three things are kept beside it, because they are not one peer's: the large frames
    /// of all public peers together; the answer bytes owed by the public and by the listed
    /// peers together, with what each request in service was charged, which ends with the
    /// request: with the engine's reply, when this node ends the request, or with its age,
    /// also when no connection of its peer is left; and the tick at which the connections
    /// of a peer this node dials were closed by the stall rule, which has to outlast those
    /// connections and is forgotten [`HK_STALL_CLOSE_AGAIN_TICKS`] ticks later.
    #[derive(Debug)]
    pub struct HkBook<K, P, R> {
        switches: HkSwitches,
        connections: HashMap<K, Connection<P>>,
        peers: HashMap<P, Peer>,
        sync_held: HashMap<R, P>,
        totals: HkPeerCounts,
        numbers: HkNumbers,
        /// The large gossip frames taken from all public peers together inside the window.
        large_total: HkWindow,
        /// The tick at which the connections of a peer were closed by the stall rule.
        stall_closed: HashMap<P, u64>,
        /// What each request in service of a peer this node does not dial was charged.
        sync_charged: HashMap<R, SyncCharge<P>>,
        /// The answer bytes all public peers together owe to their budget.
        sync_public: HkBytes,
        /// The answer bytes all listed peers together owe to theirs.
        sync_listed: HkBytes,
    }

    impl<K, P, R> HkBook<K, P, R>
    where
        K: Copy + Eq + Hash,
        P: Copy + Eq + Hash,
        R: Copy + Eq + Hash,
    {
        /// An empty book under these switches, with the numbers of [`HkNumbers::default`].
        pub fn new(switches: HkSwitches) -> Self {
            Self {
                switches,
                connections: HashMap::new(),
                peers: HashMap::new(),
                sync_held: HashMap::new(),
                totals: HkPeerCounts::default(),
                numbers: HkNumbers::default(),
                large_total: HkWindow::default(),
                stall_closed: HashMap::new(),
                sync_charged: HashMap::new(),
                sync_public: HkBytes::default(),
                sync_listed: HkBytes::default(),
            }
        }

        /// The switches this book decides under.
        pub fn switches(&self) -> HkSwitches {
            self.switches
        }

        /// The numbers this book decides under.
        pub fn numbers(&self) -> HkNumbers {
            self.numbers
        }

        /// Sets the numbers this book decides under. For the start of the loop, before the
        /// first connection.
        pub fn set_numbers(&mut self, numbers: HkNumbers) {
            self.numbers = numbers;
        }

        /// Sets the largest answer a sync request can get. It is kept with the numbers; what
        /// a request is charged when it is taken is [`HkBook::sync_charge`].
        pub fn set_sync_estimate(&mut self, bytes: u64) {
            self.numbers.sync_estimate = bytes;
        }

        /// What a sync request of a peer this node does not dial is charged when it is
        /// taken: one part in [`HK_SYNC_CHARGE_PARTS`] of the answer bytes one public peer
        /// has per window. It is an estimate that stands until the reply, which puts the
        /// bytes sent in its place; with it the requests a client sends at once fit into
        /// the budget of one peer.
        pub fn sync_charge(&self) -> u64 {
            self.numbers.sync.peer_bytes / HK_SYNC_CHARGE_PARTS
        }

        /// A connection is established. Its time to identify starts at `now_tick`.
        pub fn connection_established(
            &mut self,
            id: K,
            peer: P,
            inbound: bool,
            addr: Option<AddrKey>,
            now_tick: u64,
        ) {
            self.peers.entry(peer).or_insert_with(Peer::new);

            self.connections.insert(
                id,
                Connection {
                    peer,
                    inbound,
                    addr,
                    since_tick: now_tick,
                    identified: false,
                    late: false,
                    closing: false,
                },
            );
        }

        /// A connection is closed: its record ends. What is kept of its peer stays until
        /// [`HkBook::peer_gone`]. Returns whether the connection was recorded.
        pub fn connection_closed(&mut self, id: &K) -> bool {
            self.connections.remove(id).is_some()
        }

        /// The connection said who it is, on the consensus protocol and on our genesis: it
        /// has no deadline any more. Returns whether the connection is recorded.
        pub fn identified(&mut self, id: &K) -> bool {
            match self.connections.get_mut(id) {
                Some(connection) => {
                    connection.identified = true;
                    true
                }
                None => false,
            }
        }

        /// The peer has passed the gate, as a peer of this class. A peer without a
        /// connection is not admitted.
        pub fn admit(&mut self, peer: &P, class: PeerClass) -> HkAdmit {
            let Some(entry) = self.peers.get_mut(peer) else {
                return HkAdmit {
                    newly_admitted: false,
                    announce: false,
                };
            };

            entry.class = class;

            let newly_admitted = !entry.admitted;
            entry.admitted = true;

            let announce = !entry.announced;
            entry.announced = true;
            entry.engine_knows = true;

            HkAdmit {
                newly_admitted,
                announce,
            }
        }

        /// The peer leaves the gate while it is still connected. Returns whether it was
        /// inside. The engine still hears of its end: it was told of the peer.
        pub fn leave(&mut self, peer: &P) -> bool {
            match self.peers.get_mut(peer) {
                Some(entry) if entry.admitted => {
                    entry.admitted = false;
                    true
                }
                _ => false,
            }
        }

        /// Whether the peer has passed the gate and has not left it.
        pub fn is_admitted(&self, peer: &P) -> bool {
            self.peers.get(peer).is_some_and(|entry| entry.admitted)
        }

        /// Whether the engine was told that the peer is connected.
        pub fn is_announced(&self, peer: &P) -> bool {
            self.peers.get(peer).is_some_and(|entry| entry.announced)
        }

        /// Whether a frame of this kind is taken from the peer. With the gossip gate on,
        /// only from a peer that has passed the gate; the frame of any other peer is
        /// counted as dropped, here. With the gate off, from every peer, and nothing is
        /// counted. Not to be asked for a sync response: this node asked for it.
        pub fn gate(&mut self, peer: &P, kind: HkKind) -> bool {
            if !self.switches.gate || self.is_admitted(peer) {
                return true;
            }

            self.count(peer, |counts| bump(&mut counts.outside_gate[kind.index()]));
            false
        }

        /// The engine took a sync status of the peer. It keeps the peer from then on, so it
        /// has to hear of the peer's end, admitted or not.
        pub fn engine_told(&mut self, peer: &P) {
            if let Some(entry) = self.peers.get_mut(peer) {
                entry.engine_knows = true;
            }
        }

        /// The class of the peer as it was read now.
        pub fn set_class(&mut self, peer: &P, class: PeerClass) {
            if let Some(entry) = self.peers.get_mut(peer) {
                entry.class = class;
            }
        }

        /// The recorded inbound connections of the peer.
        pub fn inbound_connections_of(&self, peer: &P) -> Vec<K> {
            self.connections
                .iter()
                .filter(|(_, connection)| connection.inbound && connection.peer == *peer)
                .map(|(id, _)| *id)
                .collect()
        }

        /// The recorded inbound connections of the peer that have themselves identified:
        /// the ones that are marked in the connection limiter while the peer stands
        /// admitted. A connection that has not identified is not among them, whatever
        /// stands for another connection of its peer.
        pub fn identified_inbound_connections_of(&self, peer: &P) -> Vec<K> {
            self.connections
                .iter()
                .filter(|(_, connection)| {
                    connection.inbound && connection.identified && connection.peer == *peer
                })
                .map(|(id, _)| *id)
                .collect()
        }

        /// A connection was established, and its peer may stand admitted already. `most`
        /// is the number of connections its peer id keeps ([`hk_connections_per_peer`]).
        ///
        /// Nothing follows when the peer does not stand admitted, or when the peer has no
        /// more than `most` and [`HK_CONNECTION_HEADROOM`] recorded connections for which
        /// no close was asked, this one among them. Otherwise the connection is beyond the
        /// number of its peer id and the one of headroom: it is counted and, while the
        /// gossip gate is on, to be closed by the caller at once, before it identifies;
        /// its close then counts as asked for. With the gate off it is counted and stays.
        /// To be asked once, right after [`HkBook::connection_established`].
        pub fn extra_connection(&mut self, id: &K, most: usize) -> HkExtra {
            let Some(connection) = self.connections.get(id) else {
                return HkExtra::Within;
            };
            let peer = connection.peer;

            if connection.closing || !self.is_admitted(&peer) {
                return HkExtra::Within;
            }

            let held = self
                .connections
                .values()
                .filter(|connection| connection.peer == peer && !connection.closing)
                .count();
            if held <= most.saturating_add(HK_CONNECTION_HEADROOM) {
                return HkExtra::Within;
            }

            let closes = self.switches.gate;
            if closes {
                if let Some(connection) = self.connections.get_mut(id) {
                    connection.closing = true;
                }
            }

            self.count(&peer, |counts| {
                bump(&mut counts.connections_over_bound);
                if closes {
                    bump(&mut counts.connections_over_bound_closed);
                }
            });

            if closes {
                HkExtra::Close
            } else {
                HkExtra::Count
            }
        }

        /// The key of the source address of a recorded inbound connection.
        pub fn inbound_address(&self, id: &K) -> Option<AddrKey> {
            self.connections
                .get(id)
                .filter(|connection| connection.inbound)
                .and_then(|connection| connection.addr)
        }

        /// The peers that have an entry.
        pub fn peer_ids(&self) -> Vec<P> {
            self.peers.keys().copied().collect()
        }

        /// Looks at every connection that has not identified, at tick `now_tick` of the
        /// loop's clock. `class_of` answers the class a peer has now. Returns the
        /// connections for which something follows: each one once when it is counted, and
        /// once when its close is asked for ([`hk_late_unidentified`]). A connection whose
        /// peer stands admitted here is closed at its deadline while the gossip gate is on,
        /// whatever the class of the peer and the switch of the long deadline.
        pub fn sweep(
            &mut self,
            now_tick: u64,
            class_of: impl Fn(&P) -> PeerClass,
        ) -> Vec<HkLateConnection<K, P>> {
            let switches = self.switches;
            let mut found = Vec::new();

            for (id, connection) in self.connections.iter_mut() {
                if connection.identified || connection.closing {
                    continue;
                }

                let class = class_of(&connection.peer);
                let age_ticks = now_tick.saturating_sub(connection.since_tick);
                let stands_admitted = self
                    .peers
                    .get(&connection.peer)
                    .is_some_and(|entry| entry.admitted);
                let act = hk_late_unidentified(class, age_ticks, switches, stands_admitted);

                let newly_late = match act {
                    HkLate::Wait => continue,
                    HkLate::Count => {
                        if connection.late {
                            continue;
                        }
                        true
                    }
                    HkLate::Close | HkLate::CloseAndCool => {
                        connection.closing = true;
                        !connection.late
                    }
                };
                connection.late = true;

                found.push((
                    newly_late,
                    HkLateConnection {
                        connection: *id,
                        peer: connection.peer,
                        class,
                        act,
                        addr: if connection.inbound {
                            connection.addr
                        } else {
                            None
                        },
                        age_ticks,
                    },
                ));
            }

            let mut late = Vec::with_capacity(found.len());
            for (newly_late, entry) in found {
                let closes = entry.act != HkLate::Count;
                self.count(&entry.peer, |counts| {
                    if newly_late {
                        bump(&mut counts.identify_late);
                    }
                    if closes {
                        bump(&mut counts.identify_late_closed);
                    }
                });
                late.push(entry);
            }

            late
        }

        /// Identify failed on a connection whose peer has this class now. Returns what
        /// follows for a connection that has not identified ([`hk_on_identify_error`]; a
        /// close is asked for once), and `None` for a connection that has identified or is
        /// not recorded: nothing follows for it.
        pub fn identify_error(&mut self, id: &K, class: PeerClass) -> Option<HkOnError> {
            let switches = self.switches;
            let connection = self.connections.get_mut(id)?;
            let peer = connection.peer;

            let act = if connection.identified {
                None
            } else {
                match hk_on_identify_error(class, switches) {
                    HkOnError::Close if !connection.closing => {
                        connection.closing = true;
                        Some(HkOnError::Close)
                    }
                    HkOnError::Close | HkOnError::Count => Some(HkOnError::Count),
                }
            };

            self.count(&peer, |counts| {
                bump(&mut counts.identify_errors);
                if act == Some(HkOnError::Close) {
                    bump(&mut counts.identify_error_closed);
                }
            });

            act
        }

        /// The response channel of this sync request waits, and the request is the peer's.
        pub fn hold_sync(&mut self, request: R, peer: P) {
            self.sync_held.insert(request, peer);
        }

        /// [`HkBook::hold_sync`] for a request whose response channel was stored at
        /// `since`, a time of the loop's own clock. The age of a request in service is
        /// counted from that time ([`HkBook::sync_sweep_left`]).
        pub fn hold_sync_since(&mut self, request: R, peer: P, since: Instant) {
            self.hold_sync(request, peer);
            if let Some(charge) = self.sync_charged.get_mut(&request) {
                charge.since = Some(since);
            }
        }

        /// The response channel of this sync request waits no more. The request is no
        /// longer in service either; when it ends here, without [`HkBook::sync_replied`]
        /// before, it ended without a reply and all it was charged is given back. This is
        /// for a request that this node ends: a request that failed is given to
        /// [`HkBook::sync_failed`].
        pub fn release_sync(&mut self, request: &R) -> bool {
            if let Some(without_reply) = self.sync_charged.remove(request) {
                self.sync_correct(without_reply, 0);
            }
            self.sync_held.remove(request).is_some()
        }

        /// This sync request failed before a reply was sent for it. `waited` says whether
        /// its response channel still waited when the failure was reported. In both cases
        /// the channel waits no more.
        ///
        /// A channel that still waited was not taken away by this node: the requester
        /// closed the connection, or the time the transport gives a request has passed,
        /// and the engine still serves the request. A request in service then keeps its
        /// place and what it was charged, as a request whose answer was sent keeps its
        /// charge: [`HkBook::sync_replied`] puts the bytes of the engine's reply in the
        /// place of the estimate and ends it, and [`HkBook::sync_sweep_left`] ends it at
        /// the age limit when no reply comes.
        ///
        /// A channel that waited no more was taken away by this node before, and the
        /// request ended there: what is still charged for it is given back. A request
        /// that is kept as above already, or by [`HkBook::peer_gone`], stays as it is.
        ///
        /// Returns whether the request stays in service.
        pub fn sync_failed(&mut self, request: &R, waited: bool) -> bool {
            if waited {
                self.sync_held.remove(request);

                return match self.sync_charged.get_mut(request) {
                    Some(charge) => {
                        charge.left = true;
                        true
                    }
                    None => false,
                };
            }

            if self
                .sync_charged
                .get(request)
                .is_some_and(|charge| charge.left)
            {
                return true;
            }

            self.release_sync(request);
            false
        }

        /// Ends the requests that stayed in service without a channel
        /// ([`HkBook::sync_failed`], [`HkBook::peer_gone`]) and are `max_age` old at `now`,
        /// a time of the loop's own clock: their age is counted from the time their
        /// response channel was stored ([`HkBook::hold_sync_since`]), and one for which no
        /// such time is known ends at once. They leave the requests in service; what they
        /// were charged stays owed and is paid off by time, as for an answer that was
        /// sent. A request whose channel waits is not looked at. Returns how many ended.
        pub fn sync_sweep_left(&mut self, now: Instant, max_age: Duration) -> usize {
            let before = self.sync_charged.len();
            self.sync_charged.retain(|_, charge| {
                let inside_its_age = charge
                    .since
                    .is_some_and(|since| now.saturating_duration_since(since) < max_age);
                !charge.left || inside_its_age
            });
            before - self.sync_charged.len()
        }

        /// Keeps the sync requests for which `still_waits` answers true. A request that is
        /// not kept is no longer in service: this node ended it without a reply, and all
        /// it was charged is given back. A request that stayed in service without a
        /// channel ([`HkBook::sync_failed`], [`HkBook::peer_gone`]) is not looked at here:
        /// it stays in service until the engine's reply or [`HkBook::sync_sweep_left`].
        pub fn retain_sync(&mut self, still_waits: impl Fn(&R) -> bool) {
            self.sync_held.retain(|request, _| still_waits(request));

            let ended: Vec<R> = self
                .sync_charged
                .iter()
                .filter(|(request, charge)| !charge.left && !still_waits(*request))
                .map(|(request, _)| *request)
                .collect();
            for request in ended {
                if let Some(unanswered) = self.sync_charged.remove(&request) {
                    self.sync_correct(unanswered, 0);
                }
            }
        }

        /// The sync requests whose response channels wait.
        pub fn sync_held(&self) -> usize {
            self.sync_held.len()
        }

        /// No connection of the peer is left: all that is kept of it ends here. Its entry
        /// with its admission, its place among the peers the engine was told of, its class
        /// and its counts; the records of its connections, if any is still recorded; and
        /// the sync requests it owns, which are returned so that their response channels
        /// can be dropped. The counts of all peers together stay. A second call for the
        /// same peer finds nothing and changes nothing.
        ///
        /// With the entry end the peer's budgets of the check before relay, the time it
        /// took nothing, the answer bytes it owes to its own budget and the class given to
        /// the sync rules. What stays is not the peer's own: what the peers of its class
        /// together owe for the answers that were sent; the tick at which the stall rule
        /// closed the connections of a peer this node dials; and the requests of the peer
        /// that are in service. The engine still serves those, so each keeps its place
        /// and what it was charged to the peers of its class together, until
        /// [`HkBook::sync_replied`] puts the bytes of the engine's reply in the place of
        /// the estimate or [`HkBook::sync_sweep_left`] ends it at its age.
        pub fn peer_gone(&mut self, peer: &P) -> HkGone<R> {
            let entry = self.peers.remove(peer);

            self.sync_charged
                .values_mut()
                .filter(|charge| charge.peer == *peer)
                .for_each(|charge| charge.left = true);

            let recorded = self.connections.len();
            self.connections
                .retain(|_, connection| connection.peer != *peer);
            let connections_gone = recorded - self.connections.len();

            let mut sync_requests = Vec::new();
            self.sync_held.retain(|request, owner| {
                if *owner == *peer {
                    sync_requests.push(*request);
                    false
                } else {
                    true
                }
            });

            HkGone {
                held: entry.is_some() || connections_gone > 0 || !sync_requests.is_empty(),
                tell_engine: entry
                    .as_ref()
                    .is_some_and(|entry| entry.announced || entry.engine_knows),
                sync_requests,
            }
        }

        /// Adds to the counts of all peers together and, when the peer has an entry, to
        /// the counts of the peer.
        pub fn count(&mut self, peer: &P, add: impl Fn(&mut HkPeerCounts)) {
            add(&mut self.totals);
            if let Some(entry) = self.peers.get_mut(peer) {
                add(&mut entry.counts);
            }
        }

        /// A message of this kind of the peer was handed to the engine.
        pub fn accepted(&mut self, peer: &P, kind: HkKind) {
            self.count(peer, |counts| bump(&mut counts.accepted[kind.index()]));
        }

        /// A message of this kind of the peer was refused by a rule other than the gate.
        pub fn refused(&mut self, peer: &P, kind: HkKind) {
            self.count(peer, |counts| bump(&mut counts.refused[kind.index()]));
        }

        /// The counts of all peers together, since the book was made.
        pub fn totals(&self) -> HkPeerCounts {
            self.totals
        }

        /// The counts of all peers together, to set a count that is read elsewhere.
        pub fn totals_mut(&mut self) -> &mut HkPeerCounts {
            &mut self.totals
        }

        /// The counts of a connected peer.
        pub fn counts_of(&self, peer: &P) -> Option<HkPeerCounts> {
            self.peers.get(peer).map(|entry| entry.counts)
        }

        /// The counts of a connected peer, to set a count that is read elsewhere.
        pub fn peer_counts_mut(&mut self, peer: &P) -> Option<&mut HkPeerCounts> {
            self.peers.get_mut(peer).map(|entry| &mut entry.counts)
        }

        /// What the book says of every connected peer.
        pub fn views(&self) -> Vec<(P, HkPeerView)> {
            self.peers
                .iter()
                .map(|(peer, entry)| {
                    (
                        *peer,
                        HkPeerView {
                            admitted: entry.admitted,
                            announced: entry.announced,
                            class: entry.class,
                            counts: entry.counts,
                        },
                    )
                })
                .collect()
        }

        /// The recorded connections.
        pub fn connections(&self) -> usize {
            self.connections.len()
        }

        /// The recorded connections that have not identified.
        pub fn unidentified(&self) -> usize {
            self.connections
                .values()
                .filter(|connection| !connection.identified)
                .count()
        }

        /// The peers that have an entry.
        pub fn peers(&self) -> usize {
            self.peers.len()
        }

        // -------------------------------------------------------------------
        // The check before relay
        // -------------------------------------------------------------------

        /// What the budgets answer for one gossip message that `peer` delivered at `now`:
        /// [`HkRelay::Accept`], or the budget the message is above. `own` says whether the
        /// source of the message is the delivering peer; `bytes` is the length of its
        /// data; `now_tick` is the tick count of the loop's clock.
        ///
        /// It is asked before the shape check and reads the length of the message, never
        /// its bytes. What a message inside the budgets takes here stays taken when the
        /// message then does not pass the shape check.
        ///
        /// A peer this node dials has no budget: its message is accepted and nothing is
        /// kept. For a public or a listed peer:
        /// - a message of its own takes from the budget of [`HK_OWN_PER_SECOND`] with
        ///   [`HK_OWN_BURST`]; above it the message is accepted all the same and counted,
        ///   and a peer that stays above it for [`HK_OVER_RATE_TICKS`] is counted once
        ///   more;
        /// - a message it forwards takes from the budget of [`HK_FORWARD_PER_SECOND`] with
        ///   [`HK_FORWARD_BURST`]; above it the answer is [`HkRelay::ForwardBudget`];
        /// - a large frame needs a place among the [`HK_LARGE_FRAMES_PER_PEER`] of its
        ///   peer per window and, for a public peer, among the total of all public peers
        ///   together. The peer has that number twice: once for the large frames of its
        ///   own, once for the large frames it forwards, so that what it forwards never
        ///   takes a place of its own frames. `own` is safe to rely on: the gossip crate
        ///   hands on only a message whose signature fits its source. A frame that gets
        ///   no place takes none: a frame held back by the total uses nothing of its
        ///   peer's number. The frames of a listed peer do not count against the total
        ///   and are never held back by it.
        pub fn relay_budget(
            &mut self,
            peer: &P,
            class: PeerClass,
            own: bool,
            bytes: usize,
            now: Instant,
            now_tick: u64,
        ) -> HkRelay {
            if class == PeerClass::Dialled {
                return HkRelay::Accept;
            }

            let large = bytes > HK_LARGE_FRAME_BYTES;
            let in_total = class == PeerClass::Public;
            let total_most = self.numbers.large_frames_total;

            let mut above_own_rate = false;
            let mut sustained = false;
            let mut verdict = HkRelay::Accept;

            // The budgets of the peer itself.
            if let Some(entry) = self.peers.get_mut(peer) {
                if own {
                    if !entry.own.take(now, HK_OWN_PER_SECOND, HK_OWN_BURST) {
                        above_own_rate = true;
                        let (over, counted_now) = hk_over_rate(entry.over_rate, now_tick);
                        entry.over_rate = Some(over);
                        sustained = counted_now;
                    }
                } else if !entry
                    .forward
                    .take(now, HK_FORWARD_PER_SECOND, HK_FORWARD_BURST)
                {
                    verdict = HkRelay::ForwardBudget;
                }

                if verdict == HkRelay::Accept && large {
                    // The frames of the peer's own and the frames it forwards have a
                    // window each.
                    let window = if own {
                        &mut entry.large
                    } else {
                        &mut entry.large_forwarded
                    };
                    if !window.admits(now, HK_LARGE_FRAMES_PER_PEER, HK_LARGE_FRAMES_WINDOW) {
                        verdict = HkRelay::LargeFramesOfPeer;
                    }
                }
            }

            // The total of all public peers together, and the places a large frame takes.
            if verdict == HkRelay::Accept && large {
                if in_total
                    && !self
                        .large_total
                        .admits(now, total_most, HK_LARGE_FRAMES_WINDOW)
                {
                    verdict = HkRelay::LargeFramesTotal;
                } else {
                    if in_total {
                        self.large_total.take(now);
                    }
                    if let Some(entry) = self.peers.get_mut(peer) {
                        if own {
                            entry.large.take(now);
                        } else {
                            entry.large_forwarded.take(now);
                        }
                    }
                }
            }

            if above_own_rate {
                self.count(peer, |counts| bump(&mut counts.own_above_rate));
            }
            if sustained {
                self.count(peer, |counts| bump(&mut counts.own_above_rate_sustained));
            }

            verdict
        }

        /// Counts one gossip message for the peer that delivered it: an accepted one as
        /// handed to the engine, by its kind; every other one as refused, by its kind when
        /// its channel is one of ours, and by the reason.
        pub fn relay_counted(&mut self, peer: &P, kind: Option<HkKind>, verdict: HkRelay) {
            if verdict == HkRelay::Accept {
                if let Some(kind) = kind {
                    self.accepted(peer, kind);
                }
                return;
            }

            if let Some(kind) = kind {
                self.refused(peer, kind);
            }

            self.count(peer, |counts| match verdict {
                HkRelay::Accept => {}
                HkRelay::NoSource => bump(&mut counts.relay_without_source),
                HkRelay::UnknownChannel => bump(&mut counts.relay_unknown_channel),
                HkRelay::Shape => bump(&mut counts.relay_shape),
                HkRelay::ForwardBudget => bump(&mut counts.relay_forward_budget),
                HkRelay::LargeFramesOfPeer => bump(&mut counts.relay_large_of_peer),
                HkRelay::LargeFramesTotal => bump(&mut counts.relay_large_total),
            });
        }

        /// The shape check panicked on a gossip message that the peer delivered
        /// ([`HkShape::Panicked`]). The message is counted like one of a wrong shape by
        /// [`HkBook::relay_counted`]; here it is counted apart as well.
        pub fn shape_panicked(&mut self, peer: &P) {
            self.count(peer, |counts| bump(&mut counts.relay_shape_panicked));
        }

        // -------------------------------------------------------------------
        // The peer that takes nothing
        // -------------------------------------------------------------------

        /// The recorded connections of the peer, inbound and outbound.
        pub fn connections_of(&self, peer: &P) -> Vec<K> {
            self.connections
                .iter()
                .filter(|(_, connection)| connection.peer == *peer)
                .map(|(id, _)| *id)
                .collect()
        }

        /// The gossip queue of a peer was looked at, at tick `now_tick` of the loop's
        /// clock. `waiting` says whether a published or a forwarded message waits for the
        /// peer; `taken` is the number of entries that were handed to a stream of the peer
        /// so far; `class` is the class the peer has now.
        ///
        /// The time a peer takes nothing is counted in observed ticks: it starts at the
        /// first tick at which a message waits, and starts anew whenever `taken` has moved.
        /// It goes on across ticks at which nothing waits, as long as `taken` stands, and
        /// ends when nothing waited for [`HK_STALL_IDLE_TICKS`] ticks in a row. At a tick
        /// at which nothing waits nothing is counted and nothing is asked for; what the
        /// time has come to is answered at the next tick at which a message waits. A time
        /// during which the loop did not run adds no tick to it.
        ///
        /// At [`HK_STALL_TICKS_COUNTED`] such ticks the peer is counted, once, whatever its
        /// class. What follows for its connections is answered by [`hk_stall_follows`]: a
        /// close only for a peer this node dials, once per such time, and at most once per
        /// [`HK_STALL_CLOSE_AGAIN_TICKS`] ticks per peer, which is remembered here beyond
        /// the end of the peer's connections.
        pub fn stall_observed(
            &mut self,
            peer: &P,
            class: PeerClass,
            waiting: bool,
            taken: u64,
            now_tick: u64,
        ) -> HkStallStep {
            let mut step = HkStallStep {
                stalled_ticks: 0,
                counted_now: false,
                close: HkStallClose::No,
            };

            let close_on = self.numbers.stall_close;
            let last_close_tick = self.stall_closed.get(peer).copied();

            let Some(entry) = self.peers.get_mut(peer) else {
                return step;
            };

            if !waiting {
                // Nothing waits at this tick. A time that began goes on while no entry was
                // handed over since it began, until nothing has waited for
                // `HK_STALL_IDLE_TICKS` ticks in a row.
                entry.stall = match entry.stall {
                    Some(mut episode) if episode.taken == taken => {
                        let idle_since = *episode.idle_since.get_or_insert(now_tick);
                        if now_tick.saturating_sub(idle_since) >= HK_STALL_IDLE_TICKS {
                            None
                        } else {
                            Some(episode)
                        }
                    }
                    _ => None,
                };
                return step;
            }

            let mut episode = match entry.stall {
                Some(episode) if episode.taken == taken => StallEpisode {
                    idle_since: None,
                    ..episode
                },
                _ => StallEpisode {
                    taken,
                    since_tick: now_tick,
                    idle_since: None,
                    counted: false,
                    held: false,
                    closed: false,
                },
            };

            step.stalled_ticks = now_tick.saturating_sub(episode.since_tick);

            if !episode.counted && step.stalled_ticks >= HK_STALL_TICKS_COUNTED {
                episode.counted = true;
                step.counted_now = true;
            }

            if !episode.closed {
                match hk_stall_follows(
                    class,
                    step.stalled_ticks,
                    close_on,
                    last_close_tick,
                    now_tick,
                ) {
                    HkStallClose::Close => {
                        episode.closed = true;
                        step.close = HkStallClose::Close;
                    }
                    HkStallClose::Held if !episode.held => {
                        episode.held = true;
                        step.close = HkStallClose::Held;
                    }
                    HkStallClose::Held | HkStallClose::No => {}
                }
            }

            entry.stall = Some(episode);

            if step.close == HkStallClose::Close {
                self.stall_closed.insert(*peer, now_tick);
            }

            if step.counted_now || step.close != HkStallClose::No {
                self.count(peer, |counts| {
                    if step.counted_now {
                        bump(&mut counts.stalled);
                    }
                    match step.close {
                        HkStallClose::Close => bump(&mut counts.stall_closed),
                        HkStallClose::Held => bump(&mut counts.stall_close_held),
                        HkStallClose::No => {}
                    }
                });
            }

            step
        }

        /// Forgets the closes of the stall rule that are [`HK_STALL_CLOSE_AGAIN_TICKS`]
        /// ticks old at `now_tick`: they hold back no further close.
        pub fn stall_forget(&mut self, now_tick: u64) {
            self.stall_closed
                .retain(|_, at| now_tick.saturating_sub(*at) < HK_STALL_CLOSE_AGAIN_TICKS);
        }

        /// The tick at which the stall rule last closed the connections of the peer, while
        /// that is remembered.
        pub fn stall_closed_at(&self, peer: &P) -> Option<u64> {
            self.stall_closed.get(peer).copied()
        }

        // -------------------------------------------------------------------
        // The sync server's budget
        // -------------------------------------------------------------------

        /// What the sync server's budget answers for a request of `peer` that arrives at
        /// `now`. To be asked after the gate and before a channel is stored for the
        /// request: a request that is not served stores none.
        ///
        /// A request of a peer this node dials is always served, and nothing is counted or
        /// charged for it. A request of a listed peer is served while fewer requests of
        /// listed peers than their number are in service and the listed peers together owe
        /// less than their budget of answer bytes. A request of a public peer is served
        /// while fewer requests of public peers than their number are in service, the peer
        /// owes less than its own budget, and the public peers together owe less than
        /// theirs. A request that is served is charged an estimate
        /// ([`HkBook::sync_charge`]); [`HkBook::sync_replied`] puts the bytes of the reply
        /// in its place, and a request that this node ends without a reply gets all of it
        /// back ([`HkBook::sync_cancel`], [`HkBook::release_sync`],
        /// [`HkBook::retain_sync`]). A request that failed while its channel waited, or
        /// whose peer has no connection left, keeps its place and its charge until the
        /// engine's reply or the end of its age ([`HkBook::sync_failed`],
        /// [`HkBook::peer_gone`], [`HkBook::sync_sweep_left`]).
        pub fn sync_admit(
            &mut self,
            request: R,
            peer: &P,
            class: PeerClass,
            now: Instant,
        ) -> HkSyncAdmit {
            if class == PeerClass::Dialled {
                return HkSyncAdmit::Exempt;
            }

            let listed = class == PeerClass::Listed;
            let budget = self.numbers.sync;
            let bytes = self.sync_charge();
            let (most, pool_bytes) = if listed {
                (budget.listed_in_service, budget.listed_bytes)
            } else {
                (budget.public_in_service, budget.public_bytes)
            };

            let verdict = if self.sync_in_service(listed) >= most {
                HkSyncAdmit::InService
            } else if !listed
                && self
                    .peers
                    .get_mut(peer)
                    .is_some_and(|entry| !entry.sync_bytes.admits(now, budget.peer_bytes))
            {
                HkSyncAdmit::PeerBytes
            } else {
                let pool = if listed {
                    &mut self.sync_listed
                } else {
                    &mut self.sync_public
                };

                if pool.admits(now, pool_bytes) {
                    pool.charge(bytes);
                    HkSyncAdmit::Taken
                } else {
                    HkSyncAdmit::PoolBytes
                }
            };

            match verdict {
                HkSyncAdmit::Exempt => {}
                HkSyncAdmit::Taken => {
                    if !listed {
                        if let Some(entry) = self.peers.get_mut(peer) {
                            entry.sync_bytes.charge(bytes);
                        }
                    }
                    self.sync_charged.insert(
                        request,
                        SyncCharge {
                            peer: *peer,
                            listed,
                            bytes,
                            since: None,
                            left: false,
                        },
                    );
                }
                HkSyncAdmit::InService => {
                    self.count(peer, |counts| bump(&mut counts.sync_over_in_service));
                }
                HkSyncAdmit::PeerBytes => {
                    self.count(peer, |counts| bump(&mut counts.sync_over_peer_bytes));
                }
                HkSyncAdmit::PoolBytes => {
                    self.count(peer, |counts| bump(&mut counts.sync_over_pool_bytes));
                }
            }

            verdict
        }

        /// The engine replied to a request with `sent` bytes. The request leaves the
        /// requests in service, and what it was charged when it was taken is corrected to
        /// the bytes sent. Returns whether the request was in service: `false` for a
        /// request of a peer this node dials, and for one that ended before.
        pub fn sync_replied(&mut self, request: &R, sent: u64) -> bool {
            let Some(charge) = self.sync_charged.remove(request) else {
                return false;
            };

            self.sync_correct(charge, sent);
            self.count(&charge.peer, |counts| {
                counts.sync_answer_bytes = counts.sync_answer_bytes.saturating_add(sent);
            });

            true
        }

        /// A request that was taken is not served after all: it leaves the requests in
        /// service and all it was charged is given back. Returns whether it was in service.
        pub fn sync_cancel(&mut self, request: &R) -> bool {
            let Some(charge) = self.sync_charged.remove(request) else {
                return false;
            };

            self.sync_correct(charge, 0);

            true
        }

        fn sync_correct(&mut self, charge: SyncCharge<P>, sent: u64) {
            if charge.listed {
                self.sync_listed.correct(charge.bytes, sent);
            } else {
                self.sync_public.correct(charge.bytes, sent);
                if let Some(entry) = self.peers.get_mut(&charge.peer) {
                    entry.sync_bytes.correct(charge.bytes, sent);
                }
            }
        }

        /// The requests in service: taken and not yet replied to. Those of listed peers,
        /// or those of public peers. A request of a peer this node dials is in neither. A
        /// request that failed while its channel waited, or whose peer has no connection
        /// left, is among them until the engine's reply or the end of its age.
        pub fn sync_in_service(&self, listed: bool) -> usize {
            self.sync_charged
                .values()
                .filter(|charge| charge.listed == listed)
                .count()
        }

        /// The answer bytes the listed peers together, or the public peers together, owe
        /// to their budget at `now`.
        pub fn sync_owed(&mut self, listed: bool, now: Instant) -> u64 {
            let budget = self.numbers.sync;

            if listed {
                self.sync_listed.owed(now, budget.listed_bytes)
            } else {
                self.sync_public.owed(now, budget.public_bytes)
            }
        }

        /// The answer bytes a connected peer owes to the budget of one public peer at
        /// `now`. Nothing is ever charged to it for a listed peer or one this node dials.
        pub fn sync_owed_of(&mut self, peer: &P, now: Instant) -> Option<u64> {
            let per_window = self.numbers.sync.peer_bytes;

            self.peers
                .get_mut(peer)
                .map(|entry| entry.sync_bytes.owed(now, per_window))
        }

        // -------------------------------------------------------------------
        // The class of a peer for sync
        // -------------------------------------------------------------------

        /// The class of a connected peer as it is now. Returns the class when it is to be
        /// given to the sync rules: it is the first one known for the peer, or it is not
        /// the one given last. What is returned counts as given. Nothing is ever due while
        /// the status rules are switched off.
        pub fn sync_class_due(&mut self, peer: &P, class: PeerClass) -> Option<PeerClass> {
            if !self.numbers.sync_status_rules {
                return None;
            }

            let entry = self.peers.get_mut(peer)?;
            if entry.sync_class == Some(class) {
                return None;
            }

            entry.sync_class = Some(class);
            Some(class)
        }

        /// [`HkBook::sync_class_due`] for every peer that stands admitted or whose class
        /// was given before, with the class `class_of` answers for it now.
        pub fn sync_classes_due(
            &mut self,
            class_of: impl Fn(&P) -> PeerClass,
        ) -> Vec<(P, PeerClass)> {
            let mut due = Vec::new();

            if !self.numbers.sync_status_rules {
                return due;
            }

            for (peer, entry) in self.peers.iter_mut() {
                if !entry.admitted && entry.sync_class.is_none() {
                    continue;
                }

                let class = class_of(peer);
                if entry.sync_class != Some(class) {
                    entry.sync_class = Some(class);
                    due.push((*peer, class));
                }
            }

            due
        }

        /// No connection of the peer is left. Returns the class that is to be given to the
        /// sync rules for it now: public, when the peer was given to them as dialled or
        /// listed, so that they keep a class only for a peer that has a connection. To be
        /// asked right before [`HkBook::peer_gone`]. Nothing is ever due while the status
        /// rules are switched off.
        pub fn sync_class_at_end(&mut self, peer: &P) -> Option<PeerClass> {
            if !self.numbers.sync_status_rules {
                return None;
            }

            match self.peers.get_mut(peer)?.sync_class.take() {
                Some(PeerClass::Dialled) | Some(PeerClass::Listed) => Some(PeerClass::Public),
                Some(PeerClass::Public) | None => None,
            }
        }

        /// The class of the peer that was given to the sync rules last, if one was.
        pub fn sync_class_given(&self, peer: &P) -> Option<PeerClass> {
            self.peers.get(peer).and_then(|entry| entry.sync_class)
        }

        // -------------------------------------------------------------------
        // The line for a peer this node dials that is not admitted
        // -------------------------------------------------------------------

        /// The peers this node dials that are connected and have not stood admitted for
        /// [`HK_DIALLED_OUTSIDE_TICKS`] ticks at `now_tick`, each with those ticks, until
        /// [`HkBook::dialled_outside_told`] is called for it. `class_of` answers the class
        /// a peer has now. The time starts anew when the peer is admitted or is no longer
        /// one this node dials.
        pub fn dialled_outside(
            &mut self,
            now_tick: u64,
            class_of: impl Fn(&P) -> PeerClass,
        ) -> Vec<(P, u64)> {
            let mut due = Vec::new();

            for (peer, entry) in self.peers.iter_mut() {
                if entry.admitted || class_of(peer) != PeerClass::Dialled {
                    entry.outside_since = None;
                    entry.outside_told = false;
                    continue;
                }

                let since = *entry.outside_since.get_or_insert(now_tick);
                let ticks = now_tick.saturating_sub(since);

                if ticks >= HK_DIALLED_OUTSIDE_TICKS && !entry.outside_told {
                    due.push((*peer, ticks));
                }
            }

            due
        }

        /// The line that names the peer as connected and not admitted was written.
        pub fn dialled_outside_told(&mut self, peer: &P) {
            if let Some(entry) = self.peers.get_mut(peer) {
                entry.outside_told = true;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        use crate::hk_limits::{HkP2pLimits, Limiter, Refusal};

        type Book = HkBook<u32, u8, u64>;

        const ON: HkSwitches = HkSwitches {
            gate: true,
            close_at_long_deadline: false,
        };

        const ON_AND_CLOSING: HkSwitches = HkSwitches {
            gate: true,
            close_at_long_deadline: true,
        };

        fn secs(secs: u64) -> Duration {
            Duration::from_secs(secs)
        }

        /// A documentation address, one per `n`.
        fn key(n: u8) -> AddrKey {
            AddrKey::V4([198, 51, 100, n])
        }

        /// Peer 7 is one this node dials; every other peer is public.
        fn seven_is_dialled(peer: &u8) -> PeerClass {
            if *peer == 7 {
                PeerClass::Dialled
            } else {
                PeerClass::Public
            }
        }

        /// Peer 8 is listed; every other peer is public.
        fn eight_is_listed(peer: &u8) -> PeerClass {
            if *peer == 8 {
                PeerClass::Listed
            } else {
                PeerClass::Public
            }
        }

        #[test]
        fn the_clock_counts_the_ticks_the_loop_observed_and_no_time_without_ticks() {
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);

            // The first tick has no tick before it: nothing is counted yet.
            assert_eq!(clock.observe(start), 0);

            for second in 1..=10u64 {
                assert_eq!(clock.observe(start + secs(second)), second);
            }
            assert_eq!(clock.ticks(), 10);
            assert_eq!(clock.instant(), start + secs(10));

            // Sixty seconds without a tick count for nothing.
            let resumed = start + secs(70);
            assert_eq!(clock.observe(resumed), 10);

            // Nor do the ticks that are made up at once.
            for _ in 0..60 {
                assert_eq!(clock.observe(resumed), 10);
            }
            assert_eq!(clock.instant(), start + secs(10));

            // From the next tick on the clock counts again.
            assert_eq!(clock.observe(resumed + secs(1)), 11);
            assert_eq!(clock.observe(resumed + secs(2)), 12);

            // A late tick and the early one after it add up to the time that passed.
            let mut clock = HkLoopClock::new(start);
            clock.observe(start);
            assert_eq!(clock.observe(start + Duration::from_millis(1_600)), 1);
            assert_eq!(clock.observe(start + Duration::from_millis(2_000)), 2);
            assert_eq!(clock.observe(start + Duration::from_millis(3_000)), 3);

            // The longest step still counts; a step beyond it does not.
            assert_eq!(clock.observe(start + Duration::from_millis(5_000)), 5);
            assert_eq!(clock.observe(start + Duration::from_millis(7_001)), 5);
        }

        #[test]
        fn a_connection_of_a_peer_this_node_dials_has_ten_ticks_to_identify_and_is_closed_after_them(
        ) {
            let mut book = Book::new(ON);
            book.connection_established(1, 7, false, None, 100);

            // Up to ten observed ticks the connection is inside its time.
            for tick in 100..=110 {
                assert!(book.sweep(tick, seven_is_dialled).is_empty(), "tick {tick}");
            }

            // One tick more: the close is asked for, and no address cools.
            assert_eq!(
                book.sweep(111, seven_is_dialled),
                vec![HkLateConnection {
                    connection: 1,
                    peer: 7,
                    class: PeerClass::Dialled,
                    act: HkLate::Close,
                    addr: None,
                    age_ticks: 11,
                }]
            );

            // The close is asked for once.
            assert!(book.sweep(112, seven_is_dialled).is_empty());
            assert!(book.sweep(10_000, seven_is_dialled).is_empty());
            assert_eq!(book.totals().identify_late, 1);
            assert_eq!(book.totals().identify_late_closed, 1);
            assert_eq!(book.counts_of(&7).map(|counts| counts.identify_late), Some(1));

            assert_eq!(hk_identify_ticks(PeerClass::Dialled), 10);
            assert_eq!(hk_late_to_identify(PeerClass::Dialled, 10, ON), HkLate::Wait);
            assert_eq!(hk_late_to_identify(PeerClass::Dialled, 11, ON), HkLate::Close);
            // The own switch of the long deadline does not touch the short one.
            assert_eq!(
                hk_late_to_identify(PeerClass::Dialled, 11, ON_AND_CLOSING),
                HkLate::Close
            );
        }

        #[test]
        fn every_other_connection_has_thirty_ticks_and_is_only_counted_while_its_close_is_switched_off(
        ) {
            let mut book = Book::new(ON);
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);

            for tick in 0..=30 {
                assert!(book.sweep(tick, eight_is_listed).is_empty(), "tick {tick}");
            }

            // One tick more: each is counted, once, and none is closed.
            let late = book.sweep(31, eight_is_listed);
            assert_eq!(late.len(), 2);
            assert!(late
                .iter()
                .all(|entry| entry.act == HkLate::Count && entry.age_ticks == 31));

            assert!(book.sweep(32, eight_is_listed).is_empty());
            assert!(book.sweep(10_000, eight_is_listed).is_empty());
            assert_eq!(book.totals().identify_late, 2);
            assert_eq!(book.totals().identify_late_closed, 0);
            assert_eq!(book.connections(), 2);
            assert_eq!(book.unidentified(), 2);

            assert_eq!(hk_identify_ticks(PeerClass::Public), 30);
            assert_eq!(hk_identify_ticks(PeerClass::Listed), 30);
            assert_eq!(hk_late_to_identify(PeerClass::Public, 30, ON), HkLate::Wait);
            assert_eq!(hk_late_to_identify(PeerClass::Public, 31, ON), HkLate::Count);
            assert_eq!(hk_late_to_identify(PeerClass::Listed, 31, ON), HkLate::Count);
        }

        #[test]
        fn with_its_close_switched_on_the_long_deadline_closes_a_public_connection_and_never_a_listed_one(
        ) {
            let mut book = Book::new(ON_AND_CLOSING);
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);

            assert!(book.sweep(30, eight_is_listed).is_empty());

            let mut late = book.sweep(31, eight_is_listed);
            late.sort_by_key(|entry| entry.connection);
            assert_eq!(late.len(), 2);

            // The public connection is closed and its source address cools down.
            assert_eq!(late[0].connection, 1);
            assert_eq!(late[0].act, HkLate::CloseAndCool);
            assert_eq!(late[0].addr, Some(key(1)));
            assert!(hk_cools_after_refusal(late[0].class));

            // The connection of the listed peer is counted and stays.
            assert_eq!(late[1].connection, 2);
            assert_eq!(late[1].act, HkLate::Count);

            assert!(book.sweep(32, eight_is_listed).is_empty());
            assert_eq!(book.totals().identify_late, 2);
            assert_eq!(book.totals().identify_late_closed, 1);

            assert_eq!(
                hk_late_to_identify(PeerClass::Public, 30, ON_AND_CLOSING),
                HkLate::Wait
            );
            assert_eq!(
                hk_late_to_identify(PeerClass::Public, 31, ON_AND_CLOSING),
                HkLate::CloseAndCool
            );
            assert_eq!(
                hk_late_to_identify(PeerClass::Listed, 10_000, ON_AND_CLOSING),
                HkLate::Count
            );
        }

        #[test]
        fn sixty_seconds_without_a_tick_close_no_connection() {
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);
            clock.observe(start);

            let mut book = Book::new(ON_AND_CLOSING);
            book.connection_established(1, 7, false, None, clock.ticks());
            book.connection_established(2, 9, true, Some(key(2)), clock.ticks());

            // Ten ticks, one per second: both connections are inside their time.
            for second in 1..=10 {
                let ticks = clock.observe(start + secs(second));
                assert!(book.sweep(ticks, seven_is_dialled).is_empty());
            }

            // The loop does not run for sixty seconds. The tick after that time and the
            // ticks that are made up at once age nothing.
            let resumed = start + secs(70);
            for _ in 0..61 {
                let ticks = clock.observe(resumed);
                assert_eq!(ticks, 10);
                assert!(book.sweep(ticks, seven_is_dialled).is_empty());
            }

            // The next tick is the eleventh the loop observed for these connections.
            let ticks = clock.observe(resumed + secs(1));
            let late = book.sweep(ticks, seven_is_dialled);
            assert_eq!(late.len(), 1);
            assert_eq!(late[0].connection, 1);
            assert_eq!(late[0].act, HkLate::Close);
            assert_eq!(late[0].age_ticks, 11);

            // The public connection has 11 of its 30 ticks, with 71 seconds on the wall.
            assert_eq!(book.totals().identify_late, 1);
            for second in 2..=20 {
                let ticks = clock.observe(resumed + secs(second));
                assert!(book.sweep(ticks, seven_is_dialled).is_empty());
            }
            let ticks = clock.observe(resumed + secs(21));
            let late = book.sweep(ticks, seven_is_dialled);
            assert_eq!(late.len(), 1);
            assert_eq!(late[0].connection, 2);
            assert_eq!(late[0].act, HkLate::CloseAndCool);
        }

        #[test]
        fn a_connection_that_identified_has_no_deadline() {
            let mut book = Book::new(ON_AND_CLOSING);
            book.connection_established(1, 7, false, None, 0);
            book.connection_established(2, 9, true, Some(key(2)), 0);

            assert!(book.identified(&1));
            assert!(book.identified(&2));
            assert!(!book.identified(&99));
            assert_eq!(book.unidentified(), 0);

            assert!(book.sweep(10_000, seven_is_dialled).is_empty());
            assert_eq!(book.totals().identify_late, 0);

            // Nor does an identify error on it ask for anything.
            assert_eq!(book.identify_error(&1, PeerClass::Dialled), None);
            assert_eq!(book.totals().identify_error_closed, 0);
        }

        #[test]
        fn an_identify_error_closes_at_once_only_a_connection_of_a_peer_this_node_dials() {
            let mut book = Book::new(ON);
            book.connection_established(1, 7, false, None, 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);
            book.connection_established(3, 9, true, Some(key(3)), 0);

            assert_eq!(
                book.identify_error(&1, PeerClass::Dialled),
                Some(HkOnError::Close)
            );
            assert_eq!(
                book.identify_error(&2, PeerClass::Listed),
                Some(HkOnError::Count)
            );
            assert_eq!(
                book.identify_error(&3, PeerClass::Public),
                Some(HkOnError::Count)
            );

            // The close is asked for once; the sweep does not ask for it again.
            assert_eq!(
                book.identify_error(&1, PeerClass::Dialled),
                Some(HkOnError::Count)
            );
            assert!(book
                .sweep(10_000, seven_is_dialled)
                .iter()
                .all(|entry| entry.connection != 1));

            // A connection that is not recorded: nothing follows, nothing is counted.
            assert_eq!(book.identify_error(&99, PeerClass::Dialled), None);

            assert_eq!(book.totals().identify_errors, 4);
            assert_eq!(book.totals().identify_error_closed, 1);
            assert_eq!(
                book.counts_of(&7).map(|counts| counts.identify_errors),
                Some(2)
            );
            assert_eq!(
                book.counts_of(&9).map(|counts| counts.identify_error_closed),
                Some(0)
            );

            assert_eq!(hk_on_identify_error(PeerClass::Dialled, ON), HkOnError::Close);
            assert_eq!(hk_on_identify_error(PeerClass::Listed, ON), HkOnError::Count);
            assert_eq!(hk_on_identify_error(PeerClass::Public, ON), HkOnError::Count);
            assert_eq!(
                hk_on_identify_error(PeerClass::Public, ON_AND_CLOSING),
                HkOnError::Count
            );
        }

        #[test]
        fn with_the_gate_switched_off_nothing_is_required_and_both_deadlines_only_count() {
            for close_at_long_deadline in [false, true] {
                let off = HkSwitches {
                    gate: false,
                    close_at_long_deadline,
                };
                let mut book = Book::new(off);
                book.connection_established(1, 7, false, None, 0);
                book.connection_established(2, 9, true, Some(key(2)), 0);

                // A peer that has not passed the gate is served: nothing is dropped and
                // nothing is counted as dropped.
                assert!(!book.is_admitted(&9));
                assert!(book.gate(&9, HkKind::SyncStatus));
                assert!(book.gate(&9, HkKind::SyncRequest));
                assert_eq!(book.totals().outside_gate, [0; HK_KINDS]);

                // Both deadlines count, and neither closes.
                let late = book.sweep(31, seven_is_dialled);
                assert_eq!(late.len(), 2);
                assert!(late.iter().all(|entry| entry.act == HkLate::Count));
                assert!(book.sweep(32, seven_is_dialled).is_empty());
                assert_eq!(book.totals().identify_late, 2);
                assert_eq!(book.totals().identify_late_closed, 0);

                // An identify error is counted for a peer this node dials as well.
                assert_eq!(
                    book.identify_error(&1, PeerClass::Dialled),
                    Some(HkOnError::Count)
                );
                assert_eq!(book.totals().identify_error_closed, 0);

                assert_eq!(hk_late_to_identify(PeerClass::Dialled, 11, off), HkLate::Count);
                assert_eq!(hk_late_to_identify(PeerClass::Public, 31, off), HkLate::Count);
                assert_eq!(hk_on_identify_error(PeerClass::Dialled, off), HkOnError::Count);
            }
        }

        #[test]
        fn a_status_and_a_request_of_a_peer_that_has_not_passed_the_gate_are_dropped_and_counted(
        ) {
            let mut book = Book::new(ON);
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);
            book.identified(&2);
            book.admit(&8, PeerClass::Public);

            assert!(!book.gate(&7, HkKind::SyncStatus));
            assert!(!book.gate(&7, HkKind::SyncRequest));
            assert!(!book.gate(&7, HkKind::SyncRequest));
            assert!(book.gate(&8, HkKind::SyncStatus));
            assert!(book.gate(&8, HkKind::SyncRequest));

            // A peer of which nothing is kept is outside as well.
            assert!(!book.gate(&99, HkKind::SyncStatus));

            let of_7 = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(of_7.outside_gate_of(HkKind::SyncStatus), 1);
            assert_eq!(of_7.outside_gate_of(HkKind::SyncRequest), 2);
            assert_eq!(of_7.accepted, [0; HK_KINDS]);
            assert_eq!(
                book.counts_of(&8).map(|counts| counts.outside_gate),
                Some([0; HK_KINDS])
            );
            assert_eq!(book.totals().outside_gate_of(HkKind::SyncStatus), 2);
            assert_eq!(book.totals().outside_gate_of(HkKind::SyncRequest), 2);

            // To have identified is not to have passed the gate: the peer needs its place.
            book.identified(&1);
            assert!(!book.gate(&7, HkKind::SyncStatus));

            // Once the peer is admitted its frames are taken.
            assert!(book.admit(&7, PeerClass::Public).newly_admitted);
            assert!(book.gate(&7, HkKind::SyncStatus));
            assert!(book.gate(&7, HkKind::SyncRequest));

            // A peer that leaves the gate is outside again; the engine still hears of its
            // end, because it was told of the peer.
            assert!(book.leave(&7));
            assert!(!book.leave(&7));
            assert!(!book.gate(&7, HkKind::SyncRequest));
            assert!(book.is_announced(&7));
            assert!(book.peer_gone(&7).tell_engine);
        }

        #[test]
        fn the_engine_is_told_of_a_peer_once_when_it_is_admitted_and_of_its_end_only_then() {
            let mut book = Book::new(ON);

            // A peer with two connections that both identify: told once.
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 7, false, None, 0);
            assert_eq!(
                book.admit(&7, PeerClass::Public),
                HkAdmit {
                    newly_admitted: true,
                    announce: true,
                }
            );
            assert_eq!(
                book.admit(&7, PeerClass::Dialled),
                HkAdmit {
                    newly_admitted: false,
                    announce: false,
                }
            );
            assert!(book.is_announced(&7));

            // A peer that identified and got no place: never told, and not of its end.
            book.connection_established(3, 8, true, Some(key(3)), 0);
            book.identified(&3);
            assert!(!book.is_announced(&8));
            assert!(!book.peer_gone(&8).tell_engine);

            // The admitted peer: told of its end, once.
            assert!(book.peer_gone(&7).tell_engine);
            assert!(!book.peer_gone(&7).tell_engine);

            // A peer without a connection is not admitted.
            assert_eq!(
                book.admit(&50, PeerClass::Public),
                HkAdmit {
                    newly_admitted: false,
                    announce: false,
                }
            );
            assert!(!book.is_admitted(&50));
        }

        #[test]
        fn a_peer_refused_on_one_connection_and_placed_on_a_later_one_is_announced_exactly_once(
        ) {
            let mut book = Book::new(ON);
            let mut told = 0;

            // Its inbound connection identifies while no place is free.
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.identified(&1);
            assert_eq!(
                hk_placement(HkAdmission::Refused, false),
                HkPlacement::Refused
            );
            assert!(!book.is_announced(&7));

            // Then a dial of ours is answered by the peer and identifies: it needs no place.
            book.connection_established(2, 7, false, None, 3);
            book.identified(&2);
            assert_eq!(hk_placement(HkAdmission::Exempt, true), HkPlacement::Inside);
            if book.admit(&7, PeerClass::Dialled).announce {
                told += 1;
            }

            // Identify comes again on either connection, as it does from time to time.
            for _ in 0..3 {
                if book.admit(&7, PeerClass::Dialled).announce {
                    told += 1;
                }
            }
            assert_eq!(told, 1);

            // The first connection is closed after its grace: the peer stays inside.
            assert!(book.connection_closed(&1));
            assert!(book.is_admitted(&7));
            assert!(book.peer_gone(&7).tell_engine);
        }

        #[test]
        fn the_three_answers_of_the_placement_lead_to_the_mark_the_exemption_and_the_refusal() {
            let now = Instant::now();
            let address = key(9);
            let mut limiter: Limiter<u32, u8> = Limiter::new(HkP2pLimits::default(), Vec::new());

            for id in 1..=3u32 {
                assert_eq!(limiter.pending_inbound(id, Some(address), now), Ok(()));
                limiter.established_inbound(id, Some(address), now);
            }
            assert_eq!(limiter.not_admitted(), 3);
            assert_eq!(limiter.of_address(&address), 3);

            // ADMITTED to a place: the connection is marked as that of a public peer. It
            // leaves the total and stays in the count of its address.
            assert_eq!(hk_placement(HkAdmission::Admitted, true), HkPlacement::Inside);
            assert_eq!(hk_class_of(false, false), PeerClass::Public);
            assert!(limiter.mark_admitted(&1, 1, hk_class_of(false, false)));
            assert_eq!(limiter.not_admitted(), 2);
            assert_eq!(limiter.of_address(&address), 3);

            // EXEMPT, because dialled or listed: the connection is marked with that class.
            // It leaves the total and the count of its address.
            assert_eq!(hk_placement(HkAdmission::Exempt, true), HkPlacement::Inside);
            assert_eq!(hk_class_of(true, false), PeerClass::Dialled);
            assert_eq!(hk_class_of(true, true), PeerClass::Dialled);
            assert_eq!(hk_class_of(false, true), PeerClass::Listed);
            assert!(limiter.mark_admitted(&2, 2, hk_class_of(false, true)));
            assert_eq!(limiter.not_admitted(), 1);
            assert_eq!(limiter.of_address(&address), 2);

            // REFUSED: no mark, whatever else is said of the peer, and the source address
            // of a public peer cools down.
            assert_eq!(
                hk_placement(HkAdmission::Refused, false),
                HkPlacement::Refused
            );
            assert_eq!(hk_placement(HkAdmission::Refused, true), HkPlacement::Refused);
            assert!(hk_cools_after_refusal(PeerClass::Public));
            assert!(!hk_cools_after_refusal(PeerClass::Dialled));
            assert!(!hk_cools_after_refusal(PeerClass::Listed));
            assert_eq!(limiter.not_admitted(), 1);

            // The address of these three is the one last seen for the listed peer: it is in
            // the limiter's reserve, so the refusal of a public peer there cools nothing.
            assert!(limiter.is_reserved(&address));
            assert!(!limiter.cool(address, now));
            assert_eq!(limiter.counters().reserved_not_cooled, 1);
            assert_eq!(limiter.pending_inbound(4, Some(address), now), Ok(()));

            // The address of a public peer alone cools down.
            let alone = key(10);
            assert_eq!(limiter.pending_inbound(5, Some(alone), now), Ok(()));
            limiter.established_inbound(5, Some(alone), now);
            assert!(limiter.cool(alone, now));
            assert_eq!(
                limiter.pending_inbound(6, Some(alone), now),
                Err(Refusal::Cooling)
            );

            // A standing that discovery's own places do not confirm admits nobody.
            assert_eq!(
                hk_placement(HkAdmission::Admitted, false),
                HkPlacement::Outside
            );
            assert_eq!(hk_placement(HkAdmission::Exempt, false), HkPlacement::Outside);
        }

        #[test]
        fn the_hook_releases_all_that_is_kept_of_a_peer_and_a_second_call_changes_nothing() {
            let now = Instant::now();
            let mut book = Book::new(ON);
            let mut channels: TimedMap<u64, &str> = TimedMap::new(8, secs(30));

            // Peer 7: two connections, admitted, counts, two sync requests in service.
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 7, false, None, 0);
            book.identified(&1);
            book.admit(&7, PeerClass::Public);
            book.accepted(&7, HkKind::Consensus);
            for request in [10u64, 11] {
                assert!(channels.insert(request, "of peer 7", now).is_ok());
                book.hold_sync(request, 7);
            }

            // Peer 8: one connection, admitted, counts, one sync request in service.
            book.connection_established(3, 8, true, Some(key(3)), 0);
            book.identified(&3);
            book.admit(&8, PeerClass::Listed);
            book.accepted(&8, HkKind::Liveness);
            assert!(channels.insert(12, "of peer 8", now).is_ok());
            book.hold_sync(12, 8);

            // The connections of peer 7 close one after the other. What is kept of the
            // peer lasts until the hook.
            assert!(book.connection_closed(&1));
            assert!(book.is_admitted(&7));
            assert!(book.connection_closed(&2));
            assert!(book.is_admitted(&7));
            assert_eq!(book.sync_held(), 3);

            // The hook.
            let mut gone = book.peer_gone(&7);
            gone.sync_requests.sort_unstable();
            assert_eq!(
                gone,
                HkGone {
                    held: true,
                    tell_engine: true,
                    sync_requests: vec![10, 11],
                }
            );
            assert_eq!(hk_release_channels(&mut channels, &gone.sync_requests), 2);

            assert!(!book.is_admitted(&7));
            assert!(!book.is_announced(&7));
            assert!(book.counts_of(&7).is_none());
            assert!(book.inbound_connections_of(&7).is_empty());
            assert_eq!(book.peers(), 1);
            assert_eq!(book.connections(), 1);
            assert_eq!(book.sync_held(), 1);
            assert_eq!(channels.len(), 1);
            assert!(channels.contains_key(&12));

            // The counts of all peers together stay.
            assert_eq!(book.totals().accepted_of(HkKind::Consensus), 1);

            // Peer 8 is as it was.
            assert!(book.is_admitted(&8));
            assert_eq!(
                book.counts_of(&8)
                    .map(|counts| counts.accepted_of(HkKind::Liveness)),
                Some(1)
            );
            assert_eq!(book.inbound_connections_of(&8), vec![3]);

            // A second call finds nothing and changes nothing.
            let totals = book.totals();
            let gone_again = book.peer_gone(&7);
            assert_eq!(
                gone_again,
                HkGone {
                    held: false,
                    tell_engine: false,
                    sync_requests: Vec::new(),
                }
            );
            assert_eq!(hk_release_channels(&mut channels, &gone_again.sync_requests), 0);
            assert_eq!(book.totals(), totals);
            assert_eq!(book.peers(), 1);
            assert_eq!(book.connections(), 1);
            assert_eq!(book.sync_held(), 1);
            assert_eq!(channels.len(), 1);
            assert!(book.is_admitted(&8));

            // A connection that is still recorded when the hook is called ends with it.
            book.connection_established(4, 9, true, Some(key(4)), 0);
            assert!(book.peer_gone(&9).held);
            assert_eq!(book.connections(), 1);
            assert_eq!(book.peers(), 1);
        }

        #[test]
        fn the_counts_are_kept_by_kind_for_each_connected_peer_and_for_all_together() {
            let mut book = Book::new(ON);
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);

            for kind in HkKind::ALL {
                book.accepted(&7, kind);
            }
            book.accepted(&7, HkKind::Consensus);
            book.refused(&8, HkKind::ProposalParts);
            book.refused(&8, HkKind::SyncRequest);
            book.count(&8, |counts| bump(&mut counts.pool_refused));

            // A count for a peer of which nothing is kept goes to the total only.
            book.accepted(&99, HkKind::Liveness);
            assert!(book.counts_of(&99).is_none());

            let of_7 = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(of_7.accepted_of(HkKind::Consensus), 2);
            for kind in [
                HkKind::ProposalParts,
                HkKind::Liveness,
                HkKind::SyncStatus,
                HkKind::SyncRequest,
                HkKind::SyncResponse,
            ] {
                assert_eq!(of_7.accepted_of(kind), 1, "{}", kind.name());
            }
            assert_eq!(of_7.refused, [0; HK_KINDS]);
            assert_eq!(of_7.pool_refused, 0);

            let of_8 = book.counts_of(&8).expect("peer 8 is connected");
            assert_eq!(of_8.accepted, [0; HK_KINDS]);
            assert_eq!(of_8.refused_of(HkKind::ProposalParts), 1);
            assert_eq!(of_8.refused_of(HkKind::SyncRequest), 1);
            assert_eq!(of_8.refused_of(HkKind::Consensus), 0);
            assert_eq!(of_8.pool_refused, 1);

            let total = book.totals();
            assert_eq!(total.accepted_of(HkKind::Consensus), 2);
            assert_eq!(total.accepted_of(HkKind::Liveness), 2);
            assert_eq!(total.accepted_of(HkKind::SyncResponse), 1);
            assert_eq!(total.refused_of(HkKind::ProposalParts), 1);
            assert_eq!(total.pool_refused, 1);

            // The view carries the standing, the class and the counts of each peer.
            book.admit(&8, PeerClass::Listed);
            let views = book.views();
            assert_eq!(views.len(), 2);
            for (peer, view) in views {
                assert_eq!(view.admitted, peer == 8);
                assert_eq!(view.announced, peer == 8);
                assert_eq!(
                    view.class,
                    if peer == 8 {
                        PeerClass::Listed
                    } else {
                        PeerClass::Public
                    }
                );
                assert_eq!(Some(view.counts), book.counts_of(&peer));
            }

            // A count closes nothing and takes nobody out of the gate.
            assert_eq!(book.connections(), 2);
            assert!(book.is_admitted(&8));

            // The counts of a peer end with the peer; the total stays.
            book.peer_gone(&7);
            assert!(book.counts_of(&7).is_none());
            assert_eq!(book.totals(), total);

            // Each kind has its own place and its own name, and each channel its kind.
            for (index, kind) in HkKind::ALL.iter().enumerate() {
                assert_eq!(kind.index(), index);
            }
            let names: HashSet<&str> = HkKind::ALL.iter().map(|kind| kind.name()).collect();
            assert_eq!(names.len(), HK_KINDS);
            assert_eq!(HkKind::of_channel(Channel::Consensus), HkKind::Consensus);
            assert_eq!(
                HkKind::of_channel(Channel::ProposalParts),
                HkKind::ProposalParts
            );
            assert_eq!(HkKind::of_channel(Channel::Liveness), HkKind::Liveness);
            assert_eq!(HkKind::of_channel(Channel::Sync), HkKind::SyncStatus);
        }

        #[test]
        fn with_the_gate_off_the_engine_hears_of_the_end_of_a_peer_whose_status_it_took() {
            let mut book = Book::new(HkSwitches {
                gate: false,
                close_at_long_deadline: false,
            });
            book.connection_established(1, 7, true, Some(key(1)), 0);
            book.connection_established(2, 8, true, Some(key(2)), 0);

            // The status of a peer that was never admitted is taken while the gate is off.
            assert!(book.gate(&7, HkKind::SyncStatus));
            book.engine_told(&7);
            assert!(!book.is_announced(&7));

            assert!(book.peer_gone(&7).tell_engine);
            // The engine never heard of the other peer.
            assert!(!book.peer_gone(&8).tell_engine);
        }

        #[test]
        fn a_time_without_ticks_drops_no_response_channel_of_a_request_in_service() {
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);
            clock.observe(start);
            for second in 1..=5 {
                clock.observe(start + secs(second));
            }

            let mut book = Book::new(ON);
            let mut channels: TimedMap<u64, &str> = TimedMap::new(8, secs(30));
            assert!(channels.insert(1, "in service", clock.instant()).is_ok());
            book.hold_sync(1, 7);

            // The loop does not run for sixty seconds: the channel has not aged.
            let resumed = start + secs(65);
            for _ in 0..61 {
                clock.observe(resumed);
                assert_eq!(channels.sweep(clock.instant()), 0);
            }

            // It leaves once the loop observed thirty ticks after it was put in.
            for second in 1..=29 {
                clock.observe(resumed + secs(second));
                assert_eq!(channels.sweep(clock.instant()), 0, "second {second}");
            }
            book.retain_sync(|request| channels.contains_key(request));
            assert_eq!(book.sync_held(), 1);

            clock.observe(resumed + secs(30));
            assert_eq!(channels.sweep(clock.instant()), 1);

            // A channel that is gone has no owner any more.
            book.retain_sync(|request| channels.contains_key(request));
            assert_eq!(book.sync_held(), 0);
        }

        #[test]
        fn the_idle_timeout_of_the_swarm_has_to_be_longer_than_both_identify_deadlines() {
            assert_eq!(HK_IDENTIFY_TICKS_DIALLED, 10);
            assert_eq!(HK_IDENTIFY_TICKS_OTHER, 30);
            assert_eq!(HK_TICK, secs(1));

            // The node's swarm keeps an idle connection for fifteen minutes.
            assert!(hk_idle_timeout_covers_deadlines(secs(15 * 60)));
            assert!(hk_idle_timeout_covers_deadlines(secs(32)));
            assert!(!hk_idle_timeout_covers_deadlines(secs(31)));
            assert!(!hk_idle_timeout_covers_deadlines(secs(10)));
        }

        #[test]
        fn the_gate_is_on_and_the_long_deadline_only_counts_until_the_operator_says_otherwise() {
            assert_eq!(
                HkSwitches::default(),
                HkSwitches {
                    gate: true,
                    close_at_long_deadline: false,
                }
            );

            // No test of this crate sets the switches or the list of the process.
            assert!(crate::hk_gossip_gate());
            assert!(!crate::hk_identify_deadline_closes());
            assert!(crate::hk_listed_peer_ids().is_empty());
        }

        #[test]
        fn an_entry_that_is_no_peer_id_is_left_out_of_the_listed_ids_and_named() {
            // A peer id from the bytes of a SHA-256 multihash.
            fn peer_id(n: u8) -> libp2p::PeerId {
                let mut bytes = vec![0x12, 0x20];
                bytes.extend([n; 32]);
                libp2p::PeerId::from_bytes(&bytes).expect("a peer id")
            }

            let first = peer_id(1);
            let second = peer_id(2);
            let entries = vec![
                first.to_string(),
                format!("  {second}  "),
                "not a peer id".to_string(),
                String::new(),
                first.to_string(),
            ];

            let (listed, left_out) = hk_parse_peer_ids(&entries);

            assert_eq!(listed.len(), 2);
            assert!(listed.contains(&first));
            assert!(listed.contains(&second));
            assert_eq!(left_out, vec!["not a peer id".to_string(), String::new()]);

            // An empty list lists nobody.
            let none: [&str; 0] = [];
            let (listed, left_out) = hk_parse_peer_ids(&none);
            assert!(listed.is_empty());
            assert!(left_out.is_empty());
        }

        #[test]
        fn only_a_connection_that_has_itself_identified_is_marked_in_the_limiter() {
            let now = Instant::now();
            let address = key(9);
            let mut limiter: Limiter<u32, u8> = Limiter::new(HkP2pLimits::default(), Vec::new());
            let mut book = Book::new(ON);

            // Three inbound connections of one listed peer from one address, and one that
            // this node dialled.
            for id in 1..=3u32 {
                assert_eq!(limiter.pending_inbound(id, Some(address), now), Ok(()));
                limiter.established_inbound(id, Some(address), now);
                book.connection_established(id, 8, true, Some(address), 0);
            }
            book.connection_established(4, 8, false, None, 0);
            assert!(book.identified_inbound_connections_of(&8).is_empty());

            // The first identifies and the peer is admitted: that connection is marked, and
            // no other. The two that have not identified stay in the total and in the count
            // of their address, although their peer stands admitted and is listed.
            assert!(book.identified(&1));
            assert!(book.admit(&8, PeerClass::Listed).newly_admitted);
            assert_eq!(book.identified_inbound_connections_of(&8), vec![1]);
            for id in book.identified_inbound_connections_of(&8) {
                assert!(limiter.mark_admitted(&id, 8, PeerClass::Listed));
            }
            assert_eq!(limiter.not_admitted(), 2);
            assert_eq!(limiter.of_address(&address), 2);

            // A connection this node dialled is never among them: the limiter follows
            // inbound connections only.
            assert!(book.identified(&4));
            assert_eq!(book.identified_inbound_connections_of(&8), vec![1]);

            // The second is marked when it identifies, and not before.
            assert!(book.identified(&2));
            let mut identified = book.identified_inbound_connections_of(&8);
            identified.sort_unstable();
            assert_eq!(identified, vec![1, 2]);
            for id in identified {
                assert!(limiter.mark_admitted(&id, 8, PeerClass::Listed));
            }
            assert_eq!(limiter.not_admitted(), 1);
            assert_eq!(limiter.of_address(&address), 1);

            // Every recorded inbound connection of the peer is still answered as before.
            let mut inbound = book.inbound_connections_of(&8);
            inbound.sort_unstable();
            assert_eq!(inbound, vec![1, 2, 3]);

            // Another peer has none of them.
            assert!(book.identified_inbound_connections_of(&7).is_empty());
        }

        #[test]
        fn a_connection_of_an_admitted_peer_that_does_not_identify_is_closed_at_its_deadline() {
            // Whatever the class of the peer, and with the switch of the long deadline off.
            for class in [PeerClass::Public, PeerClass::Listed] {
                let mut book = Book::new(ON);

                // Peer 9 stands admitted on its first connection; its second never
                // identifies. Peer 5 is not admitted and does not identify either.
                book.connection_established(1, 9, true, Some(key(1)), 0);
                assert!(book.identified(&1));
                book.admit(&9, class);
                book.connection_established(2, 9, true, Some(key(2)), 0);
                book.connection_established(3, 5, true, Some(key(3)), 0);

                for tick in 0..=30 {
                    assert!(book.sweep(tick, |_| class).is_empty(), "tick {tick}");
                }

                let mut late = book.sweep(31, |_| class);
                late.sort_by_key(|entry| entry.connection);
                assert_eq!(late.len(), 2);

                // The connection of the admitted peer is closed, and no address cools.
                assert_eq!(late[0].connection, 2);
                assert_eq!(late[0].act, HkLate::Close);

                // The connection of the peer that is not admitted is counted and stays.
                assert_eq!(late[1].connection, 3);
                assert_eq!(late[1].act, HkLate::Count);

                // Each follows once.
                assert!(book.sweep(32, |_| class).is_empty());
                assert_eq!(book.totals().identify_late, 2);
                assert_eq!(book.totals().identify_late_closed, 1);
                assert_eq!(
                    book.counts_of(&9).map(|counts| counts.identify_late_closed),
                    Some(1)
                );
            }

            // The rule by itself.
            for class in [PeerClass::Public, PeerClass::Listed] {
                assert_eq!(hk_late_unidentified(class, 30, ON, true), HkLate::Wait);
                assert_eq!(hk_late_unidentified(class, 31, ON, true), HkLate::Close);
                assert_eq!(hk_late_unidentified(class, 31, ON, false), HkLate::Count);
            }
            assert_eq!(
                hk_late_unidentified(PeerClass::Dialled, 11, ON, true),
                HkLate::Close
            );
            assert_eq!(
                hk_late_unidentified(PeerClass::Dialled, 11, ON, false),
                HkLate::Close
            );
            // Where the long deadline closes already, its answer stands.
            assert_eq!(
                hk_late_unidentified(PeerClass::Public, 31, ON_AND_CLOSING, true),
                HkLate::CloseAndCool
            );
            // With the gossip gate off nothing is closed.
            let off = HkSwitches {
                gate: false,
                close_at_long_deadline: true,
            };
            for class in [PeerClass::Dialled, PeerClass::Listed, PeerClass::Public] {
                assert_eq!(hk_late_unidentified(class, 31, off, true), HkLate::Count);
            }
        }

        #[test]
        fn a_peer_that_stands_admitted_is_held_to_the_connections_of_its_peer_id_when_one_more_is_established(
        ) {
            let mut book = Book::new(ON);

            // A peer that does not stand admitted: nothing follows, whatever the number.
            book.connection_established(1, 7, true, Some(key(1)), 0);
            assert_eq!(book.extra_connection(&1, 0), HkExtra::Within);

            assert!(book.identified(&1));
            book.admit(&7, PeerClass::Public);

            // The second connection is inside the two of its peer id.
            book.connection_established(2, 7, true, Some(key(2)), 5);
            assert_eq!(book.extra_connection(&2, 2), HkExtra::Within);

            // The third is the one of headroom: it stays, so that it can identify and the
            // oldest kept connection of the id can give way to it.
            assert_eq!(HK_CONNECTION_HEADROOM, 1);
            book.connection_established(3, 7, true, Some(key(3)), 6);
            assert_eq!(book.extra_connection(&3, 2), HkExtra::Within);

            // The fourth is beyond it: the newest is closed, at once.
            book.connection_established(4, 7, true, Some(key(4)), 6);
            assert_eq!(book.extra_connection(&4, 2), HkExtra::Close);

            // Its close counts as asked for: nothing follows for it again, and it holds no
            // place among the connections of its peer id any more.
            assert_eq!(book.extra_connection(&4, 2), HkExtra::Within);

            // A connection this node dialled counts for the peer id like any other.
            book.connection_established(5, 7, false, None, 7);
            assert_eq!(book.extra_connection(&5, 2), HkExtra::Close);

            // Once one of the three is gone, one more is inside the number again.
            assert!(book.connection_closed(&2));
            book.connection_established(6, 7, true, Some(key(6)), 8);
            assert_eq!(book.extra_connection(&6, 2), HkExtra::Within);

            let of_7 = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(of_7.connections_over_bound, 2);
            assert_eq!(of_7.connections_over_bound_closed, 2);
            assert_eq!(book.totals().connections_over_bound, 2);

            // A connection that is not recorded: nothing follows, nothing is counted.
            assert_eq!(book.extra_connection(&99, 0), HkExtra::Within);
            assert_eq!(book.totals().connections_over_bound, 2);

            // With the gossip gate off the connection is counted and stays.
            let mut off = Book::new(HkSwitches {
                gate: false,
                close_at_long_deadline: false,
            });
            off.connection_established(1, 7, true, Some(key(1)), 0);
            off.admit(&7, PeerClass::Public);
            off.connection_established(2, 7, true, Some(key(2)), 0);
            assert_eq!(off.extra_connection(&2, 1), HkExtra::Within);
            off.connection_established(3, 7, true, Some(key(3)), 0);
            assert_eq!(off.extra_connection(&3, 1), HkExtra::Count);
            assert_eq!(off.totals().connections_over_bound, 1);
            assert_eq!(off.totals().connections_over_bound_closed, 0);

            // The number of a peer id: two for a peer that holds a place for public peers,
            // the configured number for a peer this node dials or lists, and for every
            // peer where no places are given.
            assert_eq!(malachitebft_discovery::HK_POOL_CONNECTIONS_PER_PEER, 2);
            assert_eq!(hk_connections_per_peer(PeerClass::Public, 5, true), 2);
            assert_eq!(hk_connections_per_peer(PeerClass::Public, 1, true), 1);
            assert_eq!(hk_connections_per_peer(PeerClass::Public, 5, false), 5);
            assert_eq!(hk_connections_per_peer(PeerClass::Dialled, 5, true), 5);
            assert_eq!(hk_connections_per_peer(PeerClass::Listed, 5, true), 5);
        }

        #[test]
        fn the_lines_about_a_peer_this_node_dials_or_lists_are_not_held_back_by_those_about_public_peers(
        ) {
            assert!(!hk_line_of_its_own(PeerClass::Public));
            assert!(hk_line_of_its_own(PeerClass::Dialled));
            assert!(hk_line_of_its_own(PeerClass::Listed));

            fn two_limiters(line_of: fn(PeerClass) -> &'static crate::hk_log::LogLimit) {
                let public = line_of(PeerClass::Public);
                let own = line_of(PeerClass::Dialled);
                assert!(!std::ptr::eq(public, own));
                assert!(std::ptr::eq(own, line_of(PeerClass::Listed)));

                // The line about public peers is written once and then held back; the line
                // about a peer this node dials or lists is written all the same.
                let now = Instant::now();
                assert!(public.admit_at(now).is_some());
                assert_eq!(public.admit_at(now), None);
                assert_eq!(public.admit_at(now), None);
                assert!(own.admit_at(now).is_some());
            }

            two_limiters(crate::hk_line_connection_closed);
            two_limiters(crate::hk_line_dial_failed);

            // The class a failed dial is written under.
            assert_eq!(hk_dial_class(None, false), PeerClass::Public);
            assert_eq!(hk_dial_class(None, true), PeerClass::Dialled);
            assert_eq!(
                hk_dial_class(Some(PeerClass::Public), true),
                PeerClass::Dialled
            );
            assert_eq!(
                hk_dial_class(Some(PeerClass::Listed), false),
                PeerClass::Listed
            );
            assert_eq!(
                hk_dial_class(Some(PeerClass::Dialled), false),
                PeerClass::Dialled
            );
            assert_eq!(
                hk_dial_class(Some(PeerClass::Public), false),
                PeerClass::Public
            );

            // Each class has a name of its own for the line.
            assert_eq!(PeerClass::Dialled.name(), "dialled");
            assert_eq!(PeerClass::Listed.name(), "listed");
            assert_eq!(PeerClass::Public.name(), "public");
        }

        #[test]
        fn a_dial_is_at_a_persistent_address_when_it_differs_from_one_only_in_a_peer_id() {
            let mut bytes = vec![0x12, 0x20];
            bytes.extend([3u8; 32]);
            let peer_id = libp2p::PeerId::from_bytes(&bytes).expect("a peer id");

            let by_number: libp2p::Multiaddr =
                "/ip4/192.0.2.7/tcp/27000".parse().expect("an address");
            let by_name: libp2p::Multiaddr =
                "/dns4/node.example/tcp/27000".parse().expect("an address");
            let with_id: libp2p::Multiaddr = format!("/ip4/192.0.2.7/tcp/27000/p2p/{peer_id}")
                .parse()
                .expect("an address");
            let other_port: libp2p::Multiaddr =
                "/ip4/192.0.2.7/tcp/27001".parse().expect("an address");
            let persistent = vec![by_number.clone(), by_name.clone()];

            assert_eq!(hk_address_without_peer_id(&with_id), by_number);
            assert_eq!(hk_address_without_peer_id(&by_name), by_name);

            assert!(hk_at_persistent_address(&[with_id.clone()], &persistent));
            assert!(hk_at_persistent_address(&[by_number.clone()], &persistent));
            assert!(hk_at_persistent_address(
                &[other_port.clone(), by_name.clone()],
                &persistent
            ));
            assert!(!hk_at_persistent_address(&[other_port.clone()], &persistent));

            // The configured address may carry the peer id as well.
            assert!(hk_at_persistent_address(&[by_number], &[with_id]));

            // A dial whose addresses are not known is at none of them.
            let unknown: [libp2p::Multiaddr; 0] = [];
            assert!(!hk_at_persistent_address(&unknown, &persistent));
            assert!(!hk_at_persistent_address(&[other_port], &unknown));
        }

        #[test]
        fn the_view_of_the_loop_shows_its_ticks_beside_the_real_time_since_it_started() {
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);
            assert_eq!(clock.base(), start);

            clock.observe(start);
            for second in 1..=10 {
                clock.observe(start + secs(second));
            }

            // A loop that runs: the two stay together.
            let view = hk_loop_view_at(Some(clock.base()), clock.ticks(), start + secs(10));
            assert_eq!(
                view,
                HkLoopView {
                    ticks: 10,
                    uptime_secs: 10,
                }
            );
            assert_eq!(view.uncounted_secs(), 0);

            // The loop does not run for a minute: its ticks stand still, the real time
            // goes on, and the view shows the difference.
            let view = hk_loop_view_at(Some(clock.base()), clock.ticks(), start + secs(70));
            assert_eq!(view.ticks, 10);
            assert_eq!(view.uptime_secs, 70);
            assert_eq!(view.uncounted_secs(), 60);

            // The tick after that time counts nothing of it.
            clock.observe(start + secs(70));
            clock.observe(start + secs(71));
            let view = hk_loop_view_at(Some(clock.base()), clock.ticks(), start + secs(71));
            assert_eq!(view.ticks, 11);
            assert_eq!(view.uncounted_secs(), 60);

            // Before a loop has started both numbers are zero; no loop runs in the tests
            // of this crate.
            assert_eq!(hk_loop_view_at(None, 0, start), HkLoopView::default());
            assert_eq!(crate::hk_loop_view(), HkLoopView::default());
        }
    }

    #[cfg(test)]
    mod relay_stall_and_sync_tests {
        use super::*;

        use std::cell::{Cell, RefCell};

        type Book = HkBook<u32, u8, u64>;

        const ON: HkSwitches = HkSwitches {
            gate: true,
            close_at_long_deadline: false,
        };

        const MIB: u64 = 1024 * 1024;

        fn secs(secs: u64) -> Duration {
            Duration::from_secs(secs)
        }

        fn millis(millis: u64) -> Duration {
            Duration::from_millis(millis)
        }

        /// A book with one connection of each of five peers. The tests name the class of a
        /// peer where they ask: 1, 2 and 3 as public, 7 as dialled, 8 as listed.
        fn book() -> Book {
            let mut book = Book::new(ON);
            for (connection, peer) in [(1u32, 1u8), (2, 2), (3, 3), (7, 7), (8, 8)] {
                book.connection_established(connection, peer, true, None, 0);
            }
            book
        }

        /// Peer 7 is one this node dials; every other peer is public.
        fn seven_is_dialled(peer: &u8) -> PeerClass {
            if *peer == 7 {
                PeerClass::Dialled
            } else {
                PeerClass::Public
            }
        }

        /// Peer 1 is one this node dials, peer 8 is listed, every other peer is public.
        fn one_is_dialled_and_eight_is_listed(peer: &u8) -> PeerClass {
            match *peer {
                1 => PeerClass::Dialled,
                8 => PeerClass::Listed,
                _ => PeerClass::Public,
            }
        }

        fn everyone_is_public(_peer: &u8) -> PeerClass {
            PeerClass::Public
        }

        fn a_frame_that_starts_with_one(_channel: Channel, bytes: &[u8]) -> bool {
            bytes.first() == Some(&1)
        }

        fn a_frame_on_the_liveness_channel(channel: Channel, _bytes: &[u8]) -> bool {
            channel == Channel::Liveness
        }

        /// A shape check that never comes to an answer.
        fn a_check_that_panics(_channel: Channel, _bytes: &[u8]) -> bool {
            panic!("this shape check gives no answer")
        }

        thread_local! {
            /// The calls of the counting shape check on this thread. A test reads it before
            /// and after what it does, and looks at the difference.
            static SHAPE_CALLS: Cell<u32> = const { Cell::new(0) };
        }

        fn shape_calls() -> u32 {
            SHAPE_CALLS.with(|calls| calls.get())
        }

        /// A shape check that counts each call on the thread that calls it, and that a frame
        /// passes when it starts with one.
        fn a_counted_frame_that_starts_with_one(_channel: Channel, bytes: &[u8]) -> bool {
            SHAPE_CALLS.with(|calls| calls.set(calls.get() + 1));
            bytes.first() == Some(&1)
        }

        /// The counting shape check as the value the loop would read from the installed
        /// one. Nothing is installed for the process.
        fn the_counting_shape_check() -> Option<fn(Channel, &[u8]) -> bool> {
            let check: fn(Channel, &[u8]) -> bool = a_counted_frame_that_starts_with_one;
            Some(check)
        }

        /// What the loop decides, with the check on, for one gossip message with a source
        /// on the consensus channel, and how it counts it. The two questions are handed to
        /// the rule as the `Message` arm hands them: the shape check `check` over the bytes,
        /// and the budgets of the delivering peer over their length.
        fn relayed(
            book: &mut Book,
            check: Option<fn(Channel, &[u8]) -> bool>,
            peer: u8,
            class: PeerClass,
            own: bool,
            bytes: &[u8],
            now: Instant,
        ) -> HkRelay {
            let verdict = hk_relay_decide(
                true,
                true,
                true,
                || hk_shape_passes(check, Channel::Consensus, bytes),
                || book.relay_budget(&peer, class, own, bytes.len(), now, 0),
            );
            book.relay_counted(&peer, Some(HkKind::Consensus), verdict);
            verdict
        }

        const IGNORED_AND_RELEASED: HkRelayAct = HkRelayAct {
            report: HkReport::Ignore,
            release: true,
            deliver: false,
        };

        const IGNORED_AND_KEPT_AS_SEEN: HkRelayAct = HkRelayAct {
            report: HkReport::Ignore,
            release: false,
            deliver: false,
        };

        const ACCEPTED_AND_HANDED_ON: HkRelayAct = HkRelayAct {
            report: HkReport::Accept,
            release: false,
            deliver: true,
        };

        /// What the loop does with a sync request that passed the gate: the budget is asked
        /// first, and a channel is stored only for a request that is served.
        fn arrive(
            book: &mut Book,
            channels: &mut TimedMap<u64, &'static str>,
            request: u64,
            peer: u8,
            class: PeerClass,
            now: Instant,
        ) -> HkSyncAdmit {
            let answer = book.sync_admit(request, &peer, class, now);
            if answer.serves() {
                assert!(channels.insert(request, "waits for its reply", now).is_ok());
                book.hold_sync(request, peer);
            }
            answer
        }

        // -------------------------------------------------------------------
        // The check before relay
        // -------------------------------------------------------------------

        #[test]
        fn with_the_check_before_relay_off_a_message_is_handed_on_unchecked_and_nothing_is_asked() {
            for has_source in [false, true] {
                for channel_known in [false, true] {
                    // Neither the shape check nor a budget is looked at.
                    let verdict = hk_relay_decide(
                        false,
                        has_source,
                        channel_known,
                        || panic!("no shape check runs while the check before relay is off"),
                        || panic!("no budget is touched while the check before relay is off"),
                    );

                    let expected = match (has_source, channel_known) {
                        (false, _) => HkRelay::NoSource,
                        (true, false) => HkRelay::UnknownChannel,
                        (true, true) => HkRelay::Accept,
                    };
                    assert_eq!(verdict, expected);

                    // The gossip crate is told nothing and nothing is released; a message
                    // with a source on one of our channels is handed to the engine.
                    assert_eq!(
                        hk_relay_act(false, verdict),
                        HkRelayAct {
                            report: HkReport::NotAsked,
                            release: false,
                            deliver: has_source && channel_known,
                        }
                    );
                }
            }

            for verdict in HkRelay::ALL {
                let act = hk_relay_act(false, verdict);
                assert_eq!(act.report, HkReport::NotAsked, "{}", verdict.name());
                assert!(!act.release, "{}", verdict.name());
                assert_eq!(act.deliver, verdict == HkRelay::Accept, "{}", verdict.name());
            }
        }

        #[test]
        fn with_the_check_before_relay_on_every_message_gets_exactly_one_verdict() {
            // A source, a known channel, whether the shape passes, what the budget answers;
            // then the answer, and how often the shape check and the budget are asked. The
            // budget is asked for every message with a source on one of our channels; the
            // shape check only for a message inside the budgets, whatever its bytes are.
            let arms = [
                (false, false, true, HkRelay::Accept, HkRelay::NoSource, 0u32, 0u32),
                (false, true, true, HkRelay::Accept, HkRelay::NoSource, 0, 0),
                (true, false, true, HkRelay::Accept, HkRelay::UnknownChannel, 0, 0),
                (true, true, false, HkRelay::Accept, HkRelay::Shape, 1, 1),
                (true, true, true, HkRelay::ForwardBudget, HkRelay::ForwardBudget, 0, 1),
                (true, true, false, HkRelay::ForwardBudget, HkRelay::ForwardBudget, 0, 1),
                (
                    true,
                    true,
                    true,
                    HkRelay::LargeFramesOfPeer,
                    HkRelay::LargeFramesOfPeer,
                    0,
                    1,
                ),
                (
                    true,
                    true,
                    false,
                    HkRelay::LargeFramesOfPeer,
                    HkRelay::LargeFramesOfPeer,
                    0,
                    1,
                ),
                (
                    true,
                    true,
                    true,
                    HkRelay::LargeFramesTotal,
                    HkRelay::LargeFramesTotal,
                    0,
                    1,
                ),
                (
                    true,
                    true,
                    false,
                    HkRelay::LargeFramesTotal,
                    HkRelay::LargeFramesTotal,
                    0,
                    1,
                ),
                (true, true, true, HkRelay::Accept, HkRelay::Accept, 1, 1),
            ];

            let mut reached = HashSet::new();

            for (has_source, channel_known, shape_passes, budget_answer, expected, shapes, budgets) in
                arms
            {
                let shape_asked = Cell::new(0u32);
                let budget_asked = Cell::new(0u32);

                let verdict = hk_relay_decide(
                    true,
                    has_source,
                    channel_known,
                    || {
                        shape_asked.set(shape_asked.get() + 1);
                        shape_passes
                    },
                    || {
                        budget_asked.set(budget_asked.get() + 1);
                        budget_answer
                    },
                );

                assert_eq!(verdict, expected);
                assert_eq!(shape_asked.get(), shapes, "{}", expected.name());
                assert_eq!(budget_asked.get(), budgets, "{}", expected.name());
                reached.insert(verdict);

                // One verdict for the gossip crate: accept, and the message is handed on;
                // or ignore, and it is not handed on. Of the ignored ones only a message
                // above a budget is released.
                let act = hk_relay_act(true, verdict);
                let accepted = verdict == HkRelay::Accept;
                let above_a_budget = matches!(
                    verdict,
                    HkRelay::ForwardBudget | HkRelay::LargeFramesOfPeer | HkRelay::LargeFramesTotal
                );
                assert_eq!(
                    act,
                    HkRelayAct {
                        report: if accepted {
                            HkReport::Accept
                        } else {
                            HkReport::Ignore
                        },
                        release: above_a_budget,
                        deliver: accepted,
                    },
                    "{}",
                    expected.name()
                );
            }

            // Every answer there is was reached, and none of them leaves the gossip crate
            // without a verdict.
            assert_eq!(reached.len(), HkRelay::ALL.len());
            for verdict in HkRelay::ALL {
                assert!(reached.contains(&verdict), "{}", verdict.name());
                assert_ne!(hk_relay_act(true, verdict).report, HkReport::NotAsked);
            }

            let names: HashSet<&str> = HkRelay::ALL.iter().map(|verdict| verdict.name()).collect();
            assert_eq!(names.len(), HkRelay::ALL.len());
        }

        #[test]
        fn while_no_shape_check_is_installed_every_frame_passes_and_an_installed_one_decides() {
            let frames: [&[u8]; 3] = [&[], &[0], &[1, 2, 3]];

            for channel in [
                Channel::Consensus,
                Channel::ProposalParts,
                Channel::Liveness,
                Channel::Sync,
            ] {
                for frame in frames {
                    assert!(hk_shape_passes(None, channel, frame));
                }
            }

            let by_bytes: fn(Channel, &[u8]) -> bool = a_frame_that_starts_with_one;
            assert!(hk_shape_passes(Some(by_bytes), Channel::Consensus, &[1, 2, 3]));
            assert!(!hk_shape_passes(Some(by_bytes), Channel::Consensus, &[0]));
            assert!(!hk_shape_passes(Some(by_bytes), Channel::Consensus, &[]));

            let by_channel: fn(Channel, &[u8]) -> bool = a_frame_on_the_liveness_channel;
            assert!(hk_shape_passes(Some(by_channel), Channel::Liveness, &[0]));
            assert!(!hk_shape_passes(Some(by_channel), Channel::Consensus, &[0]));
        }

        #[test]
        fn a_frame_that_does_not_pass_the_shape_check_is_ignored_kept_as_seen_and_counted_by_its_kind(
        ) {
            // Ignored, and its id stays with the gossip crate's seen messages: a copy of it
            // is dropped there as seen and is not read again.
            assert_eq!(hk_relay_act(true, HkRelay::Shape), IGNORED_AND_KEPT_AS_SEEN);

            let mut book = book();
            book.admit(&1, PeerClass::Public);

            book.relay_counted(&1, Some(HkKind::Consensus), HkRelay::Shape);
            book.relay_counted(&1, Some(HkKind::Liveness), HkRelay::Shape);
            book.relay_counted(&1, Some(HkKind::Liveness), HkRelay::Accept);

            let of_1 = book.counts_of(&1).expect("peer 1 is connected");
            assert_eq!(of_1.relay_shape, 2);
            assert_eq!(of_1.refused_of(HkKind::Consensus), 1);
            assert_eq!(of_1.refused_of(HkKind::Liveness), 1);
            assert_eq!(of_1.refused_of(HkKind::ProposalParts), 0);
            assert_eq!(of_1.accepted_of(HkKind::Liveness), 1);
            assert_eq!(of_1.accepted_of(HkKind::Consensus), 0);
            assert_eq!(book.totals().relay_shape, 2);
            assert_eq!(book.counts_of(&2), Some(HkPeerCounts::default()));

            // It is no reason to close a connection or to take a peer out of the gate.
            assert_eq!(book.connections(), 5);
            assert!(book.is_admitted(&1));

            // Every other answer that is not "accept" has a count of its own.
            book.relay_counted(&2, None, HkRelay::NoSource);
            book.relay_counted(&2, None, HkRelay::UnknownChannel);
            book.relay_counted(&2, Some(HkKind::ProposalParts), HkRelay::ForwardBudget);
            book.relay_counted(&2, Some(HkKind::ProposalParts), HkRelay::LargeFramesOfPeer);
            book.relay_counted(&2, Some(HkKind::Consensus), HkRelay::LargeFramesTotal);

            let of_2 = book.counts_of(&2).expect("peer 2 is connected");
            assert_eq!(of_2.relay_without_source, 1);
            assert_eq!(of_2.relay_unknown_channel, 1);
            assert_eq!(of_2.relay_forward_budget, 1);
            assert_eq!(of_2.relay_large_of_peer, 1);
            assert_eq!(of_2.relay_large_total, 1);
            assert_eq!(of_2.relay_shape, 0);
            assert_eq!(of_2.refused_of(HkKind::ProposalParts), 2);
            assert_eq!(of_2.refused_of(HkKind::Consensus), 1);
            assert_eq!(of_2.accepted, [0; HK_KINDS]);
        }

        #[test]
        fn the_shape_check_is_not_run_for_a_frame_above_a_budget_and_that_frame_is_released() {
            let start = Instant::now();
            let check = the_counting_shape_check();
            let good = [1u8, 2, 3];
            let wrong = [0u8, 2, 3];
            let large_good = vec![1u8; HK_LARGE_FRAME_BYTES + 1];
            let large_wrong = vec![0u8; HK_LARGE_FRAME_BYTES + 1];
            let mut book = book();

            // A public peer forwards its burst at one instant: every frame is read, once.
            let before = shape_calls();
            for n in 0..HK_FORWARD_BURST {
                assert_eq!(
                    relayed(&mut book, check, 1, PeerClass::Public, false, &good, start),
                    HkRelay::Accept,
                    "forward {n}"
                );
            }
            assert_eq!(u64::from(shape_calls() - before), HK_FORWARD_BURST);

            // What it forwards above its budget is answered by the budget and is not read,
            // whatever its bytes are. It is ignored and released.
            let before = shape_calls();
            for frame in [&good[..], &wrong[..]] {
                let verdict =
                    relayed(&mut book, check, 1, PeerClass::Public, false, frame, start);
                assert_eq!(verdict, HkRelay::ForwardBudget);
                assert!(verdict.over_budget());
                assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_RELEASED);
            }
            assert_eq!(shape_calls(), before);

            // The large frames of a listed peer: its number per window is read, and a frame
            // above that number is not.
            let before = shape_calls();
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    relayed(&mut book, check, 8, PeerClass::Listed, true, &large_good, start),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
            assert_eq!((shape_calls() - before) as usize, HK_LARGE_FRAMES_PER_PEER);

            let before = shape_calls();
            for frame in [&large_good[..], &large_wrong[..]] {
                let verdict = relayed(&mut book, check, 8, PeerClass::Listed, true, frame, start);
                assert_eq!(verdict, HkRelay::LargeFramesOfPeer);
                assert!(verdict.over_budget());
                assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_RELEASED);
            }
            assert_eq!(shape_calls(), before);

            // The total of all public peers together: two peers use it up and each of their
            // frames is read; the frame of a third peer above the total is not.
            assert_eq!(book.numbers().large_frames_total, 2 * HK_LARGE_FRAMES_PER_PEER);
            let before = shape_calls();
            for peer in [2u8, 3] {
                for n in 0..HK_LARGE_FRAMES_PER_PEER {
                    assert_eq!(
                        relayed(
                            &mut book,
                            check,
                            peer,
                            PeerClass::Public,
                            true,
                            &large_good,
                            start
                        ),
                        HkRelay::Accept,
                        "peer {peer}, frame {n}"
                    );
                }
            }
            assert_eq!(
                (shape_calls() - before) as usize,
                2 * HK_LARGE_FRAMES_PER_PEER
            );

            let before = shape_calls();
            for frame in [&large_good[..], &large_wrong[..]] {
                let verdict = relayed(&mut book, check, 1, PeerClass::Public, true, frame, start);
                assert_eq!(verdict, HkRelay::LargeFramesTotal);
                assert!(verdict.over_budget());
                assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_RELEASED);
            }
            assert_eq!(shape_calls(), before);

            // Each is counted by the budget it was above, and none as a frame of a wrong
            // shape: none of them was read.
            let of_1 = book.counts_of(&1).expect("peer 1 is connected");
            assert_eq!(of_1.accepted_of(HkKind::Consensus), HK_FORWARD_BURST);
            assert_eq!(of_1.relay_forward_budget, 2);
            assert_eq!(of_1.relay_large_total, 2);
            assert_eq!(of_1.relay_large_of_peer, 0);
            assert_eq!(of_1.relay_shape, 0);
            assert_eq!(of_1.refused_of(HkKind::Consensus), 4);

            let of_8 = book.counts_of(&8).expect("peer 8 is connected");
            assert_eq!(of_8.relay_large_of_peer, 2);
            assert_eq!(of_8.relay_large_total, 0);
            assert_eq!(of_8.relay_shape, 0);
            assert_eq!(book.totals().relay_shape, 0);

            // The released frame, delivered at the same instant by a peer inside its
            // budgets, is looked at anew: it is read, once, and answered by its shape.
            let before = shape_calls();
            assert_eq!(
                relayed(&mut book, check, 2, PeerClass::Public, false, &good, start),
                HkRelay::Accept
            );
            assert_eq!(
                relayed(&mut book, check, 3, PeerClass::Public, false, &wrong, start),
                HkRelay::Shape
            );
            assert_eq!(shape_calls() - before, 2);
        }

        #[test]
        fn a_frame_that_does_not_pass_the_shape_check_has_used_the_budgets_it_was_inside() {
            let start = Instant::now();
            let check = the_counting_shape_check();
            let good = [1u8];
            let wrong = [0u8];
            let large_good = vec![1u8; HK_LARGE_FRAME_BYTES + 1];
            let large_wrong = vec![0u8; HK_LARGE_FRAME_BYTES + 1];
            let mut book = book();

            // A public peer forwards its burst, every frame of a wrong shape: each is
            // inside the budget, is read, and is ignored for its shape and not released.
            let before = shape_calls();
            for n in 0..HK_FORWARD_BURST {
                let verdict =
                    relayed(&mut book, check, 1, PeerClass::Public, false, &wrong, start);
                assert_eq!(verdict, HkRelay::Shape, "forward {n}");
                assert!(!verdict.over_budget());
                assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_KEPT_AS_SEEN);
            }
            assert_eq!(u64::from(shape_calls() - before), HK_FORWARD_BURST);

            // They used the peer's budget: a frame of a good shape that it forwards at that
            // instant is above it, and is not read.
            let before = shape_calls();
            assert_eq!(
                relayed(&mut book, check, 1, PeerClass::Public, false, &good, start),
                HkRelay::ForwardBudget
            );
            assert_eq!(shape_calls(), before);

            // The same with the large frames of a listed peer.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    relayed(&mut book, check, 8, PeerClass::Listed, true, &large_wrong, start),
                    HkRelay::Shape,
                    "frame {n}"
                );
            }
            let before = shape_calls();
            assert_eq!(
                relayed(&mut book, check, 8, PeerClass::Listed, true, &large_good, start),
                HkRelay::LargeFramesOfPeer
            );
            assert_eq!(shape_calls(), before);

            // And with the total of all public peers together.
            for peer in [2u8, 3] {
                for n in 0..HK_LARGE_FRAMES_PER_PEER {
                    assert_eq!(
                        relayed(
                            &mut book,
                            check,
                            peer,
                            PeerClass::Public,
                            true,
                            &large_wrong,
                            start
                        ),
                        HkRelay::Shape,
                        "peer {peer}, frame {n}"
                    );
                }
            }
            let before = shape_calls();
            assert_eq!(
                relayed(&mut book, check, 1, PeerClass::Public, true, &large_good, start),
                HkRelay::LargeFramesTotal
            );
            assert_eq!(shape_calls(), before);

            // Each frame has one count: by its shape when it was read, by the budget when
            // it was not.
            let of_1 = book.counts_of(&1).expect("peer 1 is connected");
            assert_eq!(of_1.relay_shape, HK_FORWARD_BURST);
            assert_eq!(of_1.relay_forward_budget, 1);
            assert_eq!(of_1.relay_large_total, 1);
            assert_eq!(of_1.refused_of(HkKind::Consensus), HK_FORWARD_BURST + 2);
            assert_eq!(of_1.accepted, [0; HK_KINDS]);

            let of_8 = book.counts_of(&8).expect("peer 8 is connected");
            assert_eq!(of_8.relay_shape as usize, HK_LARGE_FRAMES_PER_PEER);
            assert_eq!(of_8.relay_large_of_peer, 1);

            assert_eq!(
                book.totals().relay_shape as usize,
                HK_FORWARD_BURST as usize + 3 * HK_LARGE_FRAMES_PER_PEER
            );

            // No connection is closed for any of it.
            assert_eq!(book.connections(), 5);
        }

        #[test]
        fn of_the_ignored_messages_only_one_above_a_budget_is_released() {
            for verdict in HkRelay::ALL {
                let above_a_budget = matches!(
                    verdict,
                    HkRelay::ForwardBudget | HkRelay::LargeFramesOfPeer | HkRelay::LargeFramesTotal
                );
                assert_eq!(verdict.over_budget(), above_a_budget, "{}", verdict.name());

                let expected = if verdict == HkRelay::Accept {
                    ACCEPTED_AND_HANDED_ON
                } else if above_a_budget {
                    IGNORED_AND_RELEASED
                } else {
                    IGNORED_AND_KEPT_AS_SEEN
                };
                assert_eq!(hk_relay_act(true, verdict), expected, "{}", verdict.name());
            }

            // Answer by answer.
            assert!(hk_relay_act(true, HkRelay::ForwardBudget).release);
            assert!(hk_relay_act(true, HkRelay::LargeFramesOfPeer).release);
            assert!(hk_relay_act(true, HkRelay::LargeFramesTotal).release);
            assert!(!hk_relay_act(true, HkRelay::Shape).release);
            assert!(!hk_relay_act(true, HkRelay::NoSource).release);
            assert!(!hk_relay_act(true, HkRelay::UnknownChannel).release);
            assert!(!hk_relay_act(true, HkRelay::Accept).release);
        }

        #[test]
        fn a_frame_inside_its_budgets_with_a_good_shape_is_accepted_and_handed_on() {
            // The budget is asked first and the shape check after it, each once.
            let asked = RefCell::new(Vec::new());
            let verdict = hk_relay_decide(
                true,
                true,
                true,
                || {
                    asked.borrow_mut().push("shape");
                    true
                },
                || {
                    asked.borrow_mut().push("budget");
                    HkRelay::Accept
                },
            );
            assert_eq!(verdict, HkRelay::Accept);
            assert_eq!(*asked.borrow(), ["budget", "shape"]);
            assert_eq!(hk_relay_act(true, verdict), ACCEPTED_AND_HANDED_ON);

            // Through the book, for a public and for a listed peer: a frame of its own and
            // one it forwards, small and large.
            let start = Instant::now();
            let check = the_counting_shape_check();
            let good = [1u8, 2, 3];
            let large_good = vec![1u8; HK_LARGE_FRAME_BYTES + 1];

            for (peer, class) in [(1u8, PeerClass::Public), (8, PeerClass::Listed)] {
                let mut book = book();
                let before = shape_calls();

                for (own, frame) in [
                    (true, &good[..]),
                    (false, &good[..]),
                    (true, &large_good[..]),
                    (false, &large_good[..]),
                ] {
                    let verdict = relayed(&mut book, check, peer, class, own, frame, start);
                    assert_eq!(verdict, HkRelay::Accept, "peer {peer}, own {own}");
                    assert_eq!(hk_relay_act(true, verdict), ACCEPTED_AND_HANDED_ON);
                }

                // Each was read once and is counted as handed on; nothing is counted as
                // ignored.
                assert_eq!(shape_calls() - before, 4);
                let counts = book.counts_of(&peer).expect("the peer is connected");
                assert_eq!(counts.accepted_of(HkKind::Consensus), 4);
                assert_eq!(counts.refused, [0; HK_KINDS]);
                assert_eq!(counts.relay_shape, 0);
                assert_eq!(counts.relay_forward_budget, 0);
                assert_eq!(counts.relay_large_of_peer, 0);
                assert_eq!(counts.relay_large_total, 0);
            }
        }

        #[test]
        fn a_frame_of_a_peer_this_node_dials_is_shape_checked_whatever_the_budgets_hold() {
            let start = Instant::now();
            let check = the_counting_shape_check();
            let good = [1u8];
            let wrong = [0u8];
            let large_good = vec![1u8; HK_LARGE_FRAME_BYTES + 1];
            let large_wrong = vec![0u8; HK_LARGE_FRAME_BYTES + 1];
            let mut book = book();

            // The public peers have used up their total of large frames.
            for peer in [2u8, 3] {
                for n in 0..HK_LARGE_FRAMES_PER_PEER {
                    assert_eq!(
                        relayed(
                            &mut book,
                            check,
                            peer,
                            PeerClass::Public,
                            true,
                            &large_good,
                            start
                        ),
                        HkRelay::Accept,
                        "peer {peer}, frame {n}"
                    );
                }
            }
            assert_eq!(
                relayed(&mut book, check, 1, PeerClass::Public, true, &large_good, start),
                HkRelay::LargeFramesTotal
            );

            // The peer this node dials, at that instant: far more forwards and far more
            // large frames than any budget holds. Each is read once and accepted.
            let before = shape_calls();
            for n in 0..200u32 {
                assert_eq!(
                    relayed(&mut book, check, 7, PeerClass::Dialled, false, &good, start),
                    HkRelay::Accept,
                    "forward {n}"
                );
                assert_eq!(
                    relayed(
                        &mut book,
                        check,
                        7,
                        PeerClass::Dialled,
                        n % 2 == 0,
                        &large_good,
                        start
                    ),
                    HkRelay::Accept,
                    "large frame {n}"
                );
            }
            assert_eq!(shape_calls() - before, 400);

            // Its frame of a wrong shape is read and ignored for its shape, small or
            // large, and is not released.
            let before = shape_calls();
            for frame in [&wrong[..], &large_wrong[..]] {
                let verdict =
                    relayed(&mut book, check, 7, PeerClass::Dialled, false, frame, start);
                assert_eq!(verdict, HkRelay::Shape);
                assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_KEPT_AS_SEEN);
            }
            assert_eq!(shape_calls() - before, 2);

            // No budget ever answered for it.
            let of_7 = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(of_7.accepted_of(HkKind::Consensus), 400);
            assert_eq!(of_7.relay_shape, 2);
            assert_eq!(of_7.refused_of(HkKind::Consensus), 2);
            assert_eq!(of_7.relay_forward_budget, 0);
            assert_eq!(of_7.relay_large_of_peer, 0);
            assert_eq!(of_7.relay_large_total, 0);
            assert_eq!(of_7.own_above_rate, 0);

            // And its frames took no place of a budget of the others: the total of the
            // public peers is as full as it was, and a public peer's forwards have their
            // whole burst.
            assert_eq!(
                relayed(&mut book, check, 1, PeerClass::Public, true, &large_good, start),
                HkRelay::LargeFramesTotal
            );
            for n in 0..HK_FORWARD_BURST {
                assert_eq!(
                    relayed(&mut book, check, 1, PeerClass::Public, false, &good, start),
                    HkRelay::Accept,
                    "forward {n}"
                );
            }
        }

        #[test]
        fn a_peer_that_is_not_dialled_forwards_its_burst_and_then_its_rate_and_one_more_is_ignored() {
            let start = Instant::now();

            for (peer, class) in [(1u8, PeerClass::Public), (8, PeerClass::Listed)] {
                let mut book = book();
                let mut forward =
                    |now: Instant| book.relay_budget(&peer, class, false, 100, now, 0);

                // The burst, at one instant.
                for n in 0..HK_FORWARD_BURST {
                    assert_eq!(forward(start), HkRelay::Accept, "forward {n}");
                }
                assert_eq!(forward(start), HkRelay::ForwardBudget);

                // An eighth of a second fills one message, and not a millisecond less.
                assert_eq!(forward(start + millis(124)), HkRelay::ForwardBudget);
                assert_eq!(forward(start + millis(125)), HkRelay::Accept);
                assert_eq!(forward(start + millis(125)), HkRelay::ForwardBudget);

                // A second fills eight.
                for n in 0..HK_FORWARD_PER_SECOND {
                    assert_eq!(forward(start + millis(1_125)), HkRelay::Accept, "forward {n}");
                }
                assert_eq!(forward(start + millis(1_125)), HkRelay::ForwardBudget);

                // A long quiet time fills the burst and no more.
                for n in 0..HK_FORWARD_BURST {
                    assert_eq!(forward(start + secs(3_600)), HkRelay::Accept, "forward {n}");
                }
                assert_eq!(forward(start + secs(3_600)), HkRelay::ForwardBudget);
            }
        }

        #[test]
        fn a_message_of_the_peers_own_is_never_held_back_and_a_dialled_peer_has_no_budget() {
            let start = Instant::now();
            let mut book = book();

            // A public peer's own messages, far above its burst at one instant: all taken.
            for n in 0..(HK_OWN_BURST + 100) {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, true, 100, start, 0),
                    HkRelay::Accept,
                    "own {n}"
                );
            }
            let of_1 = book.counts_of(&1).expect("peer 1 is connected");
            assert_eq!(of_1.own_above_rate, 100);
            assert_eq!(of_1.own_above_rate_sustained, 0);

            // Its own messages used nothing of what it may forward.
            for n in 0..HK_FORWARD_BURST {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, false, 100, start, 0),
                    HkRelay::Accept,
                    "forward {n}"
                );
            }

            // A peer this node dials: forwards and large frames without a bound, and
            // nothing is kept or counted for it.
            for n in 0..1_000 {
                assert_eq!(
                    book.relay_budget(&7, PeerClass::Dialled, false, 100, start, 0),
                    HkRelay::Accept,
                    "forward {n}"
                );
                assert_eq!(
                    book.relay_budget(
                        &7,
                        PeerClass::Dialled,
                        n % 2 == 0,
                        HK_LARGE_FRAME_BYTES + 1,
                        start,
                        0
                    ),
                    HkRelay::Accept,
                    "large frame {n}"
                );
            }
            assert_eq!(book.counts_of(&7), Some(HkPeerCounts::default()));

            // Its large frames took no place of the public peers' total.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(
                        &2,
                        PeerClass::Public,
                        true,
                        HK_LARGE_FRAME_BYTES + 1,
                        start,
                        0
                    ),
                    HkRelay::Accept,
                    "large frame {n}"
                );
            }
        }

        #[test]
        fn a_peer_that_stays_above_the_rate_of_its_own_messages_for_ten_ticks_is_counted_once() {
            // The rule.
            let (mut over, counted) = hk_over_rate(None, 5);
            assert_eq!(
                over,
                HkOverRate {
                    since_tick: 5,
                    last_tick: 5,
                    counted: false,
                }
            );
            assert!(!counted);

            for tick in 6..15 {
                let (next, counted) = hk_over_rate(Some(over), tick);
                assert!(!counted, "tick {tick}");
                over = next;
            }

            let (over, counted) = hk_over_rate(Some(over), 15);
            assert!(counted);
            let (over, counted) = hk_over_rate(Some(over), 16);
            assert!(!counted);
            assert_eq!(over.since_tick, 5);

            // A tick without a message above the rate ends the time; the next starts anew.
            let (over, counted) = hk_over_rate(Some(over), 18);
            assert!(!counted);
            assert_eq!(over.since_tick, 18);
            assert!(!over.counted);

            // Through the book: the burst is used at one instant, then twenty messages come
            // in every second, where eight are filled.
            let start = Instant::now();
            let mut book = book();
            for _ in 0..HK_OWN_BURST {
                book.relay_budget(&1, PeerClass::Public, true, 100, start, 0);
            }

            for tick in 0..=30u64 {
                let now = start + secs(tick);
                for _ in 0..20 {
                    assert_eq!(
                        book.relay_budget(&1, PeerClass::Public, true, 100, now, tick),
                        HkRelay::Accept
                    );
                }

                let sustained = book
                    .counts_of(&1)
                    .expect("peer 1 is connected")
                    .own_above_rate_sustained;
                assert_eq!(sustained, u64::from(tick >= HK_OVER_RATE_TICKS), "tick {tick}");
            }

            // It is counted and nothing follows from it.
            assert_eq!(book.connections(), 5);
            assert!(book.counts_of(&1).expect("peer 1 is connected").own_above_rate > 0);
        }

        #[test]
        fn four_large_frames_of_one_peer_are_taken_in_ten_seconds_and_the_fifth_is_ignored() {
            let start = Instant::now();
            let large = HK_LARGE_FRAME_BYTES + 1;
            let mut book = book();
            let mut own = |bytes: usize, now: Instant| {
                book.relay_budget(&8, PeerClass::Listed, true, bytes, now, 0)
            };

            // A frame of exactly the bound is not a large frame.
            for _ in 0..20 {
                assert_eq!(own(HK_LARGE_FRAME_BYTES, start), HkRelay::Accept);
            }

            // Four large frames, one per second.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(own(large, start + secs(n as u64)), HkRelay::Accept, "frame {n}");
            }
            assert_eq!(own(large, start + secs(4)), HkRelay::LargeFramesOfPeer);

            // A frame that is not large passes all the while.
            assert_eq!(own(100, start + secs(4)), HkRelay::Accept);

            // The frame that was held back took no place. The first one leaves the window
            // ten seconds after it was taken, and not a millisecond before.
            assert_eq!(own(large, start + millis(9_999)), HkRelay::LargeFramesOfPeer);
            assert_eq!(own(large, start + secs(10)), HkRelay::Accept);
            assert_eq!(own(large, start + secs(10)), HkRelay::LargeFramesOfPeer);
            assert_eq!(own(large, start + secs(11)), HkRelay::Accept);
            assert_eq!(own(large, start + secs(11)), HkRelay::LargeFramesOfPeer);

            // The large frames the peer forwards have four of their own: the peer's own
            // frames, which are at their number here, take no place of them.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&8, PeerClass::Listed, false, large, start + secs(11), 0),
                    HkRelay::Accept,
                    "forwarded frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&8, PeerClass::Listed, false, large, start + secs(11), 0),
                HkRelay::LargeFramesOfPeer
            );

            // Another peer has its own four.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, true, large, start + secs(11), 0),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
        }

        #[test]
        fn eight_large_frames_of_all_public_peers_are_taken_in_ten_seconds_and_a_listed_peer_is_outside() {
            let start = Instant::now();
            let large = HK_LARGE_FRAME_BYTES + 1;
            let mut book = book();
            assert_eq!(book.numbers().large_frames_total, 8);

            // Two public peers deliver four each: the total of the public peers is used up.
            for peer in [1u8, 2] {
                for n in 0..HK_LARGE_FRAMES_PER_PEER {
                    assert_eq!(
                        book.relay_budget(&peer, PeerClass::Public, true, large, start, 0),
                        HkRelay::Accept,
                        "peer {peer}, frame {n}"
                    );
                }
            }
            assert_eq!(
                book.relay_budget(&3, PeerClass::Public, true, large, start, 0),
                HkRelay::LargeFramesTotal
            );
            assert_eq!(
                book.relay_budget(&3, PeerClass::Public, true, 100, start, 0),
                HkRelay::Accept
            );

            // The listed peer is outside the total: its own four are taken all the same.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&8, PeerClass::Listed, true, large, start, 0),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&8, PeerClass::Listed, true, large, start, 0),
                HkRelay::LargeFramesOfPeer
            );

            // Its frames did not count against the total either, and the frame of the
            // third public peer that was held back took no place of that peer's own four:
            // once the window has passed, and not a millisecond before, it has all four.
            assert_eq!(
                book.relay_budget(&3, PeerClass::Public, true, large, start + millis(9_999), 0),
                HkRelay::LargeFramesTotal
            );
            let later = start + secs(10);
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&3, PeerClass::Public, true, large, later, 0),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&3, PeerClass::Public, true, large, later, 0),
                HkRelay::LargeFramesOfPeer
            );

            // Four more of another public peer fill the total again.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, true, large, later, 0),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&2, PeerClass::Public, true, large, later, 0),
                HkRelay::LargeFramesTotal
            );

            // The total a node sets is never below its floor.
            assert_eq!(hk_large_frames_total_in_effect(0), 4);
            assert_eq!(hk_large_frames_total_in_effect(3), 4);
            assert_eq!(hk_large_frames_total_in_effect(4), 4);
            assert_eq!(hk_large_frames_total_in_effect(100), 100);

            let mut small = self::book();
            small.set_numbers(HkNumbers {
                large_frames_total: 4,
                ..HkNumbers::default()
            });
            for n in 0..4 {
                assert_eq!(
                    small.relay_budget(&1, PeerClass::Public, true, large, start, 0),
                    HkRelay::Accept,
                    "frame {n}"
                );
            }
            assert_eq!(
                small.relay_budget(&2, PeerClass::Public, true, large, start, 0),
                HkRelay::LargeFramesTotal
            );
        }

        #[test]
        fn the_large_frames_a_peer_forwards_take_no_place_of_its_own_large_frames() {
            let start = Instant::now();
            let large = HK_LARGE_FRAME_BYTES + 1;

            // A listed peer forwards more large frames than its number: four are taken, the
            // rest is ignored.
            let mut book = book();
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&8, PeerClass::Listed, false, large, start, 0),
                    HkRelay::Accept,
                    "forwarded frame {n}"
                );
            }
            for _ in 0..10 {
                assert_eq!(
                    book.relay_budget(&8, PeerClass::Listed, false, large, start, 0),
                    HkRelay::LargeFramesOfPeer
                );
            }

            // Its own large frames, at that instant, have their whole number all the same.
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&8, PeerClass::Listed, true, large, start, 0),
                    HkRelay::Accept,
                    "own frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&8, PeerClass::Listed, true, large, start, 0),
                HkRelay::LargeFramesOfPeer
            );

            // And the other way round: the peer's own frames take no place of the ones it
            // forwards.
            let mut book = self::book();
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, true, large, start, 0),
                    HkRelay::Accept,
                    "own frame {n}"
                );
            }
            assert_eq!(
                book.relay_budget(&1, PeerClass::Public, true, large, start, 0),
                HkRelay::LargeFramesOfPeer
            );
            for n in 0..HK_LARGE_FRAMES_PER_PEER {
                assert_eq!(
                    book.relay_budget(&1, PeerClass::Public, false, large, start, 0),
                    HkRelay::Accept,
                    "forwarded frame {n}"
                );
            }

            // For a public peer both count against the total of all public peers together:
            // with these eight it is used up.
            assert_eq!(book.numbers().large_frames_total, 2 * HK_LARGE_FRAMES_PER_PEER);
            assert_eq!(
                book.relay_budget(&2, PeerClass::Public, true, large, start, 0),
                HkRelay::LargeFramesTotal
            );

            // Each window ends with its own frames: ten seconds later both are free again.
            let later = start + secs(10);
            assert_eq!(
                book.relay_budget(&1, PeerClass::Public, true, large, later, 0),
                HkRelay::Accept
            );
            assert_eq!(
                book.relay_budget(&1, PeerClass::Public, false, large, later, 0),
                HkRelay::Accept
            );
        }

        #[test]
        fn a_shape_check_that_panics_is_told_apart_from_a_frame_of_a_wrong_shape_and_counted_apart(
        ) {
            let by_bytes: fn(Channel, &[u8]) -> bool = a_frame_that_starts_with_one;
            let panics: fn(Channel, &[u8]) -> bool = a_check_that_panics;

            // The three answers.
            assert_eq!(hk_shape_answer(None, Channel::Consensus, &[0]), HkShape::Passes);
            assert_eq!(
                hk_shape_answer(Some(by_bytes), Channel::Consensus, &[1, 2]),
                HkShape::Passes
            );
            assert_eq!(
                hk_shape_answer(Some(by_bytes), Channel::Consensus, &[0]),
                HkShape::Fails
            );
            assert_eq!(
                hk_shape_answer(Some(panics), Channel::Liveness, &[1, 2]),
                HkShape::Panicked
            );

            // For the verdict a check that panicked has answered no: the message is ignored
            // and kept as seen, like one of a wrong shape.
            assert!(!hk_shape_passes(Some(panics), Channel::Liveness, &[1, 2]));
            let verdict = hk_relay_decide(
                true,
                true,
                true,
                || hk_shape_passes(Some(panics), Channel::Liveness, &[1, 2]),
                || HkRelay::Accept,
            );
            assert_eq!(verdict, HkRelay::Shape);
            assert_eq!(hk_relay_act(true, verdict), IGNORED_AND_KEPT_AS_SEEN);

            // It is counted with the frames of a wrong shape and, apart, as a panic.
            let mut book = book();
            book.relay_counted(&1, Some(HkKind::Liveness), HkRelay::Shape);
            book.relay_counted(&1, Some(HkKind::Liveness), HkRelay::Shape);
            book.shape_panicked(&1);

            let of_1 = book.counts_of(&1).expect("peer 1 is connected");
            assert_eq!(of_1.relay_shape, 2);
            assert_eq!(of_1.relay_shape_panicked, 1);
            assert_eq!(of_1.refused_of(HkKind::Liveness), 2);
            assert_eq!(book.totals().relay_shape_panicked, 1);
            assert_eq!(
                book.counts_of(&2)
                    .expect("peer 2 is connected")
                    .relay_shape_panicked,
                0
            );

            // No connection is closed for it.
            assert_eq!(book.connections(), 5);
        }

        // -------------------------------------------------------------------
        // The peer that takes nothing
        // -------------------------------------------------------------------

        #[test]
        fn a_public_or_listed_peer_that_takes_nothing_for_thirty_ticks_is_counted_once_and_never_closed() {
            for (peer, class) in [(1u8, PeerClass::Public), (8, PeerClass::Listed)] {
                let mut book = book();

                for tick in 0..=2_000u64 {
                    let step = book.stall_observed(&peer, class, true, 5, tick);
                    assert_eq!(step.stalled_ticks, tick);
                    assert_eq!(step.counted_now, tick == HK_STALL_TICKS_COUNTED, "tick {tick}");
                    assert_eq!(step.close, HkStallClose::No, "tick {tick}");
                }

                let counts = book.counts_of(&peer).expect("the peer is connected");
                assert_eq!(counts.stalled, 1);
                assert_eq!(counts.stall_closed, 0);
                assert_eq!(counts.stall_close_held, 0);
                assert_eq!(book.stall_closed_at(&peer), None);
                assert_eq!(book.connections(), 5);
            }
        }

        #[test]
        fn a_dialled_peer_that_takes_nothing_for_120_ticks_is_closed_once_and_not_again_within_600_ticks() {
            let mut book = book();

            for tick in 0..HK_STALL_TICKS_CLOSED {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
                assert_eq!(step.counted_now, tick == HK_STALL_TICKS_COUNTED, "tick {tick}");
            }

            // The 120th observed tick: the connections of this peer are closed.
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, 120);
            assert_eq!(step.close, HkStallClose::Close);
            assert_eq!(step.stalled_ticks, 120);
            assert_eq!(book.stall_closed_at(&7), Some(120));
            assert_eq!(book.connections_of(&7), vec![7]);
            assert_eq!(book.connections_of(&1), vec![1]);

            // While they close nothing more is asked for.
            for tick in 121..=129 {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
            }
            let counts = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(counts.stalled, 1);
            assert_eq!(counts.stall_closed, 1);
            assert_eq!(counts.stall_close_held, 0);

            // The connections are gone and the peer is back. The tick of the close has
            // outlasted them.
            assert!(book.connection_closed(&7));
            book.peer_gone(&7);
            assert_eq!(book.stall_closed_at(&7), Some(120));
            book.connection_established(70, 7, false, None, 130);

            // It takes nothing again from tick 130 on. 120 ticks later the close is due and
            // is held back: the last one is less than 600 ticks old. That is said once.
            for tick in 130..250 {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
            }
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, 250);
            assert_eq!(step.close, HkStallClose::Held);
            for tick in 251..720 {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
            }

            // 600 ticks after the first close the connections are closed again.
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, 720);
            assert_eq!(step.close, HkStallClose::Close);
            assert_eq!(book.stall_closed_at(&7), Some(720));

            let total = book.totals();
            assert_eq!(total.stalled, 2);
            assert_eq!(total.stall_closed, 2);
            assert_eq!(total.stall_close_held, 1);

            // A close is forgotten once it holds back no further one.
            book.stall_forget(1_319);
            assert_eq!(book.stall_closed_at(&7), Some(720));
            book.stall_forget(1_320);
            assert_eq!(book.stall_closed_at(&7), None);
        }

        #[test]
        fn an_entry_that_is_taken_starts_the_time_anew_and_thirty_ticks_without_a_waiting_message_end_it(
        ) {
            let mut book = book();

            // A peer this node dials takes nothing for 100 ticks, then one entry.
            for tick in 0..=100u64 {
                book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
            }
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 6, 101);
            assert_eq!(step.stalled_ticks, 0);

            // The 120 ticks count from there.
            for tick in 102..221 {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 6, tick);
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
            }
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 6, 221);
            assert_eq!(step.close, HkStallClose::Close);

            // A public peer: a message waits at tick 100, then nothing waits for 29 ticks
            // and the peer takes nothing. The time goes on: at a tick without a waiting
            // message nothing is answered, and at the next one with a message the time is
            // the whole of it.
            let step = book.stall_observed(&1, PeerClass::Public, true, 9, 100);
            assert_eq!(step.stalled_ticks, 0);
            for tick in 101..=129u64 {
                let step = book.stall_observed(&1, PeerClass::Public, false, 9, tick);
                assert_eq!(step.stalled_ticks, 0, "tick {tick}");
                assert!(!step.counted_now, "tick {tick}");
            }
            let step = book.stall_observed(&1, PeerClass::Public, true, 9, 130);
            assert_eq!(step.stalled_ticks, 30);
            assert!(step.counted_now);

            // Nothing waits for 30 ticks in a row, from tick 131 on: that ends the time. The
            // next message that waits starts a new one.
            for tick in 131..=161u64 {
                book.stall_observed(&1, PeerClass::Public, false, 9, tick);
            }
            let step = book.stall_observed(&1, PeerClass::Public, true, 9, 162);
            assert_eq!(step.stalled_ticks, 0);
            assert!(!step.counted_now);

            // One tick less without a waiting message does not end it.
            let step = book.stall_observed(&2, PeerClass::Public, true, 9, 100);
            assert_eq!(step.stalled_ticks, 0);
            for tick in 101..=130u64 {
                book.stall_observed(&2, PeerClass::Public, false, 9, tick);
            }
            let step = book.stall_observed(&2, PeerClass::Public, true, 9, 131);
            assert_eq!(step.stalled_ticks, 31);
            assert!(step.counted_now);

            // An entry that is taken while nothing waits ends the time as well.
            let step = book.stall_observed(&3, PeerClass::Public, true, 9, 100);
            assert_eq!(step.stalled_ticks, 0);
            book.stall_observed(&3, PeerClass::Public, false, 10, 101);
            let step = book.stall_observed(&3, PeerClass::Public, true, 10, 102);
            assert_eq!(step.stalled_ticks, 0);
            for tick in 103..132 {
                let step = book.stall_observed(&3, PeerClass::Public, true, 10, tick);
                assert!(!step.counted_now, "tick {tick}");
            }
            let step = book.stall_observed(&3, PeerClass::Public, true, 10, 132);
            assert!(step.counted_now);

            assert_eq!(book.counts_of(&1).expect("peer 1 is connected").stalled, 1);
            assert_eq!(book.counts_of(&2).expect("peer 2 is connected").stalled, 1);
            assert_eq!(book.counts_of(&3).expect("peer 3 is connected").stalled, 1);

            // A peer of which nothing is kept is never counted or closed.
            let step = book.stall_observed(&99, PeerClass::Dialled, true, 1, 10_000);
            assert_eq!(
                step,
                HkStallStep {
                    stalled_ticks: 0,
                    counted_now: false,
                    close: HkStallClose::No,
                }
            );
        }

        #[test]
        fn a_dialled_peer_that_takes_nothing_is_closed_also_when_a_message_waits_only_now_and_then(
        ) {
            // A chain that stands still: a message is queued for the peer every six
            // seconds and is dropped from its queue before the next one comes, so at five
            // ticks of six nothing waits. The peer takes none of them.
            let mut book = book();
            let mut counted_at = Vec::new();
            let mut closed_at = Vec::new();

            for tick in 0..=126u64 {
                let waiting = tick % 6 == 0;
                let step = book.stall_observed(&7, PeerClass::Dialled, waiting, 5, tick);
                if step.counted_now {
                    counted_at.push(tick);
                }
                if step.close == HkStallClose::Close {
                    closed_at.push(tick);
                }
            }

            // Counted at the first tick with a waiting message from 30 on, and closed at
            // the first one from 120 on, once.
            assert_eq!(counted_at, vec![30]);
            assert_eq!(closed_at, vec![120]);
            assert_eq!(book.stall_closed_at(&7), Some(120));

            // A peer that takes an entry now and then is never measured that long.
            let mut book = self::book();
            for tick in 0..=1_000u64 {
                let waiting = tick % 6 == 0;
                let taken = tick / 60;
                let step = book.stall_observed(&7, PeerClass::Dialled, waiting, taken, tick);
                assert!(step.stalled_ticks < 60, "tick {tick}");
                assert_eq!(step.close, HkStallClose::No, "tick {tick}");
            }
        }

        #[test]
        fn a_time_without_ticks_closes_no_link_of_a_peer_that_takes_nothing() {
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);
            let mut book = book();

            // The loop observes a hundred ticks; the peer takes nothing in ninety-nine.
            clock.observe(start);
            for second in 1..=100u64 {
                let tick = clock.observe(start + secs(second));
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "second {second}");
            }

            // The loop does not run for ten minutes, and its timer makes up the ticks it
            // missed at once: nothing of that time is counted for the peer.
            let resumed = start + secs(100 + 600);
            for _ in 0..600 {
                let tick = clock.observe(resumed);
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.stalled_ticks, 99);
                assert_eq!(step.close, HkStallClose::No);
            }

            // Twenty more observed ticks without a take: still nothing. The next closes.
            for second in 1..=20u64 {
                let tick = clock.observe(resumed + secs(second));
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_eq!(step.close, HkStallClose::No, "second {second}");
            }
            let tick = clock.observe(resumed + secs(21));
            let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
            assert_eq!(step.stalled_ticks, HK_STALL_TICKS_CLOSED);
            assert_eq!(step.close, HkStallClose::Close);
        }

        #[test]
        fn with_its_close_switched_off_a_dialled_peer_that_takes_nothing_is_counted_and_stays() {
            let mut book = book();
            book.set_numbers(HkNumbers {
                stall_close: false,
                ..HkNumbers::default()
            });

            let mut held_at = Vec::new();
            for tick in 0..=2_000u64 {
                let step = book.stall_observed(&7, PeerClass::Dialled, true, 5, tick);
                assert_ne!(step.close, HkStallClose::Close, "tick {tick}");
                if step.close == HkStallClose::Held {
                    held_at.push(tick);
                }
            }

            assert_eq!(held_at, vec![HK_STALL_TICKS_CLOSED]);
            let counts = book.counts_of(&7).expect("peer 7 is connected");
            assert_eq!(counts.stalled, 1);
            assert_eq!(counts.stall_close_held, 1);
            assert_eq!(counts.stall_closed, 0);
            assert_eq!(book.stall_closed_at(&7), None);

            // The rule by itself.
            let dialled = PeerClass::Dialled;
            assert_eq!(hk_stall_follows(dialled, 119, true, None, 119), HkStallClose::No);
            assert_eq!(hk_stall_follows(dialled, 120, true, None, 120), HkStallClose::Close);
            assert_eq!(hk_stall_follows(dialled, 120, false, None, 120), HkStallClose::Held);
            assert_eq!(
                hk_stall_follows(dialled, 120, true, Some(1_000), 1_599),
                HkStallClose::Held
            );
            assert_eq!(
                hk_stall_follows(dialled, 120, true, Some(1_000), 1_600),
                HkStallClose::Close
            );
            for class in [PeerClass::Public, PeerClass::Listed] {
                assert_eq!(
                    hk_stall_follows(class, 1_000_000, true, None, 1_000_000),
                    HkStallClose::No
                );
            }
        }

        // -------------------------------------------------------------------
        // The sync server's budget
        // -------------------------------------------------------------------

        #[test]
        fn the_seventh_request_of_public_peers_in_service_is_dropped_and_no_channel_is_stored_for_it() {
            let now = Instant::now();
            let mut book = book();
            let mut channels: TimedMap<u64, &'static str> = TimedMap::new(8, secs(30));
            let public = PeerClass::Public;

            // Six requests of three public peers are taken.
            for request in 1..=6u64 {
                let peer = [1u8, 2, 3][(request % 3) as usize];
                assert_eq!(
                    arrive(&mut book, &mut channels, request, peer, public, now),
                    HkSyncAdmit::Taken,
                    "request {request}"
                );
            }
            assert_eq!(
                arrive(&mut book, &mut channels, 7, 3, public, now),
                HkSyncAdmit::InService
            );

            // Nothing is kept of the seventh request.
            assert!(!HkSyncAdmit::InService.serves());
            assert_eq!(channels.len(), 6);
            assert!(!channels.contains_key(&7));
            assert_eq!(book.sync_held(), 6);
            assert_eq!(book.sync_in_service(false), 6);
            assert_eq!(
                book.counts_of(&3)
                    .expect("peer 3 is connected")
                    .sync_over_in_service,
                1
            );
            assert_eq!(book.totals().sync_over_in_service, 1);

            // The reply to the first makes room for one more, and for one only.
            assert!(book.sync_replied(&1, 1_000));
            assert!(book.release_sync(&1));
            assert_eq!(channels.remove(&1), Some("waits for its reply"));
            assert_eq!(book.sync_in_service(false), 5);

            assert_eq!(arrive(&mut book, &mut channels, 8, 3, public, now), HkSyncAdmit::Taken);
            assert_eq!(
                arrive(&mut book, &mut channels, 9, 1, public, now),
                HkSyncAdmit::InService
            );
            assert_eq!(channels.len(), 6);
            assert_eq!(book.sync_in_service(false), 6);
        }

        #[test]
        fn the_five_requests_a_client_sends_at_once_are_all_taken_from_a_public_and_from_a_listed_peer(
        ) {
            let now = Instant::now();

            for (peer, class) in [(1u8, PeerClass::Public), (8, PeerClass::Listed)] {
                let listed = class == PeerClass::Listed;
                let mut book = book();
                let mut channels: TimedMap<u64, &'static str> = TimedMap::new(8, secs(30));

                // Five requests of one peer at one instant: each is taken and has its
                // channel.
                for request in 1..=5u64 {
                    assert_eq!(
                        arrive(&mut book, &mut channels, request, peer, class, now),
                        HkSyncAdmit::Taken,
                        "peer {peer}, request {request}"
                    );
                }
                assert_eq!(book.sync_in_service(listed), 5);
                assert_eq!(channels.len(), 5);

                // What they are charged together is less than one peer may owe.
                let charged = 5 * book.sync_charge();
                assert_eq!(book.sync_owed(listed, now), charged);
                assert!(charged < book.numbers().sync.peer_bytes);

                let counts = book.counts_of(&peer).expect("the peer is connected");
                assert_eq!(counts.sync_over_in_service, 0);
                assert_eq!(counts.sync_over_peer_bytes, 0);
                assert_eq!(counts.sync_over_pool_bytes, 0);
            }
        }

        #[test]
        fn a_request_is_charged_an_eighth_of_the_bytes_of_one_peer_when_it_is_taken_and_the_reply_corrects_it(
        ) {
            let now = Instant::now();
            let mut book = book();
            let charge = book.sync_charge();
            assert_eq!(HK_SYNC_CHARGE_PARTS, 8);
            assert_eq!(charge, book.numbers().sync.peer_bytes / 8);
            assert_eq!(charge, 4 * MIB);

            // The largest answer a request can get is not what a request is charged.
            assert_eq!(book.numbers().sync_estimate, 32 * MIB);
            book.set_sync_estimate(MIB);
            assert_eq!(book.sync_charge(), charge);

            // Taken: charged the estimate, to the public peers together and to the peer
            // itself.
            assert_eq!(book.sync_owed(false, now), 0);
            assert_eq!(book.sync_admit(1, &1, PeerClass::Public, now), HkSyncAdmit::Taken);
            assert_eq!(book.sync_owed(false, now), charge);
            assert_eq!(book.sync_owed_of(&1, now), Some(charge));
            assert_eq!(book.sync_owed(true, now), 0);

            // The reply: corrected to the bytes sent, here more than the estimate.
            assert!(book.sync_replied(&1, 20 * MIB));
            assert_eq!(book.sync_owed(false, now), 20 * MIB);
            assert_eq!(book.sync_owed_of(&1, now), Some(20 * MIB));
            assert_eq!(book.sync_in_service(false), 0);
            assert_eq!(
                book.counts_of(&1)
                    .expect("peer 1 is connected")
                    .sync_answer_bytes,
                20 * MIB
            );

            // A second reply for the same request corrects nothing.
            assert!(!book.sync_replied(&1, 30 * MIB));
            assert_eq!(book.sync_owed(false, now), 20 * MIB);

            // Time pays it off: half a window pays half of each budget.
            let later = now + secs(5);
            assert_eq!(book.sync_owed(false, later), 0);
            assert_eq!(book.sync_owed_of(&1, later), Some(4 * MIB));

            // A request that is taken and then not served gets all of it back.
            assert_eq!(
                book.sync_admit(3, &3, PeerClass::Public, later),
                HkSyncAdmit::Taken
            );
            assert_eq!(book.sync_owed(false, later), charge);
            assert!(book.sync_cancel(&3));
            assert_eq!(book.sync_owed(false, later), 0);
            assert_eq!(book.sync_owed_of(&3, later), Some(0));
            assert_eq!(book.sync_in_service(false), 0);
            assert!(!book.sync_cancel(&3));

            // The estimate follows the answer bytes of one peer.
            let mut wide = self::book();
            wide.set_numbers(HkNumbers {
                sync: HkSyncBudget {
                    peer_bytes: 64 * MIB,
                    ..HkSyncBudget::default()
                },
                ..HkNumbers::default()
            });
            assert_eq!(wide.sync_charge(), 8 * MIB);
        }

        #[test]
        fn a_request_this_node_ends_without_an_answer_gives_its_place_and_its_charge_back_at_once(
        ) {
            let now = Instant::now();
            let charge = book().sync_charge();

            // Five ways in which this node ends a request without an answer: its channel
            // waited its age limit; its channel is released; a failure is reported for it
            // after this node took its channel away; no channel could be stored for it;
            // the engine replied with no bytes.
            for way in 0..5 {
                let mut book = book();

                assert_eq!(book.sync_admit(1, &1, PeerClass::Public, now), HkSyncAdmit::Taken);
                book.hold_sync_since(1, 1, now);
                assert_eq!(book.sync_admit(2, &8, PeerClass::Listed, now), HkSyncAdmit::Taken);
                book.hold_sync_since(2, 8, now);

                // Beside them a request of another public peer that the engine answered.
                assert_eq!(book.sync_admit(3, &2, PeerClass::Public, now), HkSyncAdmit::Taken);
                assert!(book.sync_replied(&3, 2 * MIB));

                assert_eq!(book.sync_owed(false, now), charge + 2 * MIB);
                assert_eq!(book.sync_owed(true, now), charge);
                assert_eq!(book.sync_owed_of(&1, now), Some(charge));

                match way {
                    0 => book.retain_sync(|_| false),
                    1 => {
                        assert!(book.release_sync(&1));
                        assert!(book.release_sync(&2));
                    }
                    2 => {
                        assert!(!book.sync_failed(&1, false));
                        assert!(!book.sync_failed(&2, false));
                    }
                    3 => {
                        assert!(book.sync_cancel(&1));
                        assert!(book.sync_cancel(&2));
                    }
                    _ => {
                        assert!(book.sync_replied(&1, 0));
                        assert!(book.sync_replied(&2, 0));
                    }
                }

                // The requests are out of service and nothing is owed for them: not by
                // the peers of their class together, not by the peer itself.
                assert_eq!(book.sync_in_service(false), 0, "way {way}");
                assert_eq!(book.sync_in_service(true), 0, "way {way}");
                assert_eq!(book.sync_owed(false, now), 2 * MIB, "way {way}");
                assert_eq!(book.sync_owed(true, now), 0, "way {way}");
                assert_eq!(book.sync_owed_of(&1, now), Some(0), "way {way}");

                // What was sent for the answered request stays owed.
                assert_eq!(book.sync_owed_of(&2, now), Some(2 * MIB), "way {way}");

                // A reply that comes after the end corrects nothing.
                assert!(!book.sync_replied(&1, 30 * MIB));
                assert_eq!(book.sync_owed(false, now), 2 * MIB, "way {way}");

                // Nothing of them is left among the requests that stay in service without
                // a channel.
                assert_eq!(book.sync_sweep_left(now + secs(60), secs(30)), 0, "way {way}");
            }
        }

        #[test]
        fn a_peer_that_asks_six_times_and_closes_keeps_six_places_and_its_charge_until_the_replies_or_the_age(
        ) {
            let now = Instant::now();
            let charge = book().sync_charge();

            for way in 0..2 {
                let mut book = book();
                let mut channels: TimedMap<u64, &'static str> = TimedMap::new(8, secs(30));

                // Six requests of one public peer are taken. Each has its channel, stored
                // at this time of the loop's clock.
                for request in 1..=6u64 {
                    assert_eq!(
                        book.sync_admit(request, &1, PeerClass::Public, now),
                        HkSyncAdmit::Taken,
                        "request {request}"
                    );
                    assert!(channels.insert(request, "waits for its reply", now).is_ok());
                    book.hold_sync_since(request, 1, now);
                }

                // The peer closes the connection it asked on and keeps another one: each
                // request fails while its channel still waits.
                for request in 1..=6u64 {
                    let waited = channels.remove(&request).is_some();
                    assert!(waited, "request {request}");
                    assert!(book.sync_failed(&request, waited), "request {request}");
                }
                assert!(channels.is_empty());
                assert_eq!(book.sync_held(), 0);

                // The engine still serves the six: their places stay taken, and what they
                // were charged stands, for the public peers together and for the peer.
                assert_eq!(book.sync_in_service(false), 6);
                assert_eq!(book.sync_owed(false, now), 6 * charge);
                assert_eq!(book.sync_owed_of(&1, now), Some(6 * charge));

                // No seventh request is taken, not of this peer and not of another, and
                // the look at the waiting channels at a tick changes nothing.
                assert_eq!(
                    book.sync_admit(7, &1, PeerClass::Public, now),
                    HkSyncAdmit::InService
                );
                assert_eq!(
                    book.sync_admit(8, &2, PeerClass::Public, now),
                    HkSyncAdmit::InService
                );
                book.retain_sync(|request| channels.contains_key(request));
                assert_eq!(book.sync_in_service(false), 6);
                assert_eq!(book.sync_owed(false, now), 6 * charge);
                assert_eq!(book.sync_owed_of(&1, now), Some(6 * charge));

                match way {
                    // The engine's replies arrive. None can be sent any more; each frees
                    // its place and puts its bytes in the place of the estimate.
                    0 => {
                        for request in 1..=6u64 {
                            assert!(book.sync_replied(&request, 1_000), "request {request}");
                            assert!(!book.release_sync(&request));
                            assert_eq!(book.sync_in_service(false), (6 - request) as usize);
                        }
                        assert_eq!(book.sync_owed(false, now), 6_000);
                        assert_eq!(book.sync_owed_of(&1, now), Some(6_000));
                        assert_eq!(book.sync_sweep_left(now + secs(30), secs(30)), 0);
                    }
                    // No reply comes. The places stay taken up to the age limit, counted
                    // from the time the channels were stored, and are free from then on.
                    _ => {
                        assert_eq!(book.sync_sweep_left(now + secs(29), secs(30)), 0);
                        assert_eq!(book.sync_in_service(false), 6);
                        assert_eq!(book.sync_sweep_left(now + secs(30), secs(30)), 6);
                        assert_eq!(book.sync_in_service(false), 0);

                        // What they were charged is not given back: it stays owed, as for
                        // an answer that was sent, and only time pays it off.
                        assert_eq!(book.sync_owed(false, now), 6 * charge);
                        assert_eq!(book.sync_owed_of(&1, now), Some(6 * charge));

                        // A reply that comes after that corrects nothing.
                        assert!(!book.sync_replied(&1, 30 * MIB));
                        assert_eq!(book.sync_owed(false, now), 6 * charge);
                    }
                }

                // A place is free again for another public peer.
                assert_eq!(
                    book.sync_admit(9, &2, PeerClass::Public, now),
                    HkSyncAdmit::Taken,
                    "way {way}"
                );
            }
        }

        #[test]
        fn the_requests_of_a_peer_without_a_connection_stay_in_service_and_charged_until_the_reply_or_the_age(
        ) {
            let now = Instant::now();
            let mut book = book();
            let charge = book.sync_charge();

            assert_eq!(book.sync_admit(1, &1, PeerClass::Public, now), HkSyncAdmit::Taken);
            book.hold_sync_since(1, 1, now);
            assert_eq!(book.sync_admit(2, &8, PeerClass::Listed, now), HkSyncAdmit::Taken);
            book.hold_sync_since(2, 8, now);

            // No connection of either peer is left. Their response channels are named, to
            // be dropped, and no channel waits any more.
            assert_eq!(book.peer_gone(&1).sync_requests, vec![1u64]);
            assert_eq!(book.peer_gone(&8).sync_requests, vec![2u64]);
            assert_eq!(book.sync_held(), 0);

            // The engine still serves both requests: each keeps its place and what it was
            // charged to the peers of its class together. The budget of the peer by itself
            // ended with the peer.
            assert_eq!(book.sync_in_service(false), 1);
            assert_eq!(book.sync_in_service(true), 1);
            assert_eq!(book.sync_owed(false, now), charge);
            assert_eq!(book.sync_owed(true, now), charge);
            assert_eq!(book.sync_owed_of(&1, now), None);

            // The failure that is reported for each of them afterwards, when no channel
            // waits any more, changes nothing; nor does the look at the waiting channels
            // at a tick, nor a second end of the peer.
            assert!(book.sync_failed(&1, false));
            assert!(book.sync_failed(&2, false));
            book.retain_sync(|_| false);
            assert!(book.peer_gone(&1).sync_requests.is_empty());
            assert_eq!(book.sync_in_service(false), 1);
            assert_eq!(book.sync_in_service(true), 1);
            assert_eq!(book.sync_owed(false, now), charge);
            assert_eq!(book.sync_owed(true, now), charge);

            // Peer 1 is back before the engine's reply. The reply frees the place and puts
            // its bytes in the place of the estimate; the new budget of the peer by itself
            // is charged those bytes, and nothing goes below zero.
            book.connection_established(11, 1, true, None, 0);
            assert_eq!(book.sync_owed_of(&1, now), Some(0));
            assert!(book.sync_replied(&1, 2 * MIB));
            assert_eq!(book.sync_in_service(false), 0);
            assert_eq!(book.sync_owed(false, now), 2 * MIB);
            assert_eq!(book.sync_owed_of(&1, now), Some(2 * MIB));

            // No reply comes for the request of the listed peer: its age ends it, and what
            // it was charged stays owed.
            assert_eq!(book.sync_sweep_left(now + secs(29), secs(30)), 0);
            assert_eq!(book.sync_in_service(true), 1);
            assert_eq!(book.sync_sweep_left(now + secs(30), secs(30)), 1);
            assert_eq!(book.sync_in_service(true), 0);
            assert_eq!(book.sync_owed(true, now), charge);
        }

        #[test]
        fn a_request_that_failed_while_its_channel_waited_never_keeps_its_place_for_good() {
            let now = Instant::now();
            let mut book = book();
            let charge = book.sync_charge();

            // Request 1: its channel was stored at a known time. Request 2: no such time
            // is known. Request 3: its channel still waits.
            assert_eq!(book.sync_admit(1, &1, PeerClass::Public, now), HkSyncAdmit::Taken);
            book.hold_sync_since(1, 1, now);
            assert_eq!(book.sync_admit(2, &2, PeerClass::Public, now), HkSyncAdmit::Taken);
            book.hold_sync(2, 2);
            assert_eq!(book.sync_admit(3, &3, PeerClass::Public, now), HkSyncAdmit::Taken);
            book.hold_sync_since(3, 3, now);

            assert!(book.sync_failed(&1, true));
            assert!(book.sync_failed(&2, true));
            // A second report of the same failure changes nothing.
            assert!(book.sync_failed(&1, true));
            assert!(book.sync_failed(&1, false));
            assert_eq!(book.sync_held(), 1);
            assert_eq!(book.sync_in_service(false), 3);

            // The request without a time ends at the next sweep.
            assert_eq!(book.sync_sweep_left(now + secs(20), secs(30)), 1);
            assert_eq!(book.sync_in_service(false), 2);

            // The request with a time ends at its age, counted from that time.
            assert_eq!(book.sync_sweep_left(now + secs(29), secs(30)), 0);
            assert_eq!(book.sync_sweep_left(now + secs(30), secs(30)), 1);
            assert_eq!(book.sync_in_service(false), 1);

            // The request whose channel waits is not ended by this sweep at any age: its
            // channel has its own age limit.
            assert_eq!(book.sync_sweep_left(now + secs(300), secs(30)), 0);
            assert_eq!(book.sync_in_service(false), 1);
            assert_eq!(book.sync_held(), 1);

            // Nothing was given back for the two that failed.
            assert_eq!(book.sync_owed(false, now), 3 * charge);

            // A request of a peer this node dials is in no count: its failure only ends
            // the wait of its channel.
            assert_eq!(
                book.sync_admit(100, &7, PeerClass::Dialled, now),
                HkSyncAdmit::Exempt
            );
            book.hold_sync_since(100, 7, now);
            assert_eq!(book.sync_held(), 2);
            assert!(!book.sync_failed(&100, true));
            assert_eq!(book.sync_held(), 1);
            assert_eq!(book.sync_in_service(false), 1);
            assert_eq!(book.sync_in_service(true), 0);
        }

        #[test]
        fn the_share_of_the_listed_peers_stays_free_while_the_public_peers_have_used_theirs_up() {
            let now = Instant::now();
            let mut book = book();

            // Two requests of public peers that were each answered with the largest answer:
            // the public peers together owe their whole budget, and nothing is in service.
            for (request, peer) in [(1u64, 1u8), (2, 2)] {
                assert_eq!(
                    book.sync_admit(request, &peer, PeerClass::Public, now),
                    HkSyncAdmit::Taken
                );
                assert!(book.sync_replied(&request, 32 * MIB));
            }
            assert_eq!(book.sync_in_service(false), 0);
            assert_eq!(book.sync_owed(false, now), 64 * MIB);

            // A third public peer is dropped for the budget of all, the first for its own.
            assert_eq!(
                book.sync_admit(3, &3, PeerClass::Public, now),
                HkSyncAdmit::PoolBytes
            );
            assert_eq!(
                book.sync_admit(4, &1, PeerClass::Public, now),
                HkSyncAdmit::PeerBytes
            );
            assert_eq!(book.sync_in_service(false), 0);

            // The listed peer is served all the same, up to the number of its own class.
            for request in 10..16u64 {
                assert_eq!(
                    book.sync_admit(request, &8, PeerClass::Listed, now),
                    HkSyncAdmit::Taken,
                    "request {request}"
                );
            }
            assert_eq!(
                book.sync_admit(16, &8, PeerClass::Listed, now),
                HkSyncAdmit::InService
            );
            assert_eq!(book.sync_in_service(true), 6);
            assert_eq!(book.sync_owed(true, now), 6 * book.sync_charge());

            // What the listed peers use is theirs alone: nothing of it is charged to the
            // public peers or to the listed peer by itself, and their requests in service
            // take no place of the public peers.
            assert_eq!(book.sync_owed(false, now), 64 * MIB);
            assert_eq!(book.sync_owed_of(&8, now), Some(0));
            assert_eq!(book.sync_in_service(false), 0);

            let later = now + secs(10);
            assert_eq!(
                book.sync_admit(5, &3, PeerClass::Public, later),
                HkSyncAdmit::Taken
            );
            assert_eq!(book.sync_in_service(false), 1);
            assert_eq!(book.sync_in_service(true), 6);

            assert_eq!(
                book.counts_of(&3)
                    .expect("peer 3 is connected")
                    .sync_over_pool_bytes,
                1
            );
            assert_eq!(
                book.counts_of(&1)
                    .expect("peer 1 is connected")
                    .sync_over_peer_bytes,
                1
            );
            assert_eq!(
                book.counts_of(&8)
                    .expect("peer 8 is connected")
                    .sync_over_in_service,
                1
            );
        }

        #[test]
        fn a_request_of_a_dialled_peer_is_always_taken_and_never_counted_or_charged() {
            let now = Instant::now();
            let mut book = book();

            // The public peers are at the number of their requests in service.
            for request in 1..=6u64 {
                let peer = [1u8, 2, 3][(request % 3) as usize];
                assert_eq!(
                    book.sync_admit(request, &peer, PeerClass::Public, now),
                    HkSyncAdmit::Taken,
                    "request {request}"
                );
            }
            assert_eq!(
                book.sync_admit(7, &3, PeerClass::Public, now),
                HkSyncAdmit::InService
            );
            let owed = 6 * book.sync_charge();

            for request in 100..200u64 {
                assert_eq!(
                    book.sync_admit(request, &7, PeerClass::Dialled, now),
                    HkSyncAdmit::Exempt
                );
            }
            assert!(HkSyncAdmit::Exempt.serves());
            assert!(HkSyncAdmit::Taken.serves());
            assert!(!HkSyncAdmit::PeerBytes.serves());
            assert!(!HkSyncAdmit::PoolBytes.serves());

            // Nothing of it is in service, owed or counted.
            assert_eq!(book.sync_in_service(false), 6);
            assert_eq!(book.sync_in_service(true), 0);
            assert_eq!(book.sync_owed(false, now), owed);
            assert_eq!(book.sync_owed(true, now), 0);
            assert_eq!(book.sync_owed_of(&7, now), Some(0));

            // And its reply corrects and counts nothing.
            assert!(!book.sync_replied(&100, 5 * MIB));
            assert_eq!(book.counts_of(&7), Some(HkPeerCounts::default()));
            assert_eq!(book.sync_owed(false, now), owed);
        }

        #[test]
        fn a_request_leaves_the_requests_in_service_with_its_reply_its_release_and_the_sweep() {
            let now = Instant::now();

            for way in 0..3 {
                let mut book = book();

                assert_eq!(book.sync_admit(1, &1, PeerClass::Public, now), HkSyncAdmit::Taken);
                book.hold_sync(1, 1);
                assert_eq!(book.sync_admit(2, &8, PeerClass::Listed, now), HkSyncAdmit::Taken);
                book.hold_sync(2, 8);
                assert_eq!(book.sync_in_service(false), 1);
                assert_eq!(book.sync_in_service(true), 1);

                match way {
                    // The engine's reply.
                    0 => {
                        assert!(book.sync_replied(&1, 10));
                        assert!(book.sync_replied(&2, 10));
                    }
                    // Its channel is released by this node.
                    1 => {
                        assert!(book.release_sync(&1));
                        assert!(book.release_sync(&2));
                    }
                    // Its channel waited its age limit.
                    _ => book.retain_sync(|_| false),
                }

                assert_eq!(book.sync_in_service(false), 0, "way {way}");
                assert_eq!(book.sync_in_service(true), 0, "way {way}");
            }
        }

        #[test]
        fn a_number_of_the_sync_budget_below_its_floor_is_raised_and_named() {
            let (kept, lines) = HkSyncBudget::default().with_floors();
            assert_eq!(kept, HkSyncBudget::default());
            assert!(lines.is_empty());

            let (raised, lines) = HkSyncBudget {
                public_in_service: 0,
                listed_in_service: 0,
                public_bytes: 0,
                listed_bytes: 5,
                peer_bytes: MIB - 1,
            }
            .with_floors();
            assert_eq!(
                raised,
                HkSyncBudget {
                    public_in_service: 1,
                    listed_in_service: 1,
                    public_bytes: MIB,
                    listed_bytes: MIB,
                    peer_bytes: MIB,
                }
            );
            assert_eq!(lines.len(), 5);
            for line in &lines {
                assert!(line.contains("below its floor"), "{line}");
            }

            // A number at its floor stays as it is.
            let (at_floor, lines) = raised.with_floors();
            assert_eq!(at_floor, raised);
            assert!(lines.is_empty());
        }

        // -------------------------------------------------------------------
        // The class of a peer for sync
        // -------------------------------------------------------------------

        #[test]
        fn the_class_of_a_peer_is_given_to_sync_when_it_is_first_known_when_it_changes_and_at_the_end() {
            let mut book = book();

            // No peer is admitted and no class was given: nothing is due.
            assert!(book.sync_classes_due(everyone_is_public).is_empty());

            // Admission: the class is first known, and it is due for a public peer too.
            book.admit(&1, PeerClass::Public);
            assert_eq!(
                book.sync_class_due(&1, PeerClass::Public),
                Some(PeerClass::Public)
            );
            assert_eq!(book.sync_class_due(&1, PeerClass::Public), None);
            assert_eq!(book.sync_class_given(&1), Some(PeerClass::Public));

            // A change: a dial of ours was answered by the peer.
            assert_eq!(
                book.sync_class_due(&1, PeerClass::Dialled),
                Some(PeerClass::Dialled)
            );
            assert_eq!(book.sync_class_due(&1, PeerClass::Dialled), None);

            // The look at every peer: an admitted peer whose class was never given is due;
            // a peer whose class is the one given last is not; a peer that is not admitted
            // and was never given is not.
            book.admit(&2, PeerClass::Public);
            let mut due = book.sync_classes_due(one_is_dialled_and_eight_is_listed);
            due.sort_by_key(|(peer, _)| *peer);
            assert_eq!(due, vec![(2, PeerClass::Public)]);
            assert!(book
                .sync_classes_due(one_is_dialled_and_eight_is_listed)
                .is_empty());
            assert_eq!(book.sync_class_given(&3), None);

            // A peer whose class was given before it was admitted is looked at as well.
            assert_eq!(
                book.sync_class_due(&8, PeerClass::Public),
                Some(PeerClass::Public)
            );
            assert_eq!(
                book.sync_classes_due(one_is_dialled_and_eight_is_listed),
                vec![(8, PeerClass::Listed)]
            );

            // Every change back is due as well.
            let mut due = book.sync_classes_due(everyone_is_public);
            due.sort_by_key(|(peer, _)| *peer);
            assert_eq!(due, vec![(1, PeerClass::Public), (8, PeerClass::Public)]);

            // The end of a peer: one that was given as dialled or listed is given as
            // public, once; one that was given as public, or never, needs nothing.
            book.sync_class_due(&1, PeerClass::Dialled);
            book.sync_class_due(&8, PeerClass::Listed);
            assert_eq!(book.sync_class_at_end(&1), Some(PeerClass::Public));
            assert_eq!(book.sync_class_at_end(&1), None);
            assert_eq!(book.sync_class_at_end(&8), Some(PeerClass::Public));
            assert_eq!(book.sync_class_at_end(&2), None);
            assert_eq!(book.sync_class_at_end(&3), None);
            assert_eq!(book.sync_class_at_end(&99), None);
            book.peer_gone(&1);

            // The peer comes back: its class is first known again.
            book.connection_established(11, 1, false, None, 0);
            assert_eq!(book.sync_class_given(&1), None);
            book.admit(&1, PeerClass::Dialled);
            assert_eq!(
                book.sync_class_due(&1, PeerClass::Dialled),
                Some(PeerClass::Dialled)
            );

            // The classes are named for the sync crate one to one.
            assert_eq!(
                hk_sync_class(PeerClass::Dialled),
                malachitebft_sync::handle::HkPeerClass::Dialled
            );
            assert_eq!(
                hk_sync_class(PeerClass::Listed),
                malachitebft_sync::handle::HkPeerClass::Listed
            );
            assert_eq!(
                hk_sync_class(PeerClass::Public),
                malachitebft_sync::handle::HkPeerClass::Public
            );
        }

        #[test]
        fn with_the_status_rules_switched_off_no_class_is_ever_given_to_sync() {
            let mut book = book();
            book.set_numbers(HkNumbers {
                sync_status_rules: false,
                ..HkNumbers::default()
            });

            book.admit(&7, PeerClass::Dialled);
            assert_eq!(book.sync_class_due(&7, PeerClass::Dialled), None);
            assert!(book.sync_classes_due(seven_is_dialled).is_empty());
            assert_eq!(book.sync_class_given(&7), None);
            assert_eq!(book.sync_class_at_end(&7), None);
        }

        // -------------------------------------------------------------------
        // The lines for the operator
        // -------------------------------------------------------------------

        #[test]
        fn a_persistent_address_without_an_admitted_connection_for_sixty_ticks_is_due_for_its_line() {
            let mut without = HkWithout::default();

            for tick in 0..60u64 {
                assert_eq!(without.observe(false, tick), None, "tick {tick}");
            }
            assert_eq!(without.observe(false, 60), Some(60));

            // It stays due until its line was written, and is due again 600 ticks later.
            assert_eq!(without.observe(false, 61), Some(61));
            without.told(61);
            for tick in 62..661u64 {
                assert_eq!(without.observe(false, tick), None, "tick {tick}");
            }
            assert_eq!(without.observe(false, 661), Some(661));
            without.told(661);

            // An admitted connection ends it; the next time starts anew.
            assert_eq!(without.observe(true, 700), None);
            assert_eq!(without, HkWithout::default());
            for tick in 701..761u64 {
                assert_eq!(without.observe(false, tick), None, "tick {tick}");
            }
            assert_eq!(without.observe(false, 761), Some(60));

            // The ticks are those the loop observed: an hour during which the loop did not
            // run makes no line due.
            let start = Instant::now();
            let mut clock = HkLoopClock::new(start);
            let mut without = HkWithout::default();

            clock.observe(start);
            for second in 1..=30u64 {
                let tick = clock.observe(start + secs(second));
                assert_eq!(without.observe(false, tick), None, "second {second}");
            }

            let resumed = start + secs(30 + 3_600);
            for _ in 0..100 {
                let tick = clock.observe(resumed);
                assert_eq!(without.observe(false, tick), None);
            }
            for second in 1..=30u64 {
                let tick = clock.observe(resumed + secs(second));
                assert_eq!(without.observe(false, tick), None, "second {second}");
            }
            let tick = clock.observe(resumed + secs(31));
            assert_eq!(without.observe(false, tick), Some(60));
        }

        #[test]
        fn a_dialled_peer_that_is_connected_and_not_admitted_for_ten_ticks_is_due_for_its_line() {
            let mut book = book();

            for tick in 0..10u64 {
                assert!(
                    book.dialled_outside(tick, seven_is_dialled).is_empty(),
                    "tick {tick}"
                );
            }
            assert_eq!(book.dialled_outside(10, seven_is_dialled), vec![(7, 10)]);

            // It stays due until its line was written; then it is said.
            assert_eq!(book.dialled_outside(11, seven_is_dialled), vec![(7, 11)]);
            book.dialled_outside_told(&7);
            for tick in 12..100u64 {
                assert!(
                    book.dialled_outside(tick, seven_is_dialled).is_empty(),
                    "tick {tick}"
                );
            }

            // A public peer that is not admitted is never named, however long.
            assert!(book.dialled_outside(1_000_000, everyone_is_public).is_empty());

            // Admitted: over. When the peer leaves the gate the time starts anew.
            book.admit(&7, PeerClass::Dialled);
            assert!(book.dialled_outside(2_000_000, seven_is_dialled).is_empty());
            assert!(book.leave(&7));
            for tick in 2_000_001..2_000_011u64 {
                assert!(
                    book.dialled_outside(tick, seven_is_dialled).is_empty(),
                    "tick {tick}"
                );
            }
            assert_eq!(
                book.dialled_outside(2_000_011, seven_is_dialled),
                vec![(7, 10)]
            );
        }

        // -------------------------------------------------------------------
        // The numbers
        // -------------------------------------------------------------------

        #[test]
        fn the_checks_and_the_closes_are_on_with_the_settled_numbers_until_the_operator_says_otherwise() {
            assert_eq!(HK_LARGE_FRAME_BYTES, 64 * 1024);
            assert_eq!(HK_LARGE_FRAMES_PER_PEER, 4);
            assert_eq!(HK_LARGE_FRAMES_WINDOW, secs(10));
            assert_eq!(HK_LARGE_FRAMES_TOTAL, 8);
            assert_eq!(HK_LARGE_FRAMES_TOTAL_FLOOR, 4);
            assert_eq!((HK_OWN_PER_SECOND, HK_OWN_BURST), (8, 32));
            assert_eq!((HK_FORWARD_PER_SECOND, HK_FORWARD_BURST), (8, 64));
            assert_eq!(HK_OVER_RATE_TICKS, 10);
            assert_eq!(HK_STALL_TICKS_COUNTED, 30);
            assert_eq!(HK_STALL_IDLE_TICKS, 30);
            assert_eq!(HK_STALL_TICKS_CLOSED, 120);
            assert_eq!(HK_STALL_CLOSE_AGAIN_TICKS, 600);
            assert_eq!(HK_SYNC_BYTES_WINDOW, secs(10));
            assert_eq!(HK_SYNC_CHARGE_PARTS, 8);
            assert_eq!(HK_PERSISTENT_WITHOUT_TICKS, 60);
            assert_eq!(HK_DIALLED_OUTSIDE_TICKS, 10);

            let numbers = HkNumbers {
                relay_check: true,
                large_frames_total: 8,
                stall_close: true,
                sync_status_rules: true,
                sync: HkSyncBudget {
                    public_in_service: 6,
                    listed_in_service: 6,
                    public_bytes: 64 * MIB,
                    listed_bytes: 64 * MIB,
                    peer_bytes: 32 * MIB,
                },
                sync_estimate: 32 * MIB,
            };
            assert_eq!(HkNumbers::default(), numbers);
            assert_eq!(Book::new(ON).numbers(), numbers);

            // No test of this crate sets a switch or a number of the process.
            assert!(crate::hk_relay_check());
            assert!(!crate::hk_relay_shape_installed());
            assert_eq!(crate::hk_large_frames_total(), 8);
            assert!(crate::hk_stall_close());
            assert!(crate::hk_sync_status_rules());
            assert_eq!(crate::hk_sync_budget(), HkSyncBudget::default());
        }
    }
}
