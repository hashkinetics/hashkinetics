//! Connection limits before the handshake.
//!
//! [`HkLimits`] is a swarm behaviour without a protocol of its own. It decides about an
//! inbound connection at one point only: while the connection is pending, before the
//! handshake. A connection refused there reaches its dialler as a failed dial, which the
//! dialler's own retry rule handles. An established connection is never refused here, and an
//! outbound connection is neither counted nor refused.
//!
//! The rules, by the source address of a connection (an IPv6 address by its /64):
//!
//! - **Cool-down.** An address that is cooling down is refused. Such an attempt is not
//!   counted for the rate and never extends the cool-down: a cool-down ends a set time
//!   after its cause.
//! - **Rate.** At most `new_per_address` attempts per address in [`NEW_PER_ADDRESS_WINDOW`];
//!   the attempt after that is refused and starts the address's cool-down.
//! - **Per address.** At most `inbound_per_address` inbound connections of one address,
//!   pending or established. A connection of a dialled or listed peer does not count.
//! - **Total.** At most `inbound_connections` inbound connections that are not yet admitted,
//!   pending or established. An admitted connection does not count: admitted connections
//!   are bounded by the places that admit them.
//! - **Reserve.** An address that is a configured persistent address, or that was last seen
//!   for a dialled or listed peer, is not refused by the total while it holds fewer than
//!   [`RESERVE_PER_ADDRESS`] connections that are not yet admitted. No cool-down starts for
//!   such an address, and one that started before the address came into the reserve does
//!   not refuse it: what would have started a cool-down is counted. This is a reserve, not
//!   trust: such a connection is authenticated and gated like every other one, and the rate
//!   and the count per address apply to it unchanged. An attempt of such an address above
//!   its rate is refused, one by one, until the window has passed.
//!
//! The swarm loop tells the limiter which connections are admitted, and as what, with
//! [`HkLimits::mark_admitted`]: a connection is marked once it has itself identified and its
//! peer stands admitted, not before. Every count is taken over the live set of connections;
//! no count is kept by adding and subtracting.
//!
//! The numbers are one [`HkP2pLimits`], set once for the process with
//! [`hk_set_p2p_limits`]; until then the defaults hold. A number below its floor is raised
//! to the floor, and the start goes on.
//!
//! This file also holds [`TimedMap`], the bounded map with an age limit, and the sizes of
//! the sync carrier and of a sync request.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use libp2p::core::multiaddr::Protocol;
use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished, FromSwarm, ListenFailure};
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use tracing::{error, warn};

use crate::hk_log::LogLimit;

/// The window of the rate rule.
pub const NEW_PER_ADDRESS_WINDOW: Duration = Duration::from_secs(10);

/// The most addresses that cool down at one time. While the list is full no further
/// cool-down starts.
pub const COOLING_ADDRESSES_MAX: usize = 1_024;

/// The most addresses whose attempts the rate rule follows at one time. While the table is
/// full the attempts of a further address are not followed.
pub const RATE_ADDRESSES_MAX: usize = 1_024;

/// The most attempts of one address that the rate rule keeps. A `new_per_address` above it
/// switches the rate rule off.
pub const RATE_ATTEMPTS_MAX: usize = 1_024;

/// The reserve's cap per address: while the total is full, a reserved address gets in only
/// while it holds fewer connections than this that are not yet admitted.
pub const RESERVE_PER_ADDRESS: usize = 2;

/// The most dialled or listed peers whose last address is kept for the reserve. At the bound
/// the peer that was marked longest ago makes room.
pub const RESERVED_PEERS_MAX: usize = 256;

/// A pending connection that neither failed nor was established within this time leaves the
/// counts. The swarm reports the end of every pending connection long before.
pub const PENDING_MAX_AGE: Duration = Duration::from_secs(120);

/// How often the limiter's tables are cleared of what has ended.
const EXPIRY_INTERVAL: Duration = Duration::from_secs(1);

/// The frame bound of the sync carrier while consensus runs over gossip. The carrier then
/// carries the sync status only, a frame of under 100 bytes.
pub const CARRIER_MAX_SIZE_UNDER_GOSSIP: usize = 64 * 1024;

/// The bound of one sync request. A request names a range of heights.
pub const SYNC_REQUEST_MAX_SIZE: usize = 4 * 1024;

/// The carrier's frame bound: [`CARRIER_MAX_SIZE_UNDER_GOSSIP`] while consensus runs over
/// gossip, and never above the configured size; the configured size when the carrier itself
/// carries consensus.
pub fn carrier_max_size(consensus_over_gossip: bool, configured: usize) -> usize {
    if consensus_over_gossip {
        configured.min(CARRIER_MAX_SIZE_UNDER_GOSSIP)
    } else {
        configured
    }
}

// ---------------------------------------------------------------------------
// The numbers
// ---------------------------------------------------------------------------

/// The connection numbers of this node, as the optional `[hk_p2p]` section names them.
///
/// Build it with `..Default::default()`, so that a number added later keeps its default.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HkP2pLimits {
    /// `hk_p2p.public_peers`: the places for peers that are neither dialled nor listed.
    /// Dialled and listed peers hold no place, so 0 is a valid number.
    pub public_peers: usize,
    /// `hk_p2p.inbound_connections`: inbound connections that are not yet admitted, pending
    /// or established.
    pub inbound_connections: usize,
    /// `hk_p2p.inbound_per_address`: inbound connections of one source address.
    pub inbound_per_address: usize,
    /// `hk_p2p.new_per_address`: attempts of one source address per
    /// [`NEW_PER_ADDRESS_WINDOW`].
    pub new_per_address: usize,
    /// `hk_p2p.cooldown`: seconds for which an address is refused after it passed the rate.
    pub cooldown_secs: u64,
}

impl HkP2pLimits {
    /// The floor of `inbound_connections`.
    pub const FLOOR_INBOUND_CONNECTIONS: usize = 16;
    /// The floor of `inbound_per_address`. It is not below [`RESERVE_PER_ADDRESS`], so the
    /// reserve of an address is never cut by its own address count.
    pub const FLOOR_INBOUND_PER_ADDRESS: usize = 2;
    /// The floor of `new_per_address`.
    pub const FLOOR_NEW_PER_ADDRESS: usize = 4;

    /// These numbers with every inbound number at or above its floor, and one line for each
    /// number that was raised. The line names the key.
    pub fn with_floors(mut self) -> (Self, Vec<String>) {
        fn raise(lines: &mut Vec<String>, key: &str, value: &mut usize, floor: usize) {
            if *value < floor {
                lines.push(format!(
                    "hk_p2p.{key} = {value} is below its floor: {floor} is in effect \
                     (set {floor} or more)"
                ));
                *value = floor;
            }
        }

        let mut lines = Vec::new();
        raise(
            &mut lines,
            "inbound_connections",
            &mut self.inbound_connections,
            Self::FLOOR_INBOUND_CONNECTIONS,
        );
        raise(
            &mut lines,
            "inbound_per_address",
            &mut self.inbound_per_address,
            Self::FLOOR_INBOUND_PER_ADDRESS,
        );
        raise(
            &mut lines,
            "new_per_address",
            &mut self.new_per_address,
            Self::FLOOR_NEW_PER_ADDRESS,
        );

        (self, lines)
    }

    /// The cool-down as a duration.
    pub fn cooldown(&self) -> Duration {
        Duration::from_secs(self.cooldown_secs)
    }
}

impl Default for HkP2pLimits {
    fn default() -> Self {
        Self {
            public_peers: 24,
            inbound_connections: 64,
            inbound_per_address: 4,
            new_per_address: 8,
            cooldown_secs: 60,
        }
    }
}

static HK_P2P_LIMITS: OnceLock<HkP2pLimits> = OnceLock::new();

/// hk-node calls this once at boot, before `spawn`, with the numbers of its `[hk_p2p]`
/// section. A number below its floor is raised to the floor with one ERROR line that names
/// the key; the start is never refused. Only the first call sets the numbers. Returns the
/// numbers in effect.
pub fn hk_set_p2p_limits(limits: HkP2pLimits) -> HkP2pLimits {
    let (limits, lines) = limits.with_floors();

    if HK_P2P_LIMITS.set(limits).is_ok() {
        for line in &lines {
            error!("{line}");
        }
    }

    hk_p2p_limits()
}

/// The numbers in effect: those set with [`hk_set_p2p_limits`], the defaults until then.
pub fn hk_p2p_limits() -> HkP2pLimits {
    HK_P2P_LIMITS.get().copied().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// The limiter
// ---------------------------------------------------------------------------

/// The three classes of peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PeerClass {
    /// Its id was authenticated on a connection we dialled at a configured persistent
    /// address.
    Dialled,
    /// Its id is in the configured list of peer ids.
    Listed,
    /// Every other peer.
    Public,
}

impl PeerClass {
    /// A short name of this class, for a field of a log line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dialled => "dialled",
            Self::Listed => "listed",
            Self::Public => "public",
        }
    }
}

/// The key under which connections of one source address are counted: an IPv4 address, or
/// the first 64 bits of an IPv6 address.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AddrKey {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
}

impl AddrKey {
    /// The key of an IP address. An IPv4 address written as IPv6 has its IPv4 key.
    pub fn of_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let octets = v6.octets();
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&octets[..8]);
                    Self::V6Prefix(prefix)
                }
            },
        }
    }

    /// The key of the first IP address in `address`; `None` when it names no IP address.
    pub fn of_multiaddr(address: &Multiaddr) -> Option<Self> {
        address.iter().find_map(|protocol| match protocol {
            Protocol::Ip4(v4) => Some(Self::of_ip(IpAddr::V4(v4))),
            Protocol::Ip6(v6) => Some(Self::of_ip(IpAddr::V6(v6))),
            _ => None,
        })
    }
}

/// Why a pending inbound connection is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The source address is cooling down.
    Cooling,
    /// The source address passed its rate; its cool-down starts.
    Rate,
    /// The source address holds its number of connections.
    PerAddress,
    /// The node holds its number of connections that are not yet admitted.
    Total,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Cooling => "the source address is cooling down",
            Self::Rate => "too many new connections from the source address",
            Self::PerAddress => "too many connections from the source address",
            Self::Total => "too many inbound connections that are not yet admitted",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Refusal {}

/// What the limiter decided since it was made, by rule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HkLimitsCounters {
    pub refused_total: u64,
    pub refused_per_address: u64,
    pub refused_rate: u64,
    pub refused_cooling: u64,
    /// Connections that got in through the reserve while the total was full.
    pub reserve_used: u64,
    /// The times a cool-down was due for an address in the reserve and did not start.
    pub reserved_not_cooled: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Stage {
    Pending,
    Established,
}

#[derive(Copy, Clone, Debug)]
struct Connection {
    key: Option<AddrKey>,
    since: Instant,
    stage: Stage,
    /// `Some` once the connection is admitted, with the class of its peer.
    class: Option<PeerClass>,
}

/// The rules of this file over connection ids `K` and peer ids `P`, with the time passed
/// in. [`HkLimits`] is this limiter behind the swarm's calls.
#[derive(Debug)]
pub struct Limiter<K, P> {
    limits: HkP2pLimits,
    /// The keys of the configured persistent addresses.
    persistent: HashSet<AddrKey>,
    /// The key last seen for each dialled or listed peer, with the order of its mark.
    seen: HashMap<P, (AddrKey, u64)>,
    seen_order: u64,
    /// Every inbound connection in being, pending or established.
    connections: HashMap<K, Connection>,
    /// The attempts of each address inside the rate window, oldest first.
    recent: HashMap<AddrKey, VecDeque<Instant>>,
    /// The addresses that cool down, each with the time of its cause.
    cooling: HashMap<AddrKey, Instant>,
    last_expiry: Option<Instant>,
    counters: HkLimitsCounters,
}

impl<K, P> Limiter<K, P>
where
    K: Copy + Eq + Hash,
    P: Copy + Eq + Hash,
{
    /// A limiter with these numbers, each inbound number at or above its floor, and with
    /// the keys of the configured persistent addresses.
    pub fn new(limits: HkP2pLimits, persistent: impl IntoIterator<Item = AddrKey>) -> Self {
        let (limits, _) = limits.with_floors();

        Self {
            limits,
            persistent: persistent.into_iter().collect(),
            seen: HashMap::new(),
            seen_order: 0,
            connections: HashMap::new(),
            recent: HashMap::new(),
            cooling: HashMap::new(),
            last_expiry: None,
            counters: HkLimitsCounters::default(),
        }
    }

    /// The numbers in effect.
    pub fn limits(&self) -> HkP2pLimits {
        self.limits
    }

    /// What was decided so far, by rule.
    pub fn counters(&self) -> HkLimitsCounters {
        self.counters
    }

    /// Decides about a pending inbound connection. `Ok` puts it into the live set; a refusal
    /// leaves every count as it was, but for the cool-down that a passed rate starts. For an
    /// address in the reserve no cool-down starts and none refuses.
    pub fn pending_inbound(
        &mut self,
        id: K,
        key: Option<AddrKey>,
        now: Instant,
    ) -> Result<(), Refusal> {
        self.expire(now);

        if let Some(key) = key {
            // An attempt refused here is not counted for the rate and starts nothing. An
            // address in the reserve is not refused for a cool-down, whenever it started.
            if self.is_cooling(&key, now) && !self.is_reserved(&key) {
                self.counters.refused_cooling = self.counters.refused_cooling.saturating_add(1);
                return Err(Refusal::Cooling);
            }

            if self.recent_attempts(&key, now) >= self.limits.new_per_address {
                self.cool(key, now);
                self.counters.refused_rate = self.counters.refused_rate.saturating_add(1);
                return Err(Refusal::Rate);
            }
            self.record_attempt(key, now);

            if self.of_address(&key) >= self.limits.inbound_per_address {
                self.counters.refused_per_address =
                    self.counters.refused_per_address.saturating_add(1);
                return Err(Refusal::PerAddress);
            }
        }

        if self.not_admitted() >= self.limits.inbound_connections {
            let reserved = key.is_some_and(|key| {
                self.is_reserved(&key) && self.not_admitted_of(&key) < RESERVE_PER_ADDRESS
            });
            if !reserved {
                self.counters.refused_total = self.counters.refused_total.saturating_add(1);
                return Err(Refusal::Total);
            }
            self.counters.reserve_used = self.counters.reserve_used.saturating_add(1);
        }

        self.track(id, key, now);
        Ok(())
    }

    /// Puts a pending inbound connection into the live set without a decision.
    pub fn track(&mut self, id: K, key: Option<AddrKey>, now: Instant) {
        self.connections.insert(
            id,
            Connection {
                key,
                since: now,
                stage: Stage::Pending,
                class: None,
            },
        );
    }

    /// An inbound connection is established. Nothing is decided here: a connection the live
    /// set does not hold is put into it.
    pub fn established_inbound(&mut self, id: K, key: Option<AddrKey>, now: Instant) {
        self.connections
            .entry(id)
            .and_modify(|connection| connection.stage = Stage::Established)
            .or_insert(Connection {
                key,
                since: now,
                stage: Stage::Established,
                class: None,
            });
    }

    /// A connection failed while pending, or was closed: it leaves every count.
    pub fn gone(&mut self, id: &K) {
        self.connections.remove(id);
    }

    /// Marks an inbound connection as admitted, with the class of its peer. From then on it
    /// is outside the total; a dialled or listed one is outside the count of its address
    /// too, and its address is kept for the reserve as the one last seen for `peer`. A mark
    /// as public takes `peer` out of the reserve. A connection may be marked again when the
    /// class of its peer changes. Returns `false` for a connection the live set does not
    /// hold, such as an outbound one.
    pub fn mark_admitted(&mut self, id: &K, peer: P, class: PeerClass) -> bool {
        let Some(connection) = self.connections.get_mut(id) else {
            return false;
        };
        connection.class = Some(class);
        let key = connection.key;

        match (class, key) {
            (PeerClass::Public, _) => {
                self.seen.remove(&peer);
            }
            (_, Some(key)) => self.reserve(peer, key),
            (_, None) => {}
        }

        true
    }

    /// Keeps `key` for the reserve as the address last seen for the dialled or listed
    /// `peer`.
    pub fn reserve(&mut self, peer: P, key: AddrKey) {
        self.seen_order = self.seen_order.saturating_add(1);
        let order = self.seen_order;

        if !self.seen.contains_key(&peer) && self.seen.len() >= RESERVED_PEERS_MAX {
            let oldest = self
                .seen
                .iter()
                .min_by_key(|(_, (_, order))| *order)
                .map(|(peer, _)| *peer);
            if let Some(oldest) = oldest {
                self.seen.remove(&oldest);
            }
        }

        self.seen.insert(peer, (key, order));
    }

    /// Starts the cool-down of an address. An address that is cooling down keeps the end it
    /// has, and nothing starts while the list is full. For an address in the reserve
    /// ([`Limiter::is_reserved`]) nothing starts either: the call is counted in
    /// [`HkLimitsCounters::reserved_not_cooled`]. Returns whether a cool-down started.
    pub fn cool(&mut self, key: AddrKey, now: Instant) -> bool {
        if self.is_reserved(&key) {
            self.counters.reserved_not_cooled = self.counters.reserved_not_cooled.saturating_add(1);
            return false;
        }

        if self.is_cooling(&key, now) {
            return false;
        }

        if self.cooling.len() >= COOLING_ADDRESSES_MAX && !self.cooling.contains_key(&key) {
            let cooldown = self.limits.cooldown();
            self.cooling
                .retain(|_, since| now.saturating_duration_since(*since) < cooldown);
            if self.cooling.len() >= COOLING_ADDRESSES_MAX {
                return false;
            }
        }

        self.cooling.insert(key, now);
        true
    }

    /// Whether the address is cooling down at `now`. A cool-down that started before the
    /// address came into the reserve is still answered here until its end; it refuses no
    /// connection of that address.
    pub fn is_cooling(&self, key: &AddrKey, now: Instant) -> bool {
        self.cooling
            .get(key)
            .is_some_and(|since| now.saturating_duration_since(*since) < self.limits.cooldown())
    }

    /// Whether the address is in the reserve: a configured persistent address, or the one
    /// last seen for a dialled or listed peer.
    pub fn is_reserved(&self, key: &AddrKey) -> bool {
        self.persistent.contains(key) || self.seen.values().any(|(seen, _)| seen == key)
    }

    /// Inbound connections that are not yet admitted, pending or established: what the
    /// total counts.
    pub fn not_admitted(&self) -> usize {
        self.connections
            .values()
            .filter(|connection| connection.class.is_none())
            .count()
    }

    /// Inbound connections of one address, pending or established, without those of
    /// dialled and listed peers: what the per-address rule counts.
    pub fn of_address(&self, key: &AddrKey) -> usize {
        self.connections
            .values()
            .filter(|connection| {
                connection.key.as_ref() == Some(key)
                    && !matches!(
                        connection.class,
                        Some(PeerClass::Dialled | PeerClass::Listed)
                    )
            })
            .count()
    }

    /// Every inbound connection in the live set, admitted or not.
    pub fn tracked(&self) -> usize {
        self.connections.len()
    }

    /// Addresses that cool down or whose cool-down has not been cleared yet.
    pub fn cooling_addresses(&self) -> usize {
        self.cooling.len()
    }

    fn not_admitted_of(&self, key: &AddrKey) -> usize {
        self.connections
            .values()
            .filter(|connection| {
                connection.key.as_ref() == Some(key) && connection.class.is_none()
            })
            .count()
    }

    /// The attempts of the address inside the rate window.
    fn recent_attempts(&mut self, key: &AddrKey, now: Instant) -> usize {
        let Some(attempts) = self.recent.get_mut(key) else {
            return 0;
        };
        Self::drop_old_attempts(attempts, now);
        attempts.len()
    }

    fn record_attempt(&mut self, key: AddrKey, now: Instant) {
        if self.recent.len() >= RATE_ADDRESSES_MAX && !self.recent.contains_key(&key) {
            return;
        }

        let attempts = self.recent.entry(key).or_default();
        if attempts.len() < RATE_ATTEMPTS_MAX {
            attempts.push_back(now);
        }
    }

    fn drop_old_attempts(attempts: &mut VecDeque<Instant>, now: Instant) {
        while attempts
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= NEW_PER_ADDRESS_WINDOW)
        {
            attempts.pop_front();
        }
    }

    /// Clears the tables of what has ended, at most once per [`EXPIRY_INTERVAL`].
    fn expire(&mut self, now: Instant) {
        if self
            .last_expiry
            .is_some_and(|last| now.saturating_duration_since(last) < EXPIRY_INTERVAL)
        {
            return;
        }
        self.last_expiry = Some(now);

        let cooldown = self.limits.cooldown();
        self.cooling
            .retain(|_, since| now.saturating_duration_since(*since) < cooldown);

        self.recent.retain(|_, attempts| {
            Self::drop_old_attempts(attempts, now);
            !attempts.is_empty()
        });

        self.connections.retain(|_, connection| {
            connection.stage == Stage::Established
                || now.saturating_duration_since(connection.since) < PENDING_MAX_AGE
        });
    }
}

// ---------------------------------------------------------------------------
// The behaviour
// ---------------------------------------------------------------------------

static HK_LIMITS_ENFORCING: AtomicBool = AtomicBool::new(false);
static HK_LIMITS_REFUSED_TOTAL: AtomicU64 = AtomicU64::new(0);
static HK_LIMITS_REFUSED_PER_ADDRESS: AtomicU64 = AtomicU64::new(0);
static HK_LIMITS_REFUSED_RATE: AtomicU64 = AtomicU64::new(0);
static HK_LIMITS_REFUSED_COOLING: AtomicU64 = AtomicU64::new(0);
static HK_LIMITS_RESERVE_USED: AtomicU64 = AtomicU64::new(0);
static HK_LIMITS_RESERVED_NOT_COOLED: AtomicU64 = AtomicU64::new(0);

static HK_LINE_REFUSED: LogLimit = LogLimit::new();

/// Whether this process's limiter refuses. While it does not, every counter of
/// [`hk_limits_counters`] counts what the rules decided and no connection is refused.
pub fn hk_limits_enforcing() -> bool {
    HK_LIMITS_ENFORCING.load(Ordering::Relaxed)
}

/// What this process's limiter decided since boot, by rule. For the operator's view.
pub fn hk_limits_counters() -> HkLimitsCounters {
    HkLimitsCounters {
        refused_total: HK_LIMITS_REFUSED_TOTAL.load(Ordering::Relaxed),
        refused_per_address: HK_LIMITS_REFUSED_PER_ADDRESS.load(Ordering::Relaxed),
        refused_rate: HK_LIMITS_REFUSED_RATE.load(Ordering::Relaxed),
        refused_cooling: HK_LIMITS_REFUSED_COOLING.load(Ordering::Relaxed),
        reserve_used: HK_LIMITS_RESERVE_USED.load(Ordering::Relaxed),
        reserved_not_cooled: HK_LIMITS_RESERVED_NOT_COOLED.load(Ordering::Relaxed),
    }
}

fn hk_publish_counters(counters: HkLimitsCounters) {
    HK_LIMITS_REFUSED_TOTAL.store(counters.refused_total, Ordering::Relaxed);
    HK_LIMITS_REFUSED_PER_ADDRESS.store(counters.refused_per_address, Ordering::Relaxed);
    HK_LIMITS_REFUSED_RATE.store(counters.refused_rate, Ordering::Relaxed);
    HK_LIMITS_REFUSED_COOLING.store(counters.refused_cooling, Ordering::Relaxed);
    HK_LIMITS_RESERVE_USED.store(counters.reserve_used, Ordering::Relaxed);
    HK_LIMITS_RESERVED_NOT_COOLED.store(counters.reserved_not_cooled, Ordering::Relaxed);
}

/// The limiter as a swarm behaviour. It adds no protocol and sends nothing.
///
/// It follows every inbound connection from the first call on, and refuses only while it is
/// enforcing: see [`HkLimits::set_enforcing`].
#[derive(Debug)]
pub struct HkLimits {
    limiter: Limiter<ConnectionId, PeerId>,
    enforcing: bool,
}

impl HkLimits {
    /// A limiter with these numbers and the configured persistent addresses. It does not
    /// refuse until [`HkLimits::set_enforcing`] is called with `true`.
    pub fn new(limits: HkP2pLimits, persistent_peers: &[Multiaddr]) -> Self {
        let persistent = persistent_peers.iter().filter_map(AddrKey::of_multiaddr);

        Self {
            limiter: Limiter::new(limits, persistent),
            enforcing: false,
        }
    }

    /// Switches refusing on or off. The rules need the marks of
    /// [`HkLimits::mark_admitted`]: without them every established connection stays in the
    /// total and in the count of its address. So the swarm loop that calls the mark at
    /// every admission is the one that switches refusing on.
    pub fn set_enforcing(&mut self, enforcing: bool) {
        self.enforcing = enforcing;
        HK_LIMITS_ENFORCING.store(enforcing, Ordering::Relaxed);
    }

    /// Whether a refusal is carried out.
    pub fn is_enforcing(&self) -> bool {
        self.enforcing
    }

    /// See [`Limiter::mark_admitted`]. To be called for every inbound connection of an
    /// admitted peer that has itself identified, and again when the class of the peer
    /// changes. A connection that has not identified is not marked: it stays in the total
    /// and in the count of its address.
    pub fn mark_admitted(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        class: PeerClass,
    ) -> bool {
        self.limiter.mark_admitted(&connection_id, peer, class)
    }

    /// Keeps the IP address of `address` for the reserve as the one last seen for the
    /// dialled or listed `peer`. Returns `false` when `address` names no IP address.
    pub fn reserve_address(&mut self, peer: PeerId, address: &Multiaddr) -> bool {
        match AddrKey::of_multiaddr(address) {
            Some(key) => {
                self.limiter.reserve(peer, key);
                true
            }
            None => false,
        }
    }

    /// Starts the cool-down of the IP address of `address`: see [`Limiter::cool`].
    pub fn cool_address(&mut self, address: &Multiaddr) -> bool {
        match AddrKey::of_multiaddr(address) {
            Some(key) => self.cool_key(key),
            None => false,
        }
    }

    /// Starts the cool-down of the source address with this key: see [`Limiter::cool`]. For a
    /// caller that kept the key of an inbound connection. The caller need not know whose
    /// address it is: for an address in the reserve, a configured persistent address or the
    /// one last seen for a dialled or listed peer, nothing starts and the call is counted.
    pub fn cool_key(&mut self, key: AddrKey) -> bool {
        let started = self.limiter.cool(key, Instant::now());
        hk_publish_counters(self.limiter.counters());
        started
    }

    /// The rules and their counts, for reading.
    pub fn limiter(&self) -> &Limiter<ConnectionId, PeerId> {
        &self.limiter
    }
}

impl NetworkBehaviour for HkLimits {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let key = AddrKey::of_multiaddr(remote_addr);
        let now = Instant::now();

        let decision = self.limiter.pending_inbound(connection_id, key, now);
        hk_publish_counters(self.limiter.counters());

        match decision {
            Ok(()) => Ok(()),
            Err(refusal) if self.enforcing => {
                if let Some(held_back) = HK_LINE_REFUSED.admit() {
                    warn!(
                        held_back,
                        "An inbound connection is refused before the handshake: {refusal}"
                    );
                }
                Err(ConnectionDenied::new(refusal))
            }
            Err(_) => {
                // Not enforcing: the connection goes on, so it is part of the live set.
                self.limiter.track(connection_id, key, now);
                Ok(())
            }
        }
    }

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        _peer: PeerId,
        _local_addr: &Multiaddr,
        _remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        _peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                connection_id,
                endpoint,
                ..
            }) => {
                if let ConnectedPoint::Listener { send_back_addr, .. } = endpoint {
                    self.limiter.established_inbound(
                        connection_id,
                        AddrKey::of_multiaddr(send_back_addr),
                        Instant::now(),
                    );
                }
            }
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                self.limiter.gone(&connection_id);
            }
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.limiter.gone(&connection_id);
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

// ---------------------------------------------------------------------------
// A bounded map with an age limit
// ---------------------------------------------------------------------------

/// A map that holds at most `max_entries` entries, each for at most `max_age`.
///
/// It is for values that wait for an answer which may never come. An entry is taken out by
/// its answer, by [`TimedMap::sweep`] once it is `max_age` old, or never put in when the map
/// is full of younger entries.
#[derive(Debug)]
pub struct TimedMap<K, V> {
    entries: HashMap<K, (Instant, V)>,
    max_entries: usize,
    max_age: Duration,
}

impl<K: Eq + Hash, V> TimedMap<K, V> {
    pub fn new(max_entries: usize, max_age: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_age,
        }
    }

    /// Puts an entry in. At the bound the entries that are `max_age` old are dropped first;
    /// when the map is still full the value comes back as `Err` and the map is unchanged.
    pub fn insert(&mut self, key: K, value: V, now: Instant) -> Result<(), V> {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            self.sweep(now);
            if self.entries.len() >= self.max_entries {
                return Err(value);
            }
        }

        self.entries.insert(key, (now, value));
        Ok(())
    }

    /// Takes an entry out.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key).map(|(_, value)| value)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// Drops every entry that is `max_age` old at `now`. Returns how many were dropped.
    pub fn sweep(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        let max_age = self.max_age;
        self.entries
            .retain(|_, (since, _)| now.saturating_duration_since(*since) < max_age);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestLimiter = Limiter<u32, u8>;

    fn after(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    /// A documentation address, one per `n`.
    fn key(n: u8) -> AddrKey {
        AddrKey::V4([198, 51, 100, n])
    }

    /// A documentation /64, one per `n` below 65,536.
    fn prefix(n: u32) -> AddrKey {
        let octets = n.to_be_bytes();
        AddrKey::V6Prefix([0x20, 0x01, 0x0d, 0xb8, 0, 0, octets[2], octets[3]])
    }

    fn limiter() -> TestLimiter {
        Limiter::new(HkP2pLimits::default(), Vec::new())
    }

    /// Fills the total with `count` pending connections, ids and addresses from 0 on.
    fn fill(limiter: &mut TestLimiter, count: u8, now: Instant) {
        for n in 0..count {
            assert_eq!(
                limiter.pending_inbound(u32::from(n), Some(key(n)), now),
                Ok(())
            );
        }
    }

    #[test]
    fn the_defaults_hold_until_the_limits_are_set() {
        assert_eq!(hk_p2p_limits(), HkP2pLimits::default());

        let defaults = HkP2pLimits::default();
        assert_eq!(defaults.public_peers, 24);
        assert_eq!(defaults.inbound_connections, 64);
        assert_eq!(defaults.inbound_per_address, 4);
        assert_eq!(defaults.new_per_address, 8);
        assert_eq!(defaults.cooldown(), Duration::from_secs(60));

        // The defaults are above every floor.
        let (same, lines) = defaults.with_floors();
        assert_eq!(same, defaults);
        assert!(lines.is_empty());
    }

    #[test]
    fn a_number_below_its_floor_is_raised_and_the_line_names_the_key() {
        let configured = HkP2pLimits {
            public_peers: 0,
            inbound_connections: 0,
            inbound_per_address: 1,
            new_per_address: 0,
            ..Default::default()
        };

        let (limits, lines) = configured.with_floors();

        assert_eq!(
            limits.inbound_connections,
            HkP2pLimits::FLOOR_INBOUND_CONNECTIONS
        );
        assert_eq!(
            limits.inbound_per_address,
            HkP2pLimits::FLOOR_INBOUND_PER_ADDRESS
        );
        assert_eq!(limits.new_per_address, HkP2pLimits::FLOOR_NEW_PER_ADDRESS);
        // No public place is a valid number: dialled and listed peers hold none.
        assert_eq!(limits.public_peers, 0);
        assert_eq!(limits.cooldown_secs, 60);

        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("hk_p2p.inbound_connections = 0"));
        assert!(lines[1].contains("hk_p2p.inbound_per_address = 1"));
        assert!(lines[2].contains("hk_p2p.new_per_address = 0"));

        // A limiter never runs below the floors, however it was made.
        let limiter: TestLimiter = Limiter::new(configured, Vec::new());
        assert_eq!(limiter.limits(), limits);
    }

    #[test]
    fn the_total_admits_its_number_of_pending_connections_and_refuses_the_next() {
        let start = Instant::now();
        let mut limiter = limiter();

        fill(&mut limiter, 63, start);
        assert_eq!(limiter.not_admitted(), 63);

        assert_eq!(limiter.pending_inbound(63, Some(key(63)), start), Ok(()));
        assert_eq!(limiter.not_admitted(), 64);

        assert_eq!(
            limiter.pending_inbound(64, Some(key(64)), start),
            Err(Refusal::Total)
        );
        assert_eq!(limiter.not_admitted(), 64);
        assert_eq!(limiter.tracked(), 64);
        assert_eq!(limiter.counters().refused_total, 1);

        // A place that is given back is a place again.
        limiter.gone(&0);
        assert_eq!(limiter.pending_inbound(64, Some(key(64)), start), Ok(()));
    }

    #[test]
    fn an_admitted_connection_leaves_the_total() {
        let start = Instant::now();
        let mut limiter = limiter();
        fill(&mut limiter, 64, start);

        // Established alone changes nothing: the connection is not yet admitted.
        limiter.established_inbound(0, Some(key(0)), start);
        assert_eq!(limiter.not_admitted(), 64);
        assert_eq!(
            limiter.pending_inbound(100, Some(key(100)), start),
            Err(Refusal::Total)
        );

        assert!(limiter.mark_admitted(&0, 1, PeerClass::Public));
        assert_eq!(limiter.not_admitted(), 63);
        assert_eq!(limiter.tracked(), 64);

        assert_eq!(limiter.pending_inbound(101, Some(key(101)), start), Ok(()));
        assert_eq!(
            limiter.pending_inbound(102, Some(key(102)), start),
            Err(Refusal::Total)
        );

        // A connection the live set does not hold cannot be marked.
        assert!(!limiter.mark_admitted(&999, 2, PeerClass::Dialled));
    }

    #[test]
    fn the_count_of_an_address_keeps_public_connections_and_drops_dialled_and_listed_ones() {
        let start = Instant::now();
        let mut limiter = limiter();
        let address = key(1);

        for id in 0..4 {
            assert_eq!(limiter.pending_inbound(id, Some(address), start), Ok(()));
        }
        assert_eq!(
            limiter.pending_inbound(4, Some(address), start),
            Err(Refusal::PerAddress)
        );
        assert_eq!(limiter.counters().refused_per_address, 1);

        // Without a mark, and with the mark of a public peer, the connection counts.
        limiter.established_inbound(0, Some(address), start);
        assert_eq!(limiter.of_address(&address), 4);
        assert!(limiter.mark_admitted(&0, 7, PeerClass::Public));
        assert_eq!(limiter.of_address(&address), 4);
        assert_eq!(
            limiter.pending_inbound(5, Some(address), start),
            Err(Refusal::PerAddress)
        );

        // The connection of a dialled peer does not count.
        assert!(limiter.mark_admitted(&0, 7, PeerClass::Dialled));
        assert_eq!(limiter.of_address(&address), 3);
        assert_eq!(limiter.pending_inbound(6, Some(address), start), Ok(()));

        // Nor does the connection of a listed peer.
        limiter.established_inbound(1, Some(address), start);
        assert!(limiter.mark_admitted(&1, 8, PeerClass::Listed));
        assert_eq!(limiter.of_address(&address), 3);
        assert_eq!(limiter.pending_inbound(7, Some(address), start), Ok(()));

        // Another address has its own count.
        assert_eq!(limiter.pending_inbound(8, Some(key(2)), start), Ok(()));
        assert_eq!(limiter.of_address(&key(2)), 1);
    }

    #[test]
    fn a_persistent_address_gets_in_while_the_total_is_full_up_to_the_cap_of_the_reserve() {
        let start = Instant::now();
        let persistent = AddrKey::V4([203, 0, 113, 1]);
        let mut limiter: TestLimiter = Limiter::new(HkP2pLimits::default(), vec![persistent]);
        fill(&mut limiter, 64, start);

        // The total is full for every other address.
        assert_eq!(
            limiter.pending_inbound(100, Some(key(100)), start),
            Err(Refusal::Total)
        );

        // The persistent address gets in, up to the cap per address.
        assert!(limiter.is_reserved(&persistent));
        assert_eq!(limiter.pending_inbound(101, Some(persistent), start), Ok(()));
        assert_eq!(limiter.pending_inbound(102, Some(persistent), start), Ok(()));
        assert_eq!(
            limiter.pending_inbound(103, Some(persistent), start),
            Err(Refusal::Total)
        );
        assert_eq!(limiter.counters().reserve_used, 2);
        assert_eq!(limiter.counters().refused_total, 2);
        assert_eq!(limiter.not_admitted(), 64 + RESERVE_PER_ADDRESS);

        // Once one of its connections is admitted the reserve has room again.
        limiter.established_inbound(101, Some(persistent), start);
        assert!(limiter.mark_admitted(&101, 1, PeerClass::Dialled));
        assert_eq!(limiter.pending_inbound(104, Some(persistent), start), Ok(()));
        assert_eq!(limiter.counters().reserve_used, 3);
    }

    #[test]
    fn the_address_last_seen_for_a_dialled_or_listed_peer_is_in_the_reserve() {
        let start = Instant::now();
        let mut limiter = limiter();
        let seat = AddrKey::V4([203, 0, 113, 9]);
        let moved = AddrKey::V4([203, 0, 113, 10]);

        assert!(!limiter.is_reserved(&seat));
        assert_eq!(limiter.pending_inbound(200, Some(seat), start), Ok(()));
        limiter.established_inbound(200, Some(seat), start);
        assert!(limiter.mark_admitted(&200, 9, PeerClass::Listed));
        assert!(limiter.is_reserved(&seat));

        fill(&mut limiter, 64, start);
        assert_eq!(limiter.not_admitted(), 64);

        // The seat's address gets in while the total is full; another address does not.
        assert_eq!(limiter.pending_inbound(201, Some(seat), start), Ok(()));
        assert_eq!(
            limiter.pending_inbound(202, Some(key(100)), start),
            Err(Refusal::Total)
        );
        limiter.gone(&201);

        // The reserve holds the address LAST seen for the peer.
        limiter.reserve(9, moved);
        assert!(limiter.is_reserved(&moved));
        assert!(!limiter.is_reserved(&seat));
        limiter.reserve(9, seat);

        // A peer that is public again has no address in the reserve.
        assert!(limiter.mark_admitted(&200, 9, PeerClass::Public));
        assert!(!limiter.is_reserved(&seat));
        assert_eq!(
            limiter.pending_inbound(203, Some(seat), start),
            Err(Refusal::Total)
        );
    }

    #[test]
    fn the_reserve_keeps_a_bounded_number_of_peers() {
        let mut limiter: Limiter<u32, u32> = Limiter::new(HkP2pLimits::default(), Vec::new());

        for peer in 0..=RESERVED_PEERS_MAX as u32 {
            limiter.reserve(peer, prefix(peer));
        }

        // The peer marked longest ago made room for the last one.
        assert!(!limiter.is_reserved(&prefix(0)));
        assert!(limiter.is_reserved(&prefix(1)));
        assert!(limiter.is_reserved(&prefix(RESERVED_PEERS_MAX as u32)));
    }

    #[test]
    fn an_attempt_refused_while_cooling_is_not_counted_and_does_not_extend_the_cool_down() {
        let start = Instant::now();
        let mut limiter = limiter();
        let address = key(1);

        // Eight attempts in the window pass; the ninth starts the cool-down.
        for id in 0..8 {
            assert_eq!(limiter.pending_inbound(id, Some(address), start), Ok(()));
            limiter.gone(&id);
        }
        assert_eq!(
            limiter.pending_inbound(8, Some(address), start),
            Err(Refusal::Rate)
        );
        assert!(limiter.is_cooling(&address, start));
        assert_eq!(limiter.counters().refused_rate, 1);

        // While it cools down every attempt is refused, and nothing moves the end.
        for secs in [1, 30, 59] {
            assert_eq!(
                limiter.pending_inbound(9, Some(address), after(start, secs)),
                Err(Refusal::Cooling)
            );
        }
        assert!(!limiter.cool(address, after(start, 59)));
        assert_eq!(limiter.counters().refused_cooling, 3);
        assert_eq!(limiter.counters().refused_rate, 1);
        assert_eq!(limiter.tracked(), 0);

        // The cool-down ends 60 s after its cause. The attempts refused meanwhile were not
        // counted: the full number of the window passes again at once.
        let end = after(start, 60);
        assert!(!limiter.is_cooling(&address, end));
        for id in 10..18 {
            assert_eq!(limiter.pending_inbound(id, Some(address), end), Ok(()));
            limiter.gone(&id);
        }
        assert_eq!(
            limiter.pending_inbound(18, Some(address), end),
            Err(Refusal::Rate)
        );

        // Another address is not touched by any of it.
        assert_eq!(limiter.pending_inbound(19, Some(key(2)), end), Ok(()));
    }

    #[test]
    fn the_rate_counts_the_window_only() {
        let start = Instant::now();
        let mut limiter = limiter();
        let address = key(1);

        // One attempt every 1.25 s for 50 s: eight inside every ten seconds and never
        // more, so none is refused and no cool-down starts.
        for id in 0..40u32 {
            let now = start + Duration::from_millis(1_250 * u64::from(id));
            assert_eq!(limiter.pending_inbound(id, Some(address), now), Ok(()));
            limiter.gone(&id);
        }
        assert_eq!(limiter.counters(), HkLimitsCounters::default());
    }

    #[test]
    fn no_cool_down_starts_while_the_list_is_full() {
        let start = Instant::now();
        let mut limiter = limiter();

        for n in 0..COOLING_ADDRESSES_MAX as u32 {
            assert!(limiter.cool(prefix(n), start));
        }
        assert_eq!(limiter.cooling_addresses(), COOLING_ADDRESSES_MAX);

        assert!(!limiter.cool(key(1), after(start, 1)));
        assert!(!limiter.is_cooling(&key(1), after(start, 1)));
        assert_eq!(limiter.cooling_addresses(), COOLING_ADDRESSES_MAX);

        // Ended cool-downs make room.
        assert!(limiter.cool(key(1), after(start, 60)));
        assert_eq!(limiter.cooling_addresses(), 1);
    }

    #[test]
    fn an_address_in_the_reserve_is_never_cooled_and_what_would_have_cooled_it_is_counted() {
        let start = Instant::now();
        let persistent = AddrKey::V4([203, 0, 113, 1]);
        let seat = AddrKey::V4([203, 0, 113, 9]);
        let mut limiter: TestLimiter = Limiter::new(HkP2pLimits::default(), vec![persistent]);

        // A configured persistent address: no cool-down starts for it, and that is counted.
        assert!(!limiter.cool(persistent, start));
        assert!(!limiter.is_cooling(&persistent, start));
        assert_eq!(limiter.cooling_addresses(), 0);
        assert_eq!(limiter.counters().reserved_not_cooled, 1);

        // Eight attempts in the window pass. The attempts after them are refused for the
        // rate, one by one, and never for a cool-down.
        for id in 0..8 {
            assert_eq!(limiter.pending_inbound(id, Some(persistent), start), Ok(()));
            limiter.gone(&id);
        }
        for id in 8..11 {
            assert_eq!(
                limiter.pending_inbound(id, Some(persistent), after(start, 1)),
                Err(Refusal::Rate)
            );
        }
        assert!(!limiter.is_cooling(&persistent, after(start, 1)));
        assert_eq!(limiter.counters().refused_rate, 3);
        assert_eq!(limiter.counters().refused_cooling, 0);
        assert_eq!(limiter.counters().reserved_not_cooled, 4);

        // Once the window has passed the address gets in again at once.
        assert_eq!(
            limiter.pending_inbound(11, Some(persistent), after(start, 10)),
            Ok(())
        );
        limiter.gone(&11);

        // An address that cools down and then comes into the reserve, as the one last seen
        // for a listed peer: the cool-down that started before refuses it no more, and no
        // further one starts.
        assert!(limiter.cool(seat, start));
        assert_eq!(
            limiter.pending_inbound(20, Some(seat), after(start, 1)),
            Err(Refusal::Cooling)
        );
        limiter.established_inbound(21, Some(seat), after(start, 1));
        assert!(limiter.mark_admitted(&21, 9, PeerClass::Listed));
        assert!(limiter.is_reserved(&seat));
        assert_eq!(
            limiter.pending_inbound(22, Some(seat), after(start, 2)),
            Ok(())
        );
        assert!(!limiter.cool(seat, after(start, 70)));
        assert_eq!(limiter.counters().reserved_not_cooled, 5);
        assert_eq!(
            limiter.pending_inbound(23, Some(seat), after(start, 71)),
            Ok(())
        );

        // An address outside the reserve cools down as before.
        assert!(limiter.cool(key(1), after(start, 71)));
        assert_eq!(
            limiter.pending_inbound(24, Some(key(1)), after(start, 72)),
            Err(Refusal::Cooling)
        );
        assert_eq!(limiter.counters().reserved_not_cooled, 5);
        assert_eq!(limiter.counters().refused_cooling, 2);
    }

    #[test]
    fn every_count_returns_to_zero_when_the_connections_are_gone() {
        let start = Instant::now();
        let mut limiter = limiter();
        fill(&mut limiter, 64, start);

        // Half of them fail while pending, half are established and closed later.
        for id in 0..32 {
            limiter.gone(&id);
        }
        for id in 32..64u32 {
            limiter.established_inbound(id, Some(key(id as u8)), start);
        }
        assert_eq!(limiter.tracked(), 32);
        for id in 32..64 {
            limiter.gone(&id);
        }

        assert_eq!(limiter.tracked(), 0);
        assert_eq!(limiter.not_admitted(), 0);
        assert_eq!(limiter.of_address(&key(40)), 0);
    }

    #[test]
    fn an_established_connection_is_counted_and_never_refused() {
        let start = Instant::now();
        let mut limiter = limiter();
        fill(&mut limiter, 64, start);

        // The established stage has no decision: a connection the live set does not hold
        // is put into it, also while the total is full.
        limiter.established_inbound(500, Some(key(200)), start);
        assert_eq!(limiter.tracked(), 65);
        assert_eq!(limiter.not_admitted(), 65);
        assert_eq!(limiter.counters(), HkLimitsCounters::default());
    }

    #[test]
    fn a_pending_connection_that_never_resolves_leaves_the_counts() {
        let start = Instant::now();
        let mut limiter = limiter();

        assert_eq!(limiter.pending_inbound(0, Some(key(0)), start), Ok(()));
        assert_eq!(limiter.pending_inbound(1, Some(key(1)), start), Ok(()));
        limiter.established_inbound(1, Some(key(1)), start);

        assert_eq!(
            limiter.pending_inbound(2, Some(key(2)), after(start, 119)),
            Ok(())
        );
        assert_eq!(limiter.tracked(), 3);

        // At 120 s the pending one is gone; the established one stays whatever its age.
        assert_eq!(
            limiter.pending_inbound(3, Some(key(3)), after(start, 121)),
            Ok(())
        );
        assert_eq!(limiter.tracked(), 3);
        assert_eq!(limiter.of_address(&key(0)), 0);
        assert_eq!(limiter.of_address(&key(1)), 1);
    }

    #[test]
    fn a_connection_without_an_ip_address_meets_the_total_only() {
        let start = Instant::now();
        let mut limiter = limiter();

        for id in 0..64 {
            assert_eq!(limiter.pending_inbound(id, None, start), Ok(()));
        }
        assert_eq!(
            limiter.pending_inbound(64, None, start),
            Err(Refusal::Total)
        );
        assert_eq!(limiter.counters().refused_total, 1);
        assert_eq!(limiter.counters().refused_rate, 0);
        assert_eq!(limiter.counters().refused_per_address, 0);
    }

    #[test]
    fn an_address_is_keyed_by_its_ipv4_address_or_its_ipv6_prefix() {
        let v4: Multiaddr = "/ip4/192.0.2.7/tcp/27000".parse().unwrap();
        assert_eq!(AddrKey::of_multiaddr(&v4), Some(AddrKey::V4([192, 0, 2, 7])));

        // Two IPv6 addresses of one /64 share a key; another /64 has its own.
        let a: Multiaddr = "/ip6/2001:db8:1:2::1/tcp/27000".parse().unwrap();
        let b: Multiaddr = "/ip6/2001:db8:1:2:ffff:ffff:ffff:ffff/tcp/1".parse().unwrap();
        let c: Multiaddr = "/ip6/2001:db8:1:3::1/tcp/27000".parse().unwrap();
        assert_eq!(
            AddrKey::of_multiaddr(&a),
            Some(AddrKey::V6Prefix([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]))
        );
        assert_eq!(AddrKey::of_multiaddr(&a), AddrKey::of_multiaddr(&b));
        assert_ne!(AddrKey::of_multiaddr(&a), AddrKey::of_multiaddr(&c));

        // An IPv4 address written as IPv6 is the same source as its IPv4 form.
        let mapped: Multiaddr = "/ip6/::ffff:192.0.2.7/tcp/27000".parse().unwrap();
        assert_eq!(AddrKey::of_multiaddr(&mapped), AddrKey::of_multiaddr(&v4));

        // An address without an IP address has no key.
        let name: Multiaddr = "/dns4/node.example/tcp/27000".parse().unwrap();
        assert_eq!(AddrKey::of_multiaddr(&name), None);
    }

    #[test]
    fn the_behaviour_follows_every_connection_and_refuses_only_while_it_enforces() {
        let local: Multiaddr = "/ip4/127.0.0.1/tcp/27000".parse().unwrap();
        let remote = |n: usize| -> Multiaddr {
            format!("/ip4/198.51.100.{n}/tcp/4001").parse().unwrap()
        };
        let mut limits = HkLimits::new(HkP2pLimits::default(), &[]);
        assert!(!limits.is_enforcing());

        // Not enforcing: the rules decide and count, every connection goes on.
        for n in 0..70 {
            let id = ConnectionId::new_unchecked(n);
            assert!(limits
                .handle_pending_inbound_connection(id, &local, &remote(n))
                .is_ok());
        }
        assert_eq!(limits.limiter().tracked(), 70);
        assert_eq!(limits.limiter().counters().refused_total, 6);

        // Enforcing: the same decision is a refusal, before the handshake.
        limits.set_enforcing(true);
        let id = ConnectionId::new_unchecked(70);
        assert!(limits
            .handle_pending_inbound_connection(id, &local, &remote(70))
            .is_err());
        assert_eq!(limits.limiter().tracked(), 70);

        // A connection that fails while pending, and one that is closed, leave the counts.
        limits.limiter.gone(&ConnectionId::new_unchecked(0));
        assert_eq!(limits.limiter().tracked(), 69);
    }

    #[test]
    fn the_carrier_bound_applies_only_while_consensus_runs_over_gossip() {
        let configured = 32 * 1024 * 1024;

        assert_eq!(carrier_max_size(true, configured), 64 * 1024);
        assert_eq!(carrier_max_size(false, configured), configured);
        // The bound never raises a smaller configured size.
        assert_eq!(carrier_max_size(true, 1_024), 1_024);

        assert_eq!(SYNC_REQUEST_MAX_SIZE, 4 * 1024);
    }

    #[test]
    fn the_map_holds_its_bound_and_drops_what_is_too_old() {
        let start = Instant::now();
        let mut map: TimedMap<u32, &str> = TimedMap::new(2, Duration::from_secs(30));

        assert_eq!(map.insert(1, "a", start), Ok(()));
        assert_eq!(map.insert(2, "b", after(start, 10)), Ok(()));
        assert_eq!(map.len(), 2);

        // Full of entries that are young enough: the new value comes back.
        assert_eq!(map.insert(3, "c", after(start, 29)), Err("c"));
        assert_eq!(map.len(), 2);
        assert!(map.contains_key(&1));

        // At the bound an insert first drops what is too old.
        assert_eq!(map.insert(3, "c", after(start, 30)), Ok(()));
        assert!(!map.contains_key(&1));
        assert_eq!(map.len(), 2);

        // The sweep drops an entry once it is 30 s old, not before.
        assert_eq!(map.sweep(after(start, 39)), 0);
        assert_eq!(map.sweep(after(start, 40)), 1);
        assert!(!map.contains_key(&2));

        // An answer takes its entry out, once.
        assert_eq!(map.remove(&3), Some("c"));
        assert_eq!(map.remove(&3), None);
        assert!(map.is_empty());
    }
}
