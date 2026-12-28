use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use malachitebft_metrics::Registry;

use libp2p::{identify, kad, request_response, swarm::ConnectionId, Multiaddr, PeerId, Swarm};

mod util;

mod behaviour;
pub use behaviour::*;

mod dial;
use dial::DialData;

pub mod config;
pub use config::Config;

mod controller;
use controller::Controller;

mod handlers;
use handlers::selection::selector::Selector;

mod metrics;
use metrics::Metrics;

mod request;

#[derive(Debug, PartialEq)]
enum State {
    Bootstrapping,
    Extending(usize), // Target number of peers
    Idle,
}

#[derive(Debug, PartialEq)]
enum OutboundState {
    Pending,
    Confirmed,
}

/// Connections per peer id that a peer holding a place of the pool may keep.
/// A peer that is dialled or listed may keep `Config::max_connections_per_peer`.
pub const HK_POOL_CONNECTIONS_PER_PEER: usize = 2;

/// How long a connection that is not kept stays open before it is closed, so that
/// the other side has read our identify answer by then.
pub const HK_CLOSE_GRACE: Duration = Duration::from_secs(5);

/// How long the timer waits before it dials a persistent address again after another
/// peer than the expected one answered there.
pub const HK_WRONG_PEER_ID_RETRY: Duration = Duration::from_secs(60);

/// At most one line per persistent address in this time says that another peer than
/// the expected one answered there.
const HK_WRONG_PEER_ID_LINE_EVERY: Duration = Duration::from_secs(600);

/// At most one line per persistent address in this time says that a dial of it has no
/// trial left, and at most one line in this time says so for the dials of all other
/// addresses together.
const HK_DIAL_GIVEN_UP_LINE_EVERY: Duration = Duration::from_secs(10);

/// The standing of a peer after it identified, as `Discovery::hk_handle_new_peer`
/// answers it.
///
/// Three classes of peer exist. DIALLED: its id was authenticated on a connection we
/// dialled at a configured persistent address; the id is remembered for that address
/// for the life of the process. LISTED: its id is in the set given to
/// `Discovery::hk_set_listed_ids`. PUBLIC: every other peer. Only a public peer needs
/// one of the inbound places of the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HkAdmission {
    /// The peer holds one of the inbound places of the pool.
    Admitted,
    /// The peer needs no place: it is dialled or listed.
    Exempt,
    /// No place is free for the peer. It is not admitted, and the connection is
    /// closed after the grace.
    Refused,
}

/// The answer of `Discovery::hk_handle_new_peer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HkNewPeer {
    /// The standing of the peer.
    pub admission: HkAdmission,
    /// What `Discovery::handle_new_peer` answers: true when another identified
    /// connection of the peer is kept already, and true when the peer is refused.
    pub is_already_connected: bool,
    /// `None` when this connection is kept. Otherwise the connection is queued to be
    /// closed after this delay: the peer is refused, or the connection cannot be kept
    /// beside the connections of its id (the peer then keeps its standing).
    pub close_after: Option<Duration>,
}

#[derive(Debug)]
pub struct Discovery<C>
where
    C: DiscoveryClient,
{
    config: Config,
    state: State,

    selector: Box<dyn Selector<C>>,

    bootstrap_nodes: Vec<(Option<PeerId>, Vec<Multiaddr>)>,
    discovered_peers: HashMap<PeerId, identify::Info>,
    active_connections: HashMap<PeerId, Vec<ConnectionId>>,
    outbound_peers: HashMap<PeerId, OutboundState>,
    inbound_peers: HashSet<PeerId>,

    /// Per configured persistent address (same order as `bootstrap_nodes`): the peer
    /// id that was authenticated on a connection we dialled there. Kept for the life
    /// of the process, replaced when another id answers a dial of ours at that address.
    hk_dialled_ids: Vec<Option<PeerId>>,
    /// The listed peer ids. Empty: no peer is listed.
    hk_listed_ids: HashSet<PeerId>,
    /// The connected peers that identified and need no place of the pool.
    hk_exempt_peers: HashSet<PeerId>,
    /// Every established connection of a peer, identified or not, until it closes.
    hk_connections: HashMap<PeerId, Vec<ConnectionId>>,
    /// Per configured persistent address: the timer does not dial it before this time.
    hk_wrong_id_retry: Vec<Option<Instant>>,
    /// Per configured persistent address: when the line about another peer answering
    /// there was last written.
    hk_wrong_id_line: Vec<Option<Instant>>,
    /// The connections whose close is queued and has not been handed out yet. A
    /// connection leaves the set when its close is handed out and when it has closed.
    hk_close_queued: HashSet<ConnectionId>,
    /// The line about a dial with no trial left: when it was last written, and how
    /// often it was held back since. One entry per configured persistent address (same
    /// order as `bootstrap_nodes`), and a last entry for the dials of all other
    /// addresses.
    hk_given_up_line: Vec<(Option<Instant>, u64)>,

    pub controller: Controller,
    metrics: Metrics,
}

impl<C> Discovery<C>
where
    C: DiscoveryClient,
{
    pub fn new(config: Config, bootstrap_nodes: Vec<Multiaddr>, registry: &mut Registry) -> Self {
        info!(
            "Discovery is {}",
            if config.enabled {
                "enabled"
            } else {
                "disabled"
            }
        );

        let state = if config.enabled && bootstrap_nodes.is_empty() {
            warn!("No bootstrap nodes provided");
            info!("Discovery found 0 peers in 0ms");
            State::Idle
        } else if config.enabled {
            match config.bootstrap_protocol {
                config::BootstrapProtocol::Kademlia => {
                    debug!("Using Kademlia bootstrap");

                    State::Bootstrapping
                }

                config::BootstrapProtocol::Full => {
                    debug!("Using full bootstrap");

                    State::Extending(config.num_outbound_peers)
                }
            }
        } else {
            State::Idle
        };

        Self {
            config,
            state,

            selector: Discovery::get_selector(
                config.enabled,
                config.bootstrap_protocol,
                config.selector,
            ),

            bootstrap_nodes: bootstrap_nodes
                .clone()
                .into_iter()
                .map(|addr| (None, vec![addr]))
                .collect(),
            discovered_peers: HashMap::new(),
            active_connections: HashMap::new(),
            outbound_peers: HashMap::new(),
            inbound_peers: HashSet::new(),

            hk_dialled_ids: vec![None; bootstrap_nodes.len()],
            hk_listed_ids: HashSet::new(),
            hk_exempt_peers: HashSet::new(),
            hk_connections: HashMap::new(),
            hk_wrong_id_retry: vec![None; bootstrap_nodes.len()],
            hk_wrong_id_line: vec![None; bootstrap_nodes.len()],
            hk_close_queued: HashSet::new(),
            hk_given_up_line: vec![(None, 0); bootstrap_nodes.len() + 1],

            controller: Controller::new(),
            metrics: Metrics::new(registry, !config.enabled || bootstrap_nodes.is_empty()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// The dialled peer ids: each was authenticated on a connection we dialled at a
    /// configured persistent address. An id stays in the set after the peer has
    /// disconnected.
    pub fn hk_dialled_ids(&self) -> HashSet<PeerId> {
        self.hk_dialled_ids.iter().flatten().copied().collect()
    }

    /// The dialled peer id remembered for a configured persistent address.
    pub fn hk_dialled_id_at(&self, address: &Multiaddr) -> Option<PeerId> {
        self.bootstrap_nodes
            .iter()
            .zip(self.hk_dialled_ids.iter())
            .find(|((_, listen_addrs), _)| listen_addrs.contains(address))
            .and_then(|(_, dialled_id)| *dialled_id)
    }

    /// Whether the peer id is dialled (see `hk_dialled_ids`).
    pub fn hk_is_dialled(&self, peer_id: &PeerId) -> bool {
        self.hk_dialled_ids
            .iter()
            .any(|dialled_id| dialled_id.as_ref() == Some(peer_id))
    }

    /// Sets the listed peer ids. A listed peer needs no place of the pool; the list
    /// reserves, it never shuts an unlisted peer out. An empty set lists nobody.
    /// Meant to be called once, before the first connection; a later call counts
    /// for the peers that identify after it, and a listed peer that holds a place
    /// gives it back at once.
    pub fn hk_set_listed_ids(&mut self, ids: HashSet<PeerId>) {
        self.hk_listed_ids = ids;

        if self.is_enabled() {
            return;
        }

        let listed_in_pool: Vec<PeerId> = self
            .inbound_peers
            .iter()
            .filter(|peer_id| self.hk_listed_ids.contains(*peer_id))
            .copied()
            .collect();

        for peer_id in listed_in_pool {
            self.inbound_peers.remove(&peer_id);
            self.hk_exempt_peers.insert(peer_id);
        }
    }

    /// The listed peer ids.
    pub fn hk_listed_ids(&self) -> &HashSet<PeerId> {
        &self.hk_listed_ids
    }

    /// Whether the peer id is listed.
    pub fn hk_is_listed(&self, peer_id: &PeerId) -> bool {
        self.hk_listed_ids.contains(peer_id)
    }

    /// Whether the peer needs no place of the pool: it is dialled or listed.
    pub fn hk_is_exempt(&self, peer_id: &PeerId) -> bool {
        self.hk_is_listed(peer_id) || self.hk_is_dialled(peer_id)
    }

    /// Whether the peer identified and stands admitted: it holds a place of the pool,
    /// or it is dialled or listed and one of its connections is kept. With discovery
    /// disabled this is answered from the pool and from the set of connected exempt
    /// peers alone. With discovery enabled no place is given or refused, and every
    /// peer with a kept identified connection is admitted.
    pub fn hk_is_admitted(&self, peer_id: &PeerId) -> bool {
        if self.is_enabled() {
            return self.active_connections.contains_key(peer_id);
        }

        self.inbound_peers.contains(peer_id) || self.hk_exempt_peers.contains(peer_id)
    }

    /// Sets the number of inbound places of the pool (the public peers that may be
    /// admitted at one time). Dialled and listed peers take none of them.
    pub fn hk_set_pool_size(&mut self, places: usize) {
        self.config.num_inbound_peers = places;
    }

    /// The number of inbound places of the pool.
    pub fn hk_pool_size(&self) -> usize {
        self.config.num_inbound_peers
    }

    /// The number of places of the pool that are taken.
    pub fn hk_pool_len(&self) -> usize {
        self.inbound_peers.len()
    }

    pub fn on_network_event(
        &mut self,
        swarm: &mut Swarm<C>,
        network_event: behaviour::NetworkEvent,
    ) {
        match network_event {
            behaviour::NetworkEvent::Kademlia(kad::Event::OutboundQueryProgressed {
                result,
                step,
                ..
            }) => match result {
                kad::QueryResult::Bootstrap(Ok(_)) => {
                    if step.last && self.state == State::Bootstrapping {
                        debug!("Discovery bootstrap successful");

                        self.handle_successful_bootstrap(swarm);
                    }
                }

                kad::QueryResult::Bootstrap(Err(error)) => {
                    error!("Discovery bootstrap failed: {error}");

                    if self.state == State::Bootstrapping {
                        self.handle_failed_bootstrap();
                    }
                }

                _ => {}
            },

            behaviour::NetworkEvent::Kademlia(_) => {}

            behaviour::NetworkEvent::RequestResponse(event) => {
                match event {
                    request_response::Event::Message {
                        peer,
                        connection_id,
                        message:
                            request_response::Message::Request {
                                request, channel, ..
                            },
                    } => match request {
                        behaviour::Request::Peers(peers) => {
                            debug!(peer_id = %peer, %connection_id, "Received peers request");

                            self.handle_peers_request(swarm, peer, channel, peers);
                        }

                        behaviour::Request::Connect() => {
                            debug!(peer_id = %peer, %connection_id, "Received connect request");

                            self.handle_connect_request(swarm, channel, peer);
                        }
                    },

                    request_response::Event::Message {
                        peer,
                        connection_id,
                        message:
                            request_response::Message::Response {
                                response,
                                request_id,
                                ..
                            },
                    } => match response {
                        behaviour::Response::Peers(peers) => {
                            debug!(%peer, %connection_id, count = peers.len(), "Received peers response");

                            self.handle_peers_response(swarm, request_id, peers);
                        }

                        behaviour::Response::Connect(accepted) => {
                            debug!(%peer, %connection_id, accepted, "Received connect response");

                            self.handle_connect_response(swarm, request_id, peer, accepted);
                        }
                    },

                    request_response::Event::OutboundFailure {
                        peer,
                        request_id,
                        connection_id,
                        error,
                    } => {
                        error!(%peer, %connection_id, "Outbound request to failed: {error}");

                        if self.controller.peers_request.is_in_progress(&request_id) {
                            self.handle_failed_peers_request(swarm, request_id);
                        } else if self.controller.connect_request.is_in_progress(&request_id) {
                            self.handle_failed_connect_request(swarm, request_id);
                        } else {
                            // This should not happen
                            error!(%peer, %connection_id, "Unknown outbound request failure");
                        }
                    }

                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod hk_tests {
    use std::collections::HashSet;
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    use libp2p::core::transport::dummy::DummyTransport;
    use libp2p::core::transport::PortUse;
    use libp2p::core::{ConnectedPoint, Endpoint, Transport};
    use libp2p::kad::{Addresses, KBucketKey, KBucketRef, RoutingUpdate};
    use libp2p::request_response::{OutboundRequestId, ResponseChannel};
    use libp2p::swarm::{dummy, ConnectionId, DialError};
    use libp2p::{identify, Multiaddr, PeerId, Swarm};

    use malachitebft_metrics::Registry;

    use crate::controller::PeerData;
    use crate::dial::DialData;
    use crate::{
        Config, Discovery, DiscoveryClient, HkAdmission, HkNewPeer, Request, Response,
        HK_CLOSE_GRACE, HK_POOL_CONNECTIONS_PER_PEER, HK_WRONG_PEER_ID_RETRY,
    };

    // The tests drive the handlers the way the owner of the swarm does, with a swarm
    // that has no transport: a dial is started and never ends by itself, and every
    // event (established, identified, closed, failed) is given by the test.
    impl DiscoveryClient for dummy::Behaviour {
        fn add_address(&mut self, _peer: &PeerId, _address: Multiaddr) -> RoutingUpdate {
            RoutingUpdate::Failed
        }

        fn kbuckets(
            &mut self,
        ) -> impl Iterator<Item = KBucketRef<'_, KBucketKey<PeerId>, Addresses>> {
            std::iter::empty()
        }

        fn send_request(&mut self, _peer_id: &PeerId, _req: Request) -> OutboundRequestId {
            unreachable!("these tests send no discovery request")
        }

        fn send_response(
            &mut self,
            _ch: ResponseChannel<Response>,
            rs: Response,
        ) -> Result<(), Response> {
            Err(rs)
        }
    }

    type TestDiscovery = Discovery<dummy::Behaviour>;
    type TestSwarm = Swarm<dummy::Behaviour>;

    fn new_swarm() -> TestSwarm {
        Swarm::new(
            DummyTransport::new().boxed(),
            dummy::Behaviour,
            PeerId::random(),
            libp2p::swarm::Config::without_executor(),
        )
    }

    fn new_discovery(config: Config, persistent_addrs: Vec<Multiaddr>) -> TestDiscovery {
        let mut registry = Registry::default();

        Discovery::new(config, persistent_addrs, &mut registry)
    }

    /// A delayed entry of a queue waits in a spawned task, which needs a runtime to be
    /// spawned on. No test waits for such an entry: the delay is read from the answer
    /// of the handler.
    fn new_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    /// Discovery disabled, with the given number of inbound places.
    fn pool_config(places: usize) -> Config {
        let mut config = Config::new(false);
        config.num_inbound_peers = places;
        config
    }

    fn addr(port: u16) -> Multiaddr {
        Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/{port}")).unwrap()
    }

    fn dialer(address: &Multiaddr) -> ConnectedPoint {
        ConnectedPoint::Dialer {
            address: address.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        }
    }

    fn listener() -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: addr(27000),
            send_back_addr: addr(40000),
        }
    }

    /// The id of a connection a peer opened to us.
    fn inbound(n: usize) -> ConnectionId {
        ConnectionId::new_unchecked(1_000_000_000 + n)
    }

    fn identity(listen_addrs: Vec<Multiaddr>) -> identify::Info {
        identify::Info {
            public_key: libp2p::identity::Keypair::generate_ed25519().public(),
            protocol_version: "test".to_string(),
            agent_version: "test".to_string(),
            listen_addrs,
            protocols: Vec::new(),
            observed_addr: addr(40000),
            signed_peer_record: None,
        }
    }

    /// Starts the dial and answers its connection id, or `None` when nothing is dialled.
    fn start_dial(
        discovery: &mut TestDiscovery,
        swarm: &mut TestSwarm,
        dial_data: DialData,
    ) -> Option<ConnectionId> {
        let before: HashSet<ConnectionId> = discovery
            .controller
            .dial
            .get_in_progress_iter()
            .map(|(connection_id, _)| *connection_id)
            .collect();

        discovery.dial_peer(swarm, dial_data);

        discovery
            .controller
            .dial
            .get_in_progress_iter()
            .map(|(connection_id, _)| *connection_id)
            .find(|connection_id| !before.contains(connection_id))
    }

    /// One run of the periodic timer at `now`; the first dial it asks for is started.
    fn timer_dial(
        discovery: &mut TestDiscovery,
        swarm: &mut TestSwarm,
        now: Instant,
    ) -> Option<ConnectionId> {
        discovery.hk_dial_bootstrap_nodes_at(swarm, now);

        let dial_data = discovery.controller.dial.try_recv()?;

        start_dial(discovery, swarm, dial_data)
    }

    /// A peer opens a connection to us and identifies on it.
    fn identify_inbound(
        discovery: &mut TestDiscovery,
        swarm: &mut TestSwarm,
        peer: PeerId,
        n: usize,
    ) -> HkNewPeer {
        discovery.handle_connection(swarm, peer, inbound(n), listener());
        discovery.hk_handle_new_peer(swarm, inbound(n), peer, identity(Vec::new()))
    }

    /// Whether anything keyed by the peer or by one of its connections is kept.
    fn holds(discovery: &TestDiscovery, peer: &PeerId) -> bool {
        discovery.hk_connections.contains_key(peer)
            || discovery.active_connections.contains_key(peer)
            || discovery.discovered_peers.contains_key(peer)
            || discovery.outbound_peers.contains_key(peer)
            || discovery.inbound_peers.contains(peer)
            || discovery.hk_exempt_peers.contains(peer)
            || discovery
                .controller
                .dial
                .is_done_on(&PeerData::PeerId(*peer))
            || discovery.controller.peers_request.is_done_on(peer)
            || discovery.controller.connect_request.is_done_on(peer)
            || discovery
                .bootstrap_nodes
                .iter()
                .any(|(learned_id, _)| learned_id.as_ref() == Some(peer))
            || discovery
                .controller
                .dial
                .get_in_progress_iter()
                .any(|(_, dial_data)| dial_data.peer_id() == Some(*peer))
    }

    #[test]
    fn a_persistent_address_is_dialled_again_after_its_connection_closed_before_identify() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();
        let peer = PeerId::random();

        // The timer dials the address, the connection is established, and it closes
        // before the peer has identified on it
        let connection =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, peer, connection, dialer(&a));
        let closed = discovery.hk_on_connection_closed(peer, connection);

        // The same dial waits for its next trial
        let (mut trial, mut delay) = closed.redial.expect("the dial is tried again");
        assert!(!closed.dial_given_up);
        assert_eq!(trial.listen_addrs(), vec![a.clone()]);
        assert_eq!(trial.retry.count(), 1);
        assert!(delay >= Duration::from_secs(1));

        // While a trial waits the timer leaves the address alone, also after the owner
        // of the swarm has called its own hook for the peer
        discovery.hk_peer_gone(peer);
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

        // Every further trial that ends the same way waits at least as long, until
        // none is left
        let mut trials = 1;

        loop {
            // A swarm of its own for each trial: the swarm of a test never ends a dial
            let mut swarm = new_swarm();

            let connection =
                start_dial(&mut discovery, &mut swarm, trial).expect("the trial is dialled");
            discovery.handle_connection(&mut swarm, peer, connection, dialer(&a));
            let closed = discovery.hk_on_connection_closed(peer, connection);

            match closed.redial {
                Some((next_trial, next_delay)) => {
                    assert!(next_delay >= delay);
                    assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

                    trial = next_trial;
                    delay = next_delay;
                    trials += 1;
                }
                None => {
                    assert!(closed.dial_given_up);
                    break;
                }
            }
        }

        assert_eq!(trials, 5);

        // After the last trial the timer dials the address again
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_some());
    }

    #[test]
    fn a_waiting_trial_is_dropped_while_the_peer_is_connected_and_its_address_is_dialled_after_its_last_disconnect(
    ) {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();
        let peer = PeerId::random();

        let connection =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, peer, connection, dialer(&a));
        let closed = discovery.hk_on_connection_closed(peer, connection);
        let (trial, _delay) = closed.redial.expect("the dial is tried again");

        // Meanwhile the peer connects to us by itself
        discovery.handle_connection(&mut swarm, peer, inbound(1), listener());

        // The trial comes due: nothing is dialled and nothing is queued
        assert!(start_dial(&mut discovery, &mut swarm, trial).is_none());
        assert_eq!(discovery.controller.dial.is_idle(), (true, 0));
        assert_eq!(discovery.controller.dial.queue_len(), 0);

        // The timer leaves the address alone while the peer is connected
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

        // After the last disconnect of the peer the timer dials its address again
        discovery.handle_closed_connection(&mut swarm, peer, inbound(1));
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_some());
    }

    #[test]
    fn nothing_is_kept_of_a_peer_after_its_last_connection_is_gone() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();
        let dial_history = discovery.controller.dial.done_on_len();

        // Peers that connect to us and leave without identifying
        for n in 0..200 {
            let peer = PeerId::random();

            discovery.handle_connection(&mut swarm, peer, inbound(n), listener());
            assert!(holds(&discovery, &peer));

            discovery.handle_closed_connection(&mut swarm, peer, inbound(n));
            assert!(!holds(&discovery, &peer));
        }

        assert_eq!(discovery.controller.dial.done_on_len(), dial_history);

        // A peer that identified on one of two connections: it is kept until the
        // second connection is gone too
        let peer = PeerId::random();
        discovery.handle_connection(&mut swarm, peer, inbound(1000), listener());
        discovery.handle_connection(&mut swarm, peer, inbound(1001), listener());
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, inbound(1000), peer, identity(vec![addr(27002)]));
        assert_eq!(answer.admission, HkAdmission::Admitted);

        discovery.handle_closed_connection(&mut swarm, peer, inbound(1000));
        assert!(holds(&discovery, &peer));

        discovery.handle_closed_connection(&mut swarm, peer, inbound(1001));
        assert!(!holds(&discovery, &peer));

        // A peer that answered our dial at the persistent address and identified
        let dialled = PeerId::random();
        let connection = timer_dial(&mut discovery, &mut swarm, Instant::now())
            .expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, dialled, connection, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, connection, dialled, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert!(holds(&discovery, &dialled));

        discovery.handle_closed_connection(&mut swarm, dialled, connection);
        assert!(!holds(&discovery, &dialled));
        assert_eq!(discovery.controller.dial.done_on_len(), dial_history);

        // By intent the id stays remembered for the address it answered at
        assert_eq!(discovery.hk_dialled_id_at(&a), Some(dialled));
    }

    #[test]
    fn with_discovery_enabled_a_peer_that_left_before_it_identified_can_be_dialled_again() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let mut discovery = new_discovery(Config::new(true), Vec::new());
        let mut swarm = new_swarm();
        let peer = PeerId::random();

        // While the peer is connected it is not queued for a dial
        discovery.handle_connection(&mut swarm, peer, inbound(1), listener());
        discovery.add_to_dial_queue(&swarm, DialData::new(Some(peer), vec![addr(27002)]));
        assert_eq!(discovery.controller.dial.queue_len(), 0);

        // It leaves without identifying: when another peer names it, it is queued
        discovery.handle_closed_connection(&mut swarm, peer, inbound(1));
        assert!(!holds(&discovery, &peer));

        discovery.add_to_dial_queue(&swarm, DialData::new(Some(peer), vec![addr(27002)]));
        assert_eq!(discovery.controller.dial.queue_len(), 1);
    }

    #[test]
    fn a_peer_is_admitted_to_a_place_or_exempt_or_refused() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(pool_config(1), vec![a.clone()]);
        let mut swarm = new_swarm();

        // Admitted: a public peer takes the one place
        let first = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, first, 1);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert_eq!(answer.close_after, None);
        assert!(!answer.is_already_connected);
        assert!(discovery.hk_is_admitted(&first));
        assert_eq!(discovery.hk_pool_len(), 1);
        assert!(!discovery.should_close(first, inbound(1)));

        // Refused: no place is left for a second public peer; it is not admitted,
        // and its connection is closed after the grace
        let second = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, second, 2);
        assert_eq!(answer.admission, HkAdmission::Refused);
        assert_eq!(answer.close_after, Some(HK_CLOSE_GRACE));
        assert!(answer.is_already_connected);
        assert!(!discovery.hk_is_admitted(&second));
        assert_eq!(discovery.hk_pool_len(), 1);
        assert!(discovery.should_close(second, inbound(2)));

        // Exempt: a listed peer needs no place
        let listed = PeerId::random();
        discovery.hk_set_listed_ids(HashSet::from([listed]));
        let answer = identify_inbound(&mut discovery, &mut swarm, listed, 3);
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert_eq!(answer.close_after, None);
        assert!(discovery.hk_is_admitted(&listed));
        assert_eq!(discovery.hk_pool_len(), 1);

        // Exempt: a peer that answered our dial at a persistent address needs no place
        let dialled = PeerId::random();
        let connection = timer_dial(&mut discovery, &mut swarm, Instant::now())
            .expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, dialled, connection, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, connection, dialled, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert_eq!(answer.close_after, None);
        assert!(discovery.hk_is_admitted(&dialled));
        assert_eq!(discovery.hk_pool_len(), 1);
    }

    #[test]
    fn a_peer_with_a_place_keeps_two_connections_and_a_dialled_peer_five() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();

        // A public peer
        let public = PeerId::random();

        for n in 0..HK_POOL_CONNECTIONS_PER_PEER {
            let answer = identify_inbound(&mut discovery, &mut swarm, public, n);
            assert_eq!(answer.admission, HkAdmission::Admitted);
            assert_eq!(answer.close_after, None);
            assert_eq!(answer.is_already_connected, n > 0);
        }

        // One connection more: the peer keeps its place and two connections. The new
        // connection is kept, and the oldest kept one is closed after the grace
        let answer = identify_inbound(&mut discovery, &mut swarm, public, 10);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert_eq!(answer.close_after, None);
        assert!(answer.is_already_connected);
        assert!(discovery.hk_is_admitted(&public));
        assert!(discovery.should_close(public, inbound(0)));
        assert!(!discovery.should_close(public, inbound(1)));
        assert!(!discovery.should_close(public, inbound(10)));
        assert_eq!(discovery.active_connections[&public].len(), HK_POOL_CONNECTIONS_PER_PEER);
        assert_eq!(discovery.controller.close.delayed_len(), 1);

        // A dialled peer: the connection we dialled and four it opened are kept
        let dialled = PeerId::random();
        let connection = timer_dial(&mut discovery, &mut swarm, Instant::now())
            .expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, dialled, connection, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, connection, dialled, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert_eq!(answer.close_after, None);

        for n in 20..24 {
            let answer = identify_inbound(&mut discovery, &mut swarm, dialled, n);
            assert_eq!(answer.admission, HkAdmission::Exempt);
            assert_eq!(answer.close_after, None);
        }

        // The sixth is kept in the place of the oldest kept one, which is closed after
        // the grace: the peer stays, with five connections
        let answer = identify_inbound(&mut discovery, &mut swarm, dialled, 30);
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert_eq!(answer.close_after, None);
        assert!(discovery.hk_is_admitted(&dialled));
        assert!(discovery.should_close(dialled, connection));
        assert!(!discovery.should_close(dialled, inbound(20)));
        assert!(!discovery.should_close(dialled, inbound(23)));
        assert!(!discovery.should_close(dialled, inbound(30)));
        assert_eq!(discovery.active_connections[&dialled].len(), 5);
        assert_eq!(discovery.controller.close.delayed_len(), 2);

        // Only the public peer holds a place
        assert_eq!(discovery.hk_pool_len(), 1);
    }

    #[test]
    fn a_connection_that_waits_for_its_close_is_not_kept_again_in_the_place_of_another() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let mut discovery = new_discovery(Config::new(false), Vec::new());
        let mut swarm = new_swarm();
        let peer = PeerId::random();

        // The peer holds its two connections and identifies on a third: the oldest kept
        // connection gives way
        for n in 0..HK_POOL_CONNECTIONS_PER_PEER {
            identify_inbound(&mut discovery, &mut swarm, peer, n);
        }
        let answer = identify_inbound(&mut discovery, &mut swarm, peer, 10);
        assert_eq!(answer.close_after, None);
        assert!(discovery.should_close(peer, inbound(0)));

        // The peer identifies again on the connection that gave way, while its close
        // waits: that connection is not kept again, the two newest stay kept, and no
        // second close is queued for it
        for _ in 0..3 {
            let answer =
                discovery.hk_handle_new_peer(&mut swarm, inbound(0), peer, identity(Vec::new()));
            assert_eq!(answer.admission, HkAdmission::Admitted);
            assert_eq!(answer.close_after, Some(HK_CLOSE_GRACE));
            assert!(answer.is_already_connected);
        }

        assert!(discovery.should_close(peer, inbound(0)));
        assert!(!discovery.should_close(peer, inbound(1)));
        assert!(!discovery.should_close(peer, inbound(10)));
        assert_eq!(discovery.controller.close.delayed_len(), 1);

        // A peer that identifies again on a kept connection changes nothing
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, inbound(10), peer, identity(Vec::new()));
        assert_eq!(answer.close_after, None);
        assert!(!discovery.should_close(peer, inbound(1)));
        assert_eq!(discovery.controller.close.delayed_len(), 1);
    }

    #[test]
    fn the_close_of_a_connection_that_is_not_kept_is_queued_once() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let mut discovery = new_discovery(pool_config(1), Vec::new());
        let mut swarm = new_swarm();

        let first = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, first, 1);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert_eq!(discovery.controller.close.delayed_len(), 0);

        // No place is left for a second peer: the close of its connection is queued
        // once, however often it identifies on that connection
        let second = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, second, 2);
        assert_eq!(answer.admission, HkAdmission::Refused);
        assert_eq!(discovery.controller.close.delayed_len(), 1);

        for _ in 0..100 {
            let answer =
                discovery.hk_handle_new_peer(&mut swarm, inbound(2), second, identity(Vec::new()));
            assert_eq!(answer.admission, HkAdmission::Refused);
            assert_eq!(answer.close_after, Some(HK_CLOSE_GRACE));
        }

        assert_eq!(discovery.controller.close.delayed_len(), 1);
        assert_eq!(discovery.hk_close_queued.len(), 1);

        // Another connection of the same peer has a close of its own
        let answer = identify_inbound(&mut discovery, &mut swarm, second, 3);
        assert_eq!(answer.admission, HkAdmission::Refused);
        assert_eq!(discovery.controller.close.delayed_len(), 2);

        // Once the close is handed out, a connection that is still open and identifies
        // again has a close queued again
        discovery.close_connection(&mut swarm, second, inbound(2));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, inbound(2), second, identity(Vec::new()));
        assert_eq!(answer.admission, HkAdmission::Refused);
        assert_eq!(discovery.controller.close.delayed_len(), 3);

        // Nothing is remembered of a connection that has closed
        discovery.handle_closed_connection(&mut swarm, second, inbound(2));
        discovery.handle_closed_connection(&mut swarm, second, inbound(3));
        assert!(discovery.hk_close_queued.is_empty());
        assert!(!holds(&discovery, &second));
    }

    #[test]
    fn what_a_peer_says_about_its_addresses_frees_no_dial_mark_of_a_persistent_address() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let other = addr(27002);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();

        // A dial of the persistent address fails and its next trial waits: the timer
        // leaves the address alone meanwhile
        let connection =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.hk_handle_failed_connection_at(&mut swarm, connection, DialError::Aborted, now);
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

        // An address that is not persistent, marked as dialled
        discovery
            .controller
            .dial
            .register_done_on(PeerData::Multiaddr(other.clone()));

        // A peer that connects to us says that it listens at the persistent address,
        // and leaves
        let stranger = PeerId::random();
        discovery.handle_connection(&mut swarm, stranger, inbound(1), listener());
        let answer = discovery.hk_handle_new_peer(
            &mut swarm,
            inbound(1),
            stranger,
            identity(vec![a.clone(), other.clone()]),
        );
        assert_eq!(answer.admission, HkAdmission::Admitted);
        discovery.handle_closed_connection(&mut swarm, stranger, inbound(1));
        assert!(!holds(&discovery, &stranger));

        // The mark of the persistent address stands, and the timer starts no second
        // sequence of trials beside the waiting one
        assert!(discovery
            .controller
            .dial
            .is_done_on(&PeerData::Multiaddr(a.clone())));
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

        // The mark of the other address the peer named is freed, as before
        assert!(!discovery
            .controller
            .dial
            .is_done_on(&PeerData::Multiaddr(other.clone())));

        // The same holds when the peer's identified connection closes while another
        // connection of it remains
        let stranger = PeerId::random();
        discovery.handle_connection(&mut swarm, stranger, inbound(2), listener());
        discovery.handle_connection(&mut swarm, stranger, inbound(3), listener());
        discovery.hk_handle_new_peer(&mut swarm, inbound(2), stranger, identity(vec![a.clone()]));
        discovery.handle_closed_connection(&mut swarm, stranger, inbound(2));
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());
        discovery.handle_closed_connection(&mut swarm, stranger, inbound(3));
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());

        // The peer that answers our dial at the address frees it when it is gone
        let trial = DialData::new(None, vec![a.clone()]);
        let connection =
            start_dial(&mut discovery, &mut swarm, trial).expect("the trial is dialled");
        let expected = PeerId::random();
        discovery.handle_connection(&mut swarm, expected, connection, dialer(&a));
        discovery.hk_handle_new_peer(&mut swarm, connection, expected, identity(vec![a.clone()]));
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_none());
        discovery.handle_closed_connection(&mut swarm, expected, connection);
        assert!(timer_dial(&mut discovery, &mut swarm, now).is_some());
    }

    /// Lets a dial of `address` run out of trials at `now`.
    fn give_up_dial(discovery: &mut TestDiscovery, address: &Multiaddr, now: Instant) {
        let mut dial_data = DialData::new(None, vec![address.clone()]);

        loop {
            match discovery.hk_next_dial_trial_at(dial_data, now) {
                Some((next_trial, _delay)) => dial_data = next_trial,
                None => break,
            }
        }
    }

    #[test]
    fn the_line_about_a_dial_with_no_trial_left_is_written_once_in_ten_seconds_per_address() {
        let a = addr(27001);
        let b = addr(27002);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone(), b.clone()]);
        let start = Instant::now();
        let second = Duration::from_secs(1);

        // The first line of an address is written, the next ones in the time are held
        // back and counted
        assert_eq!(discovery.hk_given_up_line_due(Some(0), start), Some(0));
        assert_eq!(discovery.hk_given_up_line_due(Some(0), start + second), None);
        assert_eq!(discovery.hk_given_up_line_due(Some(0), start + 9 * second), None);

        // Another persistent address has a line of its own, and so have the dials of
        // all other addresses together
        assert_eq!(discovery.hk_given_up_line_due(Some(1), start + second), Some(0));
        assert_eq!(discovery.hk_given_up_line_due(None, start + second), Some(0));
        assert_eq!(discovery.hk_given_up_line_due(None, start + 2 * second), None);

        // After the time the line is written again and says how often it was held back
        assert_eq!(discovery.hk_given_up_line_due(Some(0), start + 10 * second), Some(2));
        assert_eq!(discovery.hk_given_up_line_due(Some(0), start + 11 * second), None);
        assert_eq!(discovery.hk_given_up_line_due(None, start + 11 * second), Some(1));

        // A dial that runs out of trials goes through the same count: two sequences of
        // trials for one address that end in the same time give one line
        let mut discovery = new_discovery(Config::new(false), vec![a.clone(), b.clone()]);

        give_up_dial(&mut discovery, &b, start);
        assert_eq!(discovery.hk_given_up_line[1], (Some(start), 0));

        give_up_dial(&mut discovery, &b, start + second);
        give_up_dial(&mut discovery, &b, start + 2 * second);
        assert_eq!(discovery.hk_given_up_line[1], (Some(start), 2));
        assert_eq!(discovery.hk_given_up_line[0], (None, 0));

        // And the address is free for the timer after each of them, as before
        assert!(!discovery
            .controller
            .dial
            .is_done_on(&PeerData::Multiaddr(b.clone())));
    }

    #[test]
    fn a_peer_that_is_dialled_no_more_stands_as_a_public_peer() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(pool_config(1), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();

        // A peer answers our dial at the persistent address and identifies; it opens
        // two connections more and identifies on them
        let former = PeerId::random();
        let dial =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, former, dial, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, dial, former, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);

        for n in 1..=2 {
            let answer = identify_inbound(&mut discovery, &mut swarm, former, n);
            assert_eq!(answer.admission, HkAdmission::Exempt);
            assert_eq!(answer.close_after, None);
        }
        assert_eq!(discovery.hk_pool_len(), 0);

        // Another id answers a later dial of ours at the same address
        let other = PeerId::random();
        let trial = DialData::new(None, vec![a.clone()]);
        let connection =
            start_dial(&mut discovery, &mut swarm, trial).expect("the address is dialled");
        discovery.handle_connection(&mut swarm, other, connection, dialer(&a));
        assert!(discovery.hk_is_dialled(&other));
        assert!(!discovery.hk_is_dialled(&former));

        // The former peer needs a place now and takes the free one: it stays admitted
        // and keeps the two newest of its connections
        assert!(!discovery.hk_exempt_peers.contains(&former));
        assert!(discovery.hk_is_admitted(&former));
        assert_eq!(discovery.hk_pool_len(), 1);
        assert!(discovery.should_close(former, dial));
        assert!(!discovery.should_close(former, inbound(1)));
        assert!(!discovery.should_close(former, inbound(2)));
        assert_eq!(discovery.controller.close.delayed_len(), 1);

        // So the pool is full for a public peer
        let stranger = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, stranger, 10);
        assert_eq!(answer.admission, HkAdmission::Refused);

        // A later identify of the former peer is answered as for a public peer
        let answer = identify_inbound(&mut discovery, &mut swarm, former, 3);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert_eq!(discovery.hk_pool_len(), 1);
    }

    #[test]
    fn a_peer_that_is_dialled_no_more_has_no_standing_while_the_pool_is_full() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(pool_config(1), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();

        // A public peer holds the one place
        let public = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, public, 10);
        assert_eq!(answer.admission, HkAdmission::Admitted);

        // A peer answers our dial at the persistent address and identifies; it has one
        // identified connection more and one on which it has not identified
        let former = PeerId::random();
        let dial =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, former, dial, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, dial, former, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);
        let answer = identify_inbound(&mut discovery, &mut swarm, former, 1);
        assert_eq!(answer.admission, HkAdmission::Exempt);
        discovery.handle_connection(&mut swarm, former, inbound(2), listener());
        assert!(discovery.hk_is_admitted(&former));
        assert_eq!(discovery.controller.close.delayed_len(), 0);

        // Another id answers a later dial of ours at the same address
        let other = PeerId::random();
        let trial = DialData::new(None, vec![a.clone()]);
        let connection =
            start_dial(&mut discovery, &mut swarm, trial).expect("the address is dialled");
        discovery.handle_connection(&mut swarm, other, connection, dialer(&a));
        assert!(!discovery.hk_is_dialled(&former));

        // No place is free for the former peer: it is admitted no more, and each of
        // its connections is closed after the grace
        assert!(!discovery.hk_is_admitted(&former));
        assert_eq!(discovery.hk_pool_len(), 1);
        assert!(discovery.hk_is_admitted(&public));
        assert!(discovery.should_close(former, dial));
        assert!(discovery.should_close(former, inbound(1)));
        assert!(discovery.should_close(former, inbound(2)));
        assert_eq!(discovery.controller.close.delayed_len(), 3);

        // A later identify of it is answered as for a public peer, and queues nothing
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, inbound(1), former, identity(Vec::new()));
        assert_eq!(answer.admission, HkAdmission::Refused);
        assert_eq!(discovery.controller.close.delayed_len(), 3);

        // Nothing is kept of it after its connections are gone
        discovery.handle_closed_connection(&mut swarm, former, dial);
        discovery.handle_closed_connection(&mut swarm, former, inbound(1));
        discovery.handle_closed_connection(&mut swarm, former, inbound(2));
        assert!(!holds(&discovery, &former));
        assert!(discovery.hk_close_queued.is_empty());
    }

    #[test]
    fn a_listed_peer_that_is_dialled_no_more_still_needs_no_place() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(pool_config(0), vec![a.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();

        let listed = PeerId::random();
        discovery.hk_set_listed_ids(HashSet::from([listed]));

        let dial =
            timer_dial(&mut discovery, &mut swarm, now).expect("the timer dials the address");
        discovery.handle_connection(&mut swarm, listed, dial, dialer(&a));
        let answer =
            discovery.hk_handle_new_peer(&mut swarm, dial, listed, identity(vec![a.clone()]));
        assert_eq!(answer.admission, HkAdmission::Exempt);

        // Another id answers a later dial of ours at the same address
        let other = PeerId::random();
        let trial = DialData::new(None, vec![a.clone()]);
        let connection =
            start_dial(&mut discovery, &mut swarm, trial).expect("the address is dialled");
        discovery.handle_connection(&mut swarm, other, connection, dialer(&a));
        assert!(!discovery.hk_is_dialled(&listed));

        // The listed peer keeps its standing and its connection
        assert!(discovery.hk_is_admitted(&listed));
        assert!(!discovery.should_close(listed, dial));
        assert_eq!(discovery.controller.close.delayed_len(), 0);
    }

    #[test]
    fn a_place_is_held_until_the_last_connection_of_its_peer_is_gone() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let mut discovery = new_discovery(pool_config(1), Vec::new());
        let mut swarm = new_swarm();

        // A peer takes the one place, and opens a second connection on which it has
        // not identified yet
        let seat = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, seat, 1);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        discovery.handle_connection(&mut swarm, seat, inbound(2), listener());

        // Its identified connection closes: the place is still its own
        discovery.handle_closed_connection(&mut swarm, seat, inbound(1));
        assert!(discovery.hk_is_admitted(&seat));
        assert_eq!(discovery.hk_pool_len(), 1);

        let other = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, other, 3);
        assert_eq!(answer.admission, HkAdmission::Refused);
        discovery.handle_closed_connection(&mut swarm, other, inbound(3));

        // It identifies on the connection that remained and is kept
        let answer = discovery.hk_handle_new_peer(&mut swarm, inbound(2), seat, identity(Vec::new()));
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert_eq!(answer.close_after, None);

        // Its last connection is gone: the place is free for another peer
        discovery.handle_closed_connection(&mut swarm, seat, inbound(2));
        assert!(!discovery.hk_is_admitted(&seat));
        assert_eq!(discovery.hk_pool_len(), 0);

        let answer = identify_inbound(&mut discovery, &mut swarm, other, 4);
        assert_eq!(answer.admission, HkAdmission::Admitted);
    }

    #[test]
    fn the_id_that_answers_our_dial_is_remembered_for_its_address() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let b = addr(27002);
        let mut discovery = new_discovery(pool_config(1), vec![a.clone(), b.clone()]);
        let mut swarm = new_swarm();
        let now = Instant::now();

        assert!(discovery.hk_dialled_ids().is_empty());

        // The peer connects to us and identifies before our own dial of its address
        // lands: it takes the one place
        let peer = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, peer, 1);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert!(!discovery.hk_is_dialled(&peer));
        assert_eq!(discovery.hk_pool_len(), 1);

        // The timer asks for a dial of both addresses; the dial of the first address
        // lands at that peer
        discovery.hk_dial_bootstrap_nodes_at(&swarm, now);
        let first = discovery
            .controller
            .dial
            .try_recv()
            .expect("the first address is queued");
        let second = discovery
            .controller
            .dial
            .try_recv()
            .expect("the second address is queued");
        assert_eq!(first.listen_addrs(), vec![a.clone()]);
        assert_eq!(second.listen_addrs(), vec![b.clone()]);

        let connection =
            start_dial(&mut discovery, &mut swarm, first).expect("the first address is dialled");
        discovery.handle_connection(&mut swarm, peer, connection, dialer(&a));

        assert_eq!(discovery.hk_dialled_id_at(&a), Some(peer));
        assert_eq!(discovery.hk_dialled_id_at(&b), None);
        assert!(discovery.hk_is_dialled(&peer));
        assert_eq!(discovery.hk_dialled_ids(), HashSet::from([peer]));

        // The peer needs no place any more and stays admitted
        assert_eq!(discovery.hk_pool_len(), 0);
        assert!(discovery.hk_is_admitted(&peer));

        // A peer that only connects to us is not dialled, and takes the free place
        let stranger = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, stranger, 2);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        assert!(!discovery.hk_is_dialled(&stranger));

        // The id stays remembered after the last connection of the peer is gone, and
        // the peer comes back without a place while the pool is full
        discovery.handle_closed_connection(&mut swarm, peer, inbound(1));
        discovery.handle_closed_connection(&mut swarm, peer, connection);
        assert!(!discovery.hk_is_admitted(&peer));
        assert_eq!(discovery.hk_dialled_id_at(&a), Some(peer));

        let answer = identify_inbound(&mut discovery, &mut swarm, peer, 3);
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert_eq!(discovery.hk_pool_len(), 1);

        // Another id answers a later dial of ours at the same address: that id is
        // remembered for the address from then on
        discovery.handle_closed_connection(&mut swarm, peer, inbound(3));

        let other = PeerId::random();
        let connection = timer_dial(&mut discovery, &mut swarm, now)
            .expect("the timer dials the first address again");
        discovery.handle_connection(&mut swarm, other, connection, dialer(&a));

        assert_eq!(discovery.hk_dialled_id_at(&a), Some(other));
        assert!(discovery.hk_is_dialled(&other));
        assert!(!discovery.hk_is_dialled(&peer));
    }

    #[test]
    fn an_empty_list_exempts_nobody_and_a_list_reserves_without_shutting_others_out() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let mut discovery = new_discovery(pool_config(1), Vec::new());
        let mut swarm = new_swarm();

        assert!(discovery.hk_listed_ids().is_empty());

        let first = PeerId::random();
        let second = PeerId::random();

        let answer = identify_inbound(&mut discovery, &mut swarm, first, 1);
        assert_eq!(answer.admission, HkAdmission::Admitted);
        let answer = identify_inbound(&mut discovery, &mut swarm, second, 2);
        assert_eq!(answer.admission, HkAdmission::Refused);
        discovery.handle_closed_connection(&mut swarm, second, inbound(2));

        // Setting an empty list changes nothing
        discovery.hk_set_listed_ids(HashSet::new());
        assert!(!discovery.hk_is_listed(&second));

        let answer = identify_inbound(&mut discovery, &mut swarm, second, 3);
        assert_eq!(answer.admission, HkAdmission::Refused);
        discovery.handle_closed_connection(&mut swarm, second, inbound(3));
        assert!(discovery.hk_is_admitted(&first));
        assert_eq!(discovery.hk_pool_len(), 1);

        // Once it is listed, the same peer needs no place
        discovery.hk_set_listed_ids(HashSet::from([second]));
        assert!(discovery.hk_is_listed(&second));

        let answer = identify_inbound(&mut discovery, &mut swarm, second, 4);
        assert_eq!(answer.admission, HkAdmission::Exempt);
        assert!(discovery.hk_is_admitted(&second));

        // The list reserves and shuts nobody out: the unlisted peer keeps its place
        assert!(discovery.hk_is_admitted(&first));
        assert_eq!(discovery.hk_pool_len(), 1);

        // A peer that holds a place and becomes listed gives the place back, and an
        // unlisted peer takes it
        discovery.hk_set_listed_ids(HashSet::from([first, second]));
        assert_eq!(discovery.hk_pool_len(), 0);
        assert!(discovery.hk_is_admitted(&first));

        let third = PeerId::random();
        let answer = identify_inbound(&mut discovery, &mut swarm, third, 5);
        assert_eq!(answer.admission, HkAdmission::Admitted);
    }

    #[test]
    fn an_address_where_another_peer_answered_is_dialled_again_after_a_minute_and_not_before() {
        let runtime = new_runtime();
        let _context = runtime.enter();

        let a = addr(27001);
        let mut discovery = new_discovery(Config::new(false), vec![a.clone()]);
        let mut swarm = new_swarm();
        let start = Instant::now();

        // The dial of the address ends at another peer than the expected one
        let connection =
            timer_dial(&mut discovery, &mut swarm, start).expect("the timer dials the address");
        let answered = PeerId::random();
        discovery.hk_handle_failed_connection_at(
            &mut swarm,
            connection,
            DialError::WrongPeerId {
                obtained: answered,
                address: a.clone(),
            },
            start,
        );

        // The peer that answered is not remembered for the address
        assert_eq!(discovery.hk_dialled_id_at(&a), None);
        assert!(!discovery.hk_is_dialled(&answered));
        assert!(!holds(&discovery, &answered));

        // The timer does not dial the address before the minute is over
        assert!(timer_dial(&mut discovery, &mut swarm, start).is_none());
        let just_before = start + HK_WRONG_PEER_ID_RETRY - Duration::from_secs(1);
        assert!(timer_dial(&mut discovery, &mut swarm, just_before).is_none());

        // It dials the address once the minute is over, and once only
        let after = start + HK_WRONG_PEER_ID_RETRY;
        assert!(timer_dial(&mut discovery, &mut swarm, after).is_some());
        assert!(timer_dial(&mut discovery, &mut swarm, after + Duration::from_secs(1)).is_none());
    }
}
