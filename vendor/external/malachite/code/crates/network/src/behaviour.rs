use std::time::Duration;

use eyre::Result;
pub use libp2p::identity::Keypair;
use libp2p::kad::{Addresses, KBucketKey, KBucketRef};
use libp2p::request_response::{OutboundRequestId, ResponseChannel};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{gossipsub, identify, ping};
pub use libp2p::{Multiaddr, PeerId};
use libp2p_broadcast as broadcast;

use malachitebft_discovery as discovery;
use malachitebft_metrics::Registry;
use malachitebft_sync as sync;

use crate::hk_limits::{self, HkLimits};
use crate::{Config, GossipSubConfig};
#[derive(Debug)]
pub enum NetworkEvent {
    Identify(Box<identify::Event>),
    Ping(ping::Event),
    GossipSub(gossipsub::Event),
    Broadcast(broadcast::Event),
    Sync(sync::Event),
    Discovery(Box<discovery::NetworkEvent>),
}

impl From<identify::Event> for NetworkEvent {
    fn from(event: identify::Event) -> Self {
        Self::Identify(Box::new(event))
    }
}

impl From<ping::Event> for NetworkEvent {
    fn from(event: ping::Event) -> Self {
        Self::Ping(event)
    }
}

impl From<gossipsub::Event> for NetworkEvent {
    fn from(event: gossipsub::Event) -> Self {
        Self::GossipSub(event)
    }
}

impl From<broadcast::Event> for NetworkEvent {
    fn from(event: broadcast::Event) -> Self {
        Self::Broadcast(event)
    }
}

impl From<sync::Event> for NetworkEvent {
    fn from(event: sync::Event) -> Self {
        Self::Sync(event)
    }
}

impl From<discovery::NetworkEvent> for NetworkEvent {
    fn from(network_event: discovery::NetworkEvent) -> Self {
        Self::Discovery(Box::new(network_event))
    }
}

/// The connection limiter raises no event.
impl From<std::convert::Infallible> for NetworkEvent {
    fn from(event: std::convert::Infallible) -> Self {
        match event {}
    }
}

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "NetworkEvent")]
pub struct Behaviour {
    /// HK: the connection limits before the handshake. First, so that a pending inbound
    /// connection meets them before any other member sees it.
    pub hk_limits: HkLimits,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub gossipsub: Toggle<gossipsub::Behaviour>,
    pub broadcast: Toggle<broadcast::Behaviour>,
    pub sync: Toggle<sync::Behaviour>,
    pub discovery: Toggle<discovery::Behaviour>,
}

/// Dummy implementation of Debug for Behaviour.
impl std::fmt::Debug for Behaviour {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Behaviour").finish()
    }
}

impl discovery::DiscoveryClient for Behaviour {
    fn add_address(&mut self, peer: &PeerId, address: Multiaddr) -> libp2p::kad::RoutingUpdate {
        self.discovery
            .as_mut()
            .expect("Discovery behaviour should be available")
            .kademlia
            .as_mut()
            .expect("Kademlia behaviour should be available")
            .add_address(peer, address)
    }

    fn kbuckets(&mut self) -> impl Iterator<Item = KBucketRef<'_, KBucketKey<PeerId>, Addresses>> {
        self.discovery
            .as_mut()
            .expect("Discovery behaviour should be available")
            .kademlia
            .as_mut()
            .expect("Kademlia behaviour should be available")
            .kbuckets()
    }

    fn send_request(&mut self, peer_id: &PeerId, req: discovery::Request) -> OutboundRequestId {
        self.discovery
            .as_mut()
            .expect("Discovery behaviour should be available")
            .request_response
            .send_request(peer_id, req)
    }

    fn send_response(
        &mut self,
        ch: ResponseChannel<discovery::Response>,
        rs: discovery::Response,
    ) -> Result<(), discovery::Response> {
        self.discovery
            .as_mut()
            .expect("Discovery behaviour should be available")
            .request_response
            .send_response(ch, rs)
    }
}

fn message_id(message: &gossipsub::Message) -> gossipsub::MessageId {
    use seahash::SeaHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = SeaHasher::new();
    message.hash(&mut hasher);
    gossipsub::MessageId::new(hasher.finish().to_be_bytes().as_slice())
}

/// The gossip config. `relay_check` says whether the swarm loop gives a verdict on every
/// message before it is relayed (`crate::hk_relay_check`): only then is the gossip crate
/// told to wait for that verdict. Without it the gossip crate relays a message when it
/// arrives. Nothing else of the config depends on it.
fn gossipsub_config(
    config: GossipSubConfig,
    max_transmit_size: usize,
    relay_check: bool,
) -> gossipsub::Config {
    let mut builder = gossipsub::ConfigBuilder::default();

    builder
        .max_transmit_size(max_transmit_size)
        .opportunistic_graft_ticks(3)
        .heartbeat_interval(Duration::from_secs(1))
        .validation_mode(gossipsub::ValidationMode::Strict)
        .history_gossip(3)
        .history_length(5)
        .mesh_n_high(config.mesh_n_high)
        .mesh_n_low(config.mesh_n_low)
        .mesh_outbound_min(config.mesh_outbound_min)
        .mesh_n(config.mesh_n)
        .message_id_fn(message_id);

    if relay_check {
        builder.validate_messages();
    }

    builder.build().unwrap()
}

impl Behaviour {
    pub fn new_with_metrics(
        config: &Config,
        keypair: &Keypair,
        registry: &mut Registry,
    ) -> Result<Self> {
        // HK genesis-gate: advertise our genesis digest in identify's `agent_version`.
        // `protocol_version` is left untouched (compatibility key is unchanged, so a
        // rolling upgrade never partitions the running network); peers read the tag and
        // refuse us if they are on a different genesis, and we refuse them (see the
        // identify handler in lib.rs).
        let identify = identify::Behaviour::new(
            identify::Config::new(
                config.protocol_names.consensus.clone(),
                keypair.public(),
            )
            .with_agent_version(crate::hk_agent_version()),
        );

        let ping = ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(5)));

        let enable_gossipsub = config.pubsub_protocol.is_gossipsub() && config.enable_consensus;
        let gossipsub = enable_gossipsub.then(|| {
            // HK: with the check before relay on (`hk_set_relay_check`, the default) the
            // gossip crate relays a message only after the swarm loop accepted it; the loop
            // reads the same switch and gives every message one verdict (see
            // `handle_gossipsub_event` in lib.rs). With it off the gossip crate relays a
            // message when it arrives and asks for no verdict.
            let mut gossipsub: gossipsub::Behaviour = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Signed(keypair.clone()),
                gossipsub_config(
                    config.gossipsub,
                    config.pubsub_max_size,
                    crate::hk_relay_check(),
                ),
            )
            .unwrap()
            .with_metrics(
                registry.sub_registry_with_prefix("gossipsub"),
                Default::default(),
            );

            // HK: a peer exists for gossip only once the swarm loop has admitted it: it
            // identified on our genesis and was placed (see `hk_gate` in lib.rs). The
            // operator's switch `hk_set_gossip_gate(false)` leaves the gate off; every peer
            // is then served from its first connection.
            gossipsub.hk_require_admission(crate::hk_gossip_gate());

            gossipsub
        });

        let enable_broadcast = (config.pubsub_protocol.is_broadcast() && config.enable_consensus)
            || config.enable_sync;
        let broadcast = enable_broadcast.then(|| {
            broadcast::Behaviour::new_with_metrics(
                broadcast::Config {
                    // HK: while consensus runs over gossip the carrier carries the sync
                    // status only, and its frame bound is the small one.
                    max_buf_size: hk_limits::carrier_max_size(
                        config.pubsub_protocol.is_gossipsub(),
                        config.pubsub_max_size,
                    ),
                },
                registry.sub_registry_with_prefix("broadcast"),
            )
        });

        let sync = if config.enable_sync {
            Some(sync::Behaviour::new_with_metrics(
                // HK: a sync request names a range of heights; its bound is the small one.
                sync::Config::default()
                    .with_max_response_size(config.rpc_max_size)
                    .with_max_request_size(hk_limits::SYNC_REQUEST_MAX_SIZE),
                config.protocol_names.sync.clone(),
                registry.sub_registry_with_prefix("sync"),
            )?)
        } else {
            None
        };

        let discovery = if config.discovery.enabled {
            Some(discovery::Behaviour::new(
                keypair,
                config.discovery,
                config.protocol_names.discovery_kad.clone(),
                config.protocol_names.discovery_regres.clone(),
            )?)
        } else {
            None
        };

        // HK: the limiter takes the numbers in effect and the configured persistent
        // addresses. It follows every inbound connection and refuses none until the swarm
        // loop switches refusing on (`HkLimits::set_enforcing`).
        let hk_limits = HkLimits::new(hk_limits::hk_p2p_limits(), &config.persistent_peers);

        Ok(Self {
            hk_limits,
            identify,
            ping,
            sync: Toggle::from(sync),
            gossipsub: Toggle::from(gossipsub),
            broadcast: Toggle::from(broadcast),
            discovery: Toggle::from(discovery),
        })
    }
}

#[cfg(test)]
mod hk_tests {
    use super::*;

    #[test]
    fn the_gossip_config_waits_for_a_verdict_only_while_the_check_before_relay_is_on() {
        let size = 4 * 1024 * 1024;
        let off = gossipsub_config(GossipSubConfig::default(), size, false);
        let on = gossipsub_config(GossipSubConfig::default(), size, true);

        // Off: a message is relayed when it arrives. On: only after its verdict.
        assert!(!off.validate_messages());
        assert!(on.validate_messages());

        // Everything else is the same config with the check on and off.
        let defaults = GossipSubConfig::default();
        for config in [&off, &on] {
            assert_eq!(config.max_transmit_size(), size);
            assert!(matches!(
                config.validation_mode(),
                gossipsub::ValidationMode::Strict
            ));
            assert_eq!(config.heartbeat_interval(), Duration::from_secs(1));
            assert_eq!(config.opportunistic_graft_ticks(), 3);
            assert_eq!(config.history_gossip(), 3);
            assert_eq!(config.history_length(), 5);
            assert_eq!(config.mesh_n(), defaults.mesh_n);
            assert_eq!(config.mesh_n_high(), defaults.mesh_n_high);
            assert_eq!(config.mesh_n_low(), defaults.mesh_n_low);
            assert_eq!(config.mesh_outbound_min(), defaults.mesh_outbound_min);
        }
    }
}
