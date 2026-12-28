use std::time::Duration;

use libp2p::{swarm::ConnectionId, Multiaddr, PeerId, Swarm};
use tracing::{debug, warn};

use crate::{
    controller::PeerData, dial::DialData, Discovery, DiscoveryClient, State, HK_CLOSE_GRACE,
};

/// What the close of a connection leaves to the caller that holds the swarm.
#[derive(Debug)]
pub(crate) struct HkClosed {
    /// The peer is an outbound peer: the outbound peers may need a repair.
    pub(crate) repair_outbound: bool,
    /// The connection was a dial of ours at a persistent address and the peer did not
    /// identify on it: the same dial is tried again after this delay.
    pub(crate) redial: Option<(DialData, Duration)>,
    /// Such a dial has no trial left: its address is free for the periodic timer.
    pub(crate) dial_given_up: bool,
}

impl<C> Discovery<C>
where
    C: DiscoveryClient,
{
    pub fn can_close(&mut self) -> bool {
        self.state == State::Idle && self.controller.close.can_perform()
    }

    pub(crate) fn should_close(&self, peer_id: PeerId, connection_id: ConnectionId) -> bool {
        // Only close ephemeral connections (i.e not inbound/outbound connections)
        // NOTE: a inbound or outbound connection can still be closed if it is not
        // part of the active connections to the peer. This is possible due to the
        // limit of the number of connections per peer.
        // A connected peer that needs no place (dialled or listed) is treated like
        // an inbound peer.
        (!self.outbound_peers.contains_key(&peer_id)
            && !self.inbound_peers.contains(&peer_id)
            && !self.hk_exempt_peers.contains(&peer_id))
            || self
                .active_connections
                .get(&peer_id)
                .is_none_or(|connection_ids| !connection_ids.contains(&connection_id))
    }

    pub fn close_connection(
        &mut self,
        swarm: &mut Swarm<C>,
        peer_id: PeerId,
        connection_id: ConnectionId,
    ) {
        // The close of this connection is handed out: it waits no longer
        self.hk_close_queued.remove(&connection_id);

        if !self.should_close(peer_id, connection_id) {
            return;
        }

        debug!("Closing connection {connection_id} to peer {peer_id}");
        // Close the connection even if it is not active
        swarm.close_connection(connection_id);
    }

    /// Queues the close of a connection for after `delay`, once: while a close of the
    /// connection is queued and has not been handed out, no other is queued for it.
    /// Answers whether the close was queued by this call.
    pub(crate) fn hk_queue_close_once(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        delay: Duration,
    ) -> bool {
        if !self.hk_close_queued.insert(connection_id) {
            return false;
        }

        self.controller
            .close
            .add_to_queue((peer_id, connection_id), Some(delay));

        true
    }

    /// Takes the oldest kept connections of the peer out of its kept connections until
    /// at most `max` are left, and queues each of them to be closed after
    /// `HK_CLOSE_GRACE`. The standing of the peer stays as it is.
    pub(crate) fn hk_close_oldest_kept(&mut self, peer_id: PeerId, max: usize) {
        let Some(connection_ids) = self.active_connections.get_mut(&peer_id) else {
            return;
        };

        if connection_ids.len() <= max {
            return;
        }

        // The kept connections are in the order in which the peer identified on them
        let surplus = connection_ids.len() - max;
        let oldest: Vec<ConnectionId> = connection_ids.drain(..surplus).collect();
        let none_left = connection_ids.is_empty();

        if none_left {
            self.active_connections.remove(&peer_id);
        }

        for connection_id in oldest {
            debug!(
                peer = %peer_id, %connection_id,
                "Connection is kept no longer, closing it after {}s",
                HK_CLOSE_GRACE.as_secs()
            );

            self.hk_queue_close_once(peer_id, connection_id, HK_CLOSE_GRACE);
        }
    }

    /// Whether the address is one of the configured persistent addresses.
    pub(crate) fn hk_is_persistent_address(&self, address: &Multiaddr) -> bool {
        self.bootstrap_nodes
            .iter()
            .any(|(_, addrs)| addrs.contains(address))
    }

    pub fn handle_closed_connection(
        &mut self,
        swarm: &mut Swarm<C>,
        peer_id: PeerId,
        connection_id: ConnectionId,
    ) {
        let closed = self.hk_on_connection_closed(peer_id, connection_id);

        if closed.repair_outbound && self.is_enabled() {
            self.repair_outbound_peers(swarm);
        }

        if let Some((dial_data, delay)) = closed.redial {
            self.controller.dial.add_to_queue(dial_data, Some(delay));
        }

        if closed.dial_given_up {
            self.make_extension_step(swarm);
        }

        self.update_discovery_metrics();
    }

    /// The part of `handle_closed_connection` that needs no swarm.
    ///
    /// When the closed connection was the last one of its peer, identified or not,
    /// everything kept of the peer is released through `hk_peer_gone`.
    ///
    /// When the closed connection was a dial of ours at a persistent address and the
    /// peer did not identify on it, the dial is handled like a dial that did not
    /// connect: it is tried again after a growing delay, and after the last trial the
    /// address is free for the periodic timer. A trial that comes due while the peer
    /// is connected is dropped; the address is then dialled again after the last
    /// connection of that peer is gone.
    pub(crate) fn hk_on_connection_closed(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
    ) -> HkClosed {
        let mut was_last_connection = false;

        // A close that is still queued for this connection finds it closed
        self.hk_close_queued.remove(&connection_id);

        if let Some(connection_ids) = self.active_connections.get_mut(&peer_id) {
            if connection_ids.contains(&connection_id) {
                debug!("Removing active connection {connection_id} to peer {peer_id}");
                connection_ids.retain(|id| id != &connection_id);
                if connection_ids.is_empty() {
                    self.active_connections.remove(&peer_id);

                    was_last_connection = true;
                }
            } else {
                debug!("Non-established connection {connection_id} to peer {peer_id} closed");
            }
        }

        // In case the connection was closed before identifying the peer: the record
        // of our dial is taken out here and decided on below
        let closed_dial = self.controller.dial.remove_in_progress(&connection_id);

        let mut repair_outbound = false;

        if self.outbound_peers.contains_key(&peer_id) {
            debug!("Outbound connection {connection_id} to peer {peer_id} closed");

            if was_last_connection {
                debug!("Last connection to peer {peer_id} closed, removing from outbound peers");

                self.outbound_peers.remove(&peer_id);
            }

            repair_outbound = true;
        } else if self.inbound_peers.contains(&peer_id) {
            debug!("Inbound connection {connection_id} to peer {peer_id} closed");

            // With discovery disabled the place is held while any connection of the
            // peer remains, identified or not: `hk_peer_gone` gives it back
            if was_last_connection && self.is_enabled() {
                debug!("Last connection to peer {peer_id} closed, removing from inbound peers");

                self.inbound_peers.remove(&peer_id);
            }
        }

        // Every connection of the peer, identified or not
        let mut no_connection_left = !self.active_connections.contains_key(&peer_id);

        if let Some(connection_ids) = self.hk_connections.get_mut(&peer_id) {
            connection_ids.retain(|id| id != &connection_id);

            no_connection_left = no_connection_left && connection_ids.is_empty();
        }

        if no_connection_left {
            self.hk_peer_gone(peer_id);
        } else if was_last_connection {
            // Clean up discovered peers when all identified connections are closed
            self.cleanup_peer_on_disconnect(peer_id);
        }

        let mut redial = None;
        let mut dial_given_up = false;

        if let Some(dial_data) = closed_dial {
            if self.hk_persistent_index(&dial_data).is_some()
                && !self.active_connections.contains_key(&peer_id)
            {
                match self.hk_next_dial_trial(dial_data) {
                    Some(trial) => redial = Some(trial),
                    None => dial_given_up = true,
                }
            }
        }

        HkClosed {
            repair_outbound,
            redial,
            dial_given_up,
        }
    }

    /// Releases everything that is kept of a peer. To be called when no connection of
    /// the peer is left; `handle_closed_connection` calls it by itself when the last
    /// connection it knows of closes, and the owner of the swarm may call it again
    /// from its own "no connection left" hook (a second call changes nothing).
    ///
    /// Released, each keyed by the peer or by one of its connections: its identified
    /// connections (`active_connections`), all its connections (`hk_connections`), its
    /// identify information (`discovered_peers`), its entry among the outbound peers,
    /// its place of the pool (`inbound_peers`), its mark as a connected peer that needs
    /// no place (`hk_exempt_peers`), its peer id in the dial history, its peer id in
    /// the history of the peers requests and of the connect requests, and the peer id
    /// learned for a persistent address (`bootstrap_nodes`).
    ///
    /// Kept by intent: the dialled id per persistent address (`hk_dialled_ids`, one
    /// per configured address for the life of the process) and the listed ids.
    ///
    /// The dial history of the persistent addresses at which the peer answered is
    /// freed, so that the periodic timer dials them again. With discovery disabled the
    /// same holds for the addresses the peer reported about itself, except for a
    /// configured persistent address: only the peer that answered our dial there frees
    /// it, whatever another peer reports. With discovery enabled, a peer whose last
    /// connection is gone can be queued for a dial again when another peer names it,
    /// whether it had identified or not.
    pub fn hk_peer_gone(&mut self, peer_id: PeerId) {
        let mut held = self.hk_connections.remove(&peer_id).is_some();
        held |= self.active_connections.remove(&peer_id).is_some();
        held |= self.outbound_peers.remove(&peer_id).is_some();
        held |= self.inbound_peers.remove(&peer_id);
        held |= self.hk_exempt_peers.remove(&peer_id);
        held |= self
            .controller
            .dial
            .remove_done_on(&PeerData::PeerId(peer_id));
        held |= self.controller.peers_request.remove_done_on(&peer_id);
        held |= self.controller.connect_request.remove_done_on(&peer_id);

        let peer_info = self.discovered_peers.remove(&peer_id);
        held |= peer_info.is_some();

        // The persistent addresses at which this peer answered
        let mut addrs: Vec<Multiaddr> = Vec::new();

        for (index, bootstrap_node) in self.bootstrap_nodes.iter_mut().enumerate() {
            let learned_here = bootstrap_node.0 == Some(peer_id);

            if learned_here {
                // Reset to None so it can be re-identified: a node may come back
                // at the same address with another peer id
                bootstrap_node.0 = None;
                held = true;
            }

            let dialled_here = self
                .hk_dialled_ids
                .get(index)
                .is_some_and(|dialled_id| *dialled_id == Some(peer_id));

            if learned_here || dialled_here {
                addrs.extend(bootstrap_node.1.iter().cloned());
            }
        }

        if !held {
            // Nothing was kept of the peer: the dial history of its addresses stays
            // as it is (a trial of a dial may be waiting for one of them)
            return;
        }

        // Handle non-bootstrap peers when discovery is disabled. What a peer says about
        // its own addresses frees no persistent address: only the peer that answered
        // our dial there does (above)
        if !self.is_enabled() {
            if let Some(info) = peer_info {
                addrs.extend(
                    info.listen_addrs
                        .into_iter()
                        .filter(|addr| !self.hk_is_persistent_address(addr)),
                );
            }
        }

        for addr in addrs {
            // A dial of the address that is under way frees the address itself when
            // it ends
            let dial_under_way = self
                .controller
                .dial
                .get_in_progress_iter()
                .any(|(_, dial_data)| dial_data.listen_addrs().contains(&addr));

            if !dial_under_way {
                self.controller
                    .dial
                    .remove_done_on(&PeerData::Multiaddr(addr));
            }
        }
    }

    /// Clean up peer state and dial history when the last identified connection to a
    /// peer is closed while another connection of the peer remains (when none remains,
    /// `hk_peer_gone` does all of it)
    fn cleanup_peer_on_disconnect(&mut self, peer_id: PeerId) {
        let peer_info = self.discovered_peers.remove(&peer_id);

        // Find and reset the bootstrap node peer_id to allow re-identification
        // This handles the case where a bootstrap node restarts with a different peer_id
        for bootstrap_node in self.bootstrap_nodes.iter_mut() {
            if bootstrap_node.0 == Some(peer_id) {
                warn!(
                    "Resetting bootstrap node peer_id {} to allow re-identification",
                    peer_id
                );
                bootstrap_node.0 = None; // Reset to None so it can be re-identified
                self.controller
                    .dial_clear_done_for_peer(peer_id, &bootstrap_node.1);
                return;
            }
        }

        // Handle non-bootstrap peers when discovery is disabled. What a peer says about
        // its own addresses frees no persistent address
        if !self.is_enabled() {
            let addrs: Vec<Multiaddr> = peer_info
                .map(|info| info.listen_addrs)
                .unwrap_or_default()
                .into_iter()
                .filter(|addr| !self.hk_is_persistent_address(addr))
                .collect();
            self.controller.dial_clear_done_for_peer(peer_id, &addrs);
        }
    }
}
