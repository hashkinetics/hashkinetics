use std::time::{Duration, Instant};

use libp2p::{
    core::ConnectedPoint,
    swarm::{ConnectionId, DialError},
    PeerId, Swarm,
};
use tracing::{debug, error, info, warn};

use crate::{
    controller::PeerData, dial::DialData, Discovery, DiscoveryClient, HK_CLOSE_GRACE,
    HK_DIAL_GIVEN_UP_LINE_EVERY, HK_POOL_CONNECTIONS_PER_PEER, HK_WRONG_PEER_ID_LINE_EVERY,
    HK_WRONG_PEER_ID_RETRY,
};

impl<C> Discovery<C>
where
    C: DiscoveryClient,
{
    pub fn can_dial(&self) -> bool {
        self.controller.dial.can_perform()
    }

    fn should_dial(
        &self,
        swarm: &Swarm<C>,
        dial_data: &DialData,
        check_already_dialed: bool,
    ) -> bool {
        dial_data.peer_id().as_ref().is_none_or(|id| {
            // Is not itself (peer id)
            id != swarm.local_peer_id()
            // Is not already connected
            && !swarm.is_connected(id)
            // Has no connection that was established and has not been closed yet
            && !self.hk_connections.contains_key(id)
        })
            // Has not already dialed, or has dialed but retries are allowed
            && (!check_already_dialed || !self.controller.dial_is_done_on(dial_data) || dial_data.retry.count() != 0)
            // Is not itself (listen addresses)
            && !swarm.listeners().any(|addr| dial_data.listen_addrs().contains(addr))
    }

    pub fn dial_peer(&mut self, swarm: &mut Swarm<C>, dial_data: DialData) {
        // Not checking if the peer was already dialed because it is done when
        // adding to the dial queue
        if !self.should_dial(swarm, &dial_data, false) {
            return;
        }

        let Some(dial_opts) = dial_data.build_dial_opts() else {
            warn!(
                "No addresses to dial for peer {:?}, skipping dial attempt",
                dial_data.peer_id()
            );
            return;
        };
        let connection_id = dial_opts.connection_id();

        self.controller.dial_register_done_on(&dial_data);

        self.controller
            .dial
            .register_in_progress(connection_id, dial_data.clone());

        // Do not count retries as new interactions
        if dial_data.retry.count() == 0 {
            self.metrics.increment_total_dials();
        }

        debug!(
            %connection_id,
            "Dialing peer {:?} at {:?}, retry #{}",
            dial_data.peer_id(),
            dial_data.listen_addrs(),
            dial_data.retry.count()
        );

        if let Err(e) = swarm.dial(dial_opts) {
            error!(
                %connection_id,
                "Error dialing peer {:?} at {:?}: {}",
                dial_data.peer_id(),
                dial_data.listen_addrs(),
                e
            );

            self.handle_failed_connection(swarm, connection_id, e);
        }
    }

    pub fn handle_connection(
        &mut self,
        swarm: &mut Swarm<C>,
        peer_id: PeerId,
        connection_id: ConnectionId,
        endpoint: ConnectedPoint,
    ) {
        let we_dialled = matches!(endpoint, ConnectedPoint::Dialer { .. });

        match endpoint {
            ConnectedPoint::Dialer { .. } => {
                debug!(peer = %peer_id, %connection_id, "Connected to peer");
            }
            ConnectedPoint::Listener { .. } => {
                debug!(peer = %peer_id, %connection_id, "Accepted incoming connection from peer");
            }
        }

        // Before anything else: the connection is counted for its peer, and the id
        // that answers a dial of ours at a persistent address is remembered
        self.hk_note_connection(peer_id, connection_id, we_dialled);

        // Needed in case the peer was dialed without knowing the peer id
        self.controller
            .dial
            .register_done_on(PeerData::PeerId(peer_id));

        // This check is necessary to handle the case where two
        // nodes dial each other at the same time, which can lead
        // to a connection established (dialer) event for one node
        // after the connection established (listener) event on the
        // same node. Hence it is possible that the peer was already
        // added to the active connections.
        if self.active_connections.contains_key(&peer_id) {
            self.controller.dial.remove_in_progress(&connection_id);
            // Trigger potential extension step
            self.make_extension_step(swarm);
            return;
        }

        // Needed in case the peer was dialed without knowing the peer id
        self.controller
            .dial_add_peer_id_to_dial_data(connection_id, peer_id);
    }

    /// Records an established connection. Every connection of a peer is kept, identified
    /// or not, until it closes. When the connection is a dial of ours at a configured
    /// persistent address, the peer id that was authenticated on it is remembered for
    /// that address for the life of the process (the peer is DIALLED), also when another
    /// connection of the peer identified first. The peer id that was remembered for the
    /// address before is dialled there no more (`hk_lost_dialled_class`).
    fn hk_note_connection(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        we_dialled: bool,
    ) {
        let connection_ids = self.hk_connections.entry(peer_id).or_default();
        if !connection_ids.contains(&connection_id) {
            connection_ids.push(connection_id);
        }

        if !we_dialled {
            return;
        }

        let Some(index) = self
            .controller
            .dial
            .get_in_progress(&connection_id)
            .and_then(|dial_data| self.hk_persistent_index(dial_data))
        else {
            return;
        };

        // The peer id that was remembered for the address until now, when it is another
        let mut former_id = None;

        if let Some(dialled_id) = self.hk_dialled_ids.get_mut(index) {
            if *dialled_id != Some(peer_id) {
                info!(
                    peer = %peer_id, %connection_id,
                    "Peer answered our dial at a persistent address, its id is remembered for that address"
                );

                former_id = dialled_id.replace(peer_id);
            }
        }

        if let Some(bootstrap_node) = self.bootstrap_nodes.get_mut(index) {
            bootstrap_node.0 = Some(peer_id);
        }

        // A dialled peer needs no place of the pool: it gives back the one it holds
        if !self.is_enabled() && self.inbound_peers.remove(&peer_id) {
            self.hk_exempt_peers.insert(peer_id);
        }

        // After that, so that a place that was given back just now is free for it
        if let Some(former_id) = former_id {
            self.hk_lost_dialled_class(former_id);
        }
    }

    /// A peer id is remembered for a persistent address no more. Unless the peer is
    /// listed or still dialled at another address, it leaves the connected peers that
    /// need no place.
    ///
    /// With discovery disabled it stands as a public peer from then on. When a place of
    /// the pool is free it takes the place and keeps the newest
    /// `HK_POOL_CONNECTIONS_PER_PEER` of its kept connections. When no place is free it
    /// has no standing: none of its connections is kept, and all of them are closed
    /// after `HK_CLOSE_GRACE`.
    fn hk_lost_dialled_class(&mut self, peer_id: PeerId) {
        if self.hk_is_exempt(&peer_id) || !self.hk_exempt_peers.remove(&peer_id) {
            return;
        }

        if self.is_enabled() {
            return;
        }

        if self.inbound_peers.len() < self.config.num_inbound_peers {
            debug!(
                peer = %peer_id,
                "Peer is dialled no more, it takes a place for public peers"
            );

            self.inbound_peers.insert(peer_id);

            let max_connections = self
                .config
                .max_connections_per_peer
                .min(HK_POOL_CONNECTIONS_PER_PEER);

            self.hk_close_oldest_kept(peer_id, max_connections);
        } else {
            debug!(
                peer = %peer_id,
                "Peer is dialled no more and all places for public peers are taken, closing its connections after {}s",
                HK_CLOSE_GRACE.as_secs()
            );

            self.active_connections.remove(&peer_id);
            self.discovered_peers.remove(&peer_id);

            let connection_ids = self
                .hk_connections
                .get(&peer_id)
                .cloned()
                .unwrap_or_default();

            for connection_id in connection_ids {
                self.hk_queue_close_once(peer_id, connection_id, HK_CLOSE_GRACE);
            }
        }

        self.update_discovery_metrics();
    }

    /// The position, among the configured persistent peers, of the one this dial goes to.
    pub(crate) fn hk_persistent_index(&self, dial_data: &DialData) -> Option<usize> {
        let dial_addrs = dial_data.listen_addrs();

        self.bootstrap_nodes.iter().position(|(_, addrs)| {
            dial_addrs
                .iter()
                .any(|dial_addr| addrs.contains(dial_addr))
        })
    }

    pub fn handle_failed_connection(
        &mut self,
        swarm: &mut Swarm<C>,
        connection_id: ConnectionId,
        error: DialError,
    ) {
        self.hk_handle_failed_connection_at(swarm, connection_id, error, Instant::now());
    }

    /// `handle_failed_connection` with the present time passed in.
    pub(crate) fn hk_handle_failed_connection_at(
        &mut self,
        swarm: &mut Swarm<C>,
        connection_id: ConnectionId,
        error: DialError,
        now: Instant,
    ) {
        if let Some(dial_data) = self.controller.dial.remove_in_progress(&connection_id) {
            // With discovery disabled nothing reads the peer id entries of the dial
            // history, and none is kept for a peer that has no connection
            if !self.is_enabled() {
                if let Some(peer_id) = dial_data.peer_id() {
                    if !self.hk_connections.contains_key(&peer_id) {
                        self.controller
                            .dial
                            .remove_done_on(&PeerData::PeerId(peer_id));
                    }
                }
            }

            // Skip retrying for errors that will occur again
            if matches!(
                error,
                DialError::LocalPeerId { .. }
                    | DialError::NoAddresses
                    | DialError::WrongPeerId { .. }
            ) {
                // Another peer than the expected one may leave a persistent address
                // again: the timer dials the address once more after a wait
                if matches!(error, DialError::WrongPeerId { .. }) {
                    self.hk_wait_after_wrong_peer_id(&dial_data, now);
                }

                self.make_extension_step(swarm);
                return;
            }

            match self.hk_next_dial_trial_at(dial_data, now) {
                Some((dial_data, next_delay)) => {
                    self.controller
                        .dial
                        .add_to_queue(dial_data, Some(next_delay));
                }
                None => {
                    self.make_extension_step(swarm);
                }
            }
        }
    }

    /// What follows a dial that did not lead to an identified connection: the same dial
    /// once more after a growing delay, or `None` when no trial is left. In the second
    /// case the address of a persistent peer is free for the periodic timer again.
    pub(crate) fn hk_next_dial_trial(
        &mut self,
        dial_data: DialData,
    ) -> Option<(DialData, Duration)> {
        self.hk_next_dial_trial_at(dial_data, Instant::now())
    }

    /// `hk_next_dial_trial` with the present time passed in. The line that says a dial
    /// has no trial left is written at most once per `HK_DIAL_GIVEN_UP_LINE_EVERY` for
    /// each persistent address (`hk_given_up_line_due`).
    pub(crate) fn hk_next_dial_trial_at(
        &mut self,
        mut dial_data: DialData,
        now: Instant,
    ) -> Option<(DialData, Duration)> {
        if dial_data.retry.count() < self.config.dial_max_retries {
            // Retry dialing after a delay
            dial_data.retry.inc_count();

            let next_delay = dial_data.retry.next_delay();

            // The addresses stay marked as dialled while the trial waits, so that the
            // periodic timer does not start a second sequence of trials beside this one
            for addr in dial_data.listen_addrs() {
                self.controller
                    .dial
                    .register_done_on(PeerData::Multiaddr(addr));
            }

            return Some((dial_data, next_delay));
        }

        // No more trials left
        let persistent_index = self.hk_persistent_index(&dial_data);

        if let Some(held_back) = self.hk_given_up_line_due(persistent_index, now) {
            error!(
                held_back,
                "Failed to dial peer {:?} at {:?} after {} trials",
                dial_data.peer_id(),
                dial_data.listen_addrs(),
                dial_data.retry.count()
            );
        }

        self.metrics.increment_total_failed_dials();

        // For bootstrap nodes, clear the done_on flag so they can be retried
        // by the periodic timer. We check and clear by address since bootstrap
        // nodes may not have peer_id
        if persistent_index.is_some() {
            // Clear done_on by address
            for addr in dial_data.listen_addrs() {
                self.controller
                    .dial
                    .remove_done_on(&PeerData::Multiaddr(addr));
            }
            debug!(
                "Cleared dial history for bootstrap node addrs={:?} - will be retried by timer",
                dial_data.listen_addrs()
            );
        }

        None
    }

    /// Whether the line that says a dial has no trial left is written at `now`. The line
    /// is written at its first cause and then at most once per
    /// `HK_DIAL_GIVEN_UP_LINE_EVERY`: for each configured persistent address by itself
    /// (`persistent_index`), and for the dials of all other addresses together (`None`).
    /// Answers the number of times the line was held back since it was last written, or
    /// `None` when it is held back now.
    pub(crate) fn hk_given_up_line_due(
        &mut self,
        persistent_index: Option<usize>,
        now: Instant,
    ) -> Option<u64> {
        let others = self.hk_given_up_line.len().checked_sub(1)?;
        let slot = persistent_index.map_or(others, |index| index.min(others));
        let (last, held_back) = self.hk_given_up_line.get_mut(slot)?;

        let due = (*last)
            .is_none_or(|last| now.saturating_duration_since(last) >= HK_DIAL_GIVEN_UP_LINE_EVERY);

        if due {
            let held_back_since = *held_back;

            *last = Some(now);
            *held_back = 0;

            Some(held_back_since)
        } else {
            *held_back = held_back.saturating_add(1);

            None
        }
    }

    /// Another peer than the expected one answered a dial at a persistent address: the
    /// periodic timer dials the address again once `HK_WRONG_PEER_ID_RETRY` is over, and
    /// not before. The peer that answered is not remembered for the address.
    fn hk_wait_after_wrong_peer_id(&mut self, dial_data: &DialData, now: Instant) {
        let Some(index) = self.hk_persistent_index(dial_data) else {
            return;
        };

        if let Some(not_before) = self.hk_wrong_id_retry.get_mut(index) {
            *not_before = Some(now + HK_WRONG_PEER_ID_RETRY);
        }

        // An id that was learned at this address and does not answer there any more is
        // not expected again: the next dial takes the address as it is configured
        if let Some(bootstrap_node) = self.bootstrap_nodes.get_mut(index) {
            if bootstrap_node.0.is_some() && bootstrap_node.0 == dial_data.peer_id() {
                bootstrap_node.0 = None;
            }
        }

        let line_is_due = self
            .hk_wrong_id_line
            .get(index)
            .copied()
            .flatten()
            .is_none_or(|last| now.saturating_duration_since(last) >= HK_WRONG_PEER_ID_LINE_EVERY);

        if line_is_due {
            if let Some(last) = self.hk_wrong_id_line.get_mut(index) {
                *last = Some(now);
            }

            error!(
                "The node at {:?} is not the expected peer: check the address or the peer id \
                 configured for it. The address is dialled again every {}s",
                dial_data.listen_addrs(),
                HK_WRONG_PEER_ID_RETRY.as_secs()
            );
        }
    }

    pub(crate) fn add_to_dial_queue(&mut self, swarm: &Swarm<C>, dial_data: DialData) {
        if self.should_dial(swarm, &dial_data, true) {
            // Already register as dialed address to avoid flooding the dial queue
            // with the same dial attempts.
            self.controller.dial_register_done_on(&dial_data);

            self.controller.dial.add_to_queue(dial_data, None);
        }
    }

    pub fn dial_bootstrap_nodes(&mut self, swarm: &Swarm<C>) {
        self.hk_dial_bootstrap_nodes_at(swarm, Instant::now());
    }

    /// `dial_bootstrap_nodes` with the present time passed in.
    pub(crate) fn hk_dial_bootstrap_nodes_at(&mut self, swarm: &Swarm<C>, now: Instant) {
        let bootstrap_nodes = self.bootstrap_nodes.clone();

        for (index, (peer_id, listen_addrs)) in bootstrap_nodes.iter().enumerate() {
            // After another peer than the expected one answered at this address, the
            // address is dialled again once the wait is over, and not before
            if let Some(not_before) = self.hk_wrong_id_retry.get(index).copied().flatten() {
                if now < not_before {
                    continue;
                }

                if let Some(waiting) = self.hk_wrong_id_retry.get_mut(index) {
                    *waiting = None;
                }

                for addr in listen_addrs {
                    self.controller
                        .dial
                        .remove_done_on(&PeerData::Multiaddr(addr.clone()));
                }
            }

            // For bootstrap nodes, check if already attempted (done_on flag)
            // This prevents overlapping Fibonacci retry sequences since done_on is only cleared
            // after all retries are exhausted
            // The Fibonacci retry sequence is started when a connection fails, see handle_failed_connection()
            // We check by address since bootstrap nodes may not have peer_id
            let already_attempted = listen_addrs.iter().any(|addr| {
                self.controller
                    .dial
                    .is_done_on(&crate::controller::PeerData::Multiaddr(addr.clone()))
            });

            if already_attempted {
                continue;
            }

            let dial_data = DialData::new(*peer_id, listen_addrs.clone());

            // For bootstrap nodes, always attempt to dial even if previously failed
            // This ensures persistent peers are retried indefinitely
            if self.should_dial(swarm, &dial_data, false) {
                debug!(
                    "Adding bootstrap node to dial queue: peer_id={:?}, queue_len_before={}, in_progress_len={}",
                    dial_data.peer_id(),
                    self.controller.dial.queue_len(),
                    self.controller.dial.is_idle().1
                );
                self.controller.dial_register_done_on(&dial_data);
                self.controller.dial.add_to_queue(dial_data, None);
            }
        }
    }
}
