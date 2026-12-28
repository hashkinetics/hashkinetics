use malachitebft_core_types::{Context, Height};
use malachitebft_peer::PeerId;
use std::cmp::max;
use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use crate::handle::excise_height;
use crate::handle::{
    hk_class_feed, hk_dialled_gap, hk_gap_since, hk_start_line_due, hk_strikes_after,
    hk_sync_plan, HkAsk, HkClassFeed, HkLogLimit, HkOutcome, HkPeerClass, HkPeerView, HkSyncPlan,
    HK_SET_ASIDE_TIME, HK_STATUS_INTERVAL_DEFAULT,
};
use crate::scoring::{ema, PeerScorer, Strategy};
use crate::{Config, OutboundRequestId, Status};

pub struct State<Ctx>
where
    Ctx: Context,
{
    rng: Box<dyn rand::RngCore + Send>,

    /// Configuration for the sync state and behaviour.
    pub config: Config,

    /// Consensus has started
    pub started: bool,

    /// Height of last decided value
    pub tip_height: Ctx::Height,

    /// Requests that are still inflight (i.e., we have not received a response yet).
    pub inflight_requests: BTreeMap<OutboundRequestId, (RangeInclusive<Ctx::Height>, PeerId)>,

    /// The requested heights that we have received and are waiting for consensus verification.
    /// Note that even though a peer requests a range of values as a whole, the consensus verifies each
    /// value on its own. As a result, the consensus informs the sync actor per value (e.g., see
    /// `InvalidValue` and `ValueProcessingError` messages).
    /// For example, we can have a scenario where a request `r` for [10..20] gets an invalid value
    /// for height 15. In such a scenario, `r` might still be waiting for consensus verification
    /// for heights [10..14] and [16..20].
    /// To tackle the above, we store a vec of ranges instead of a single range of heights.
    pub pending_consensus_requests:
        BTreeMap<OutboundRequestId, (Vec<RangeInclusive<Ctx::Height>>, PeerId)>,

    /// HK-R5: when each pending-consensus entry was handed to consensus. Entries that
    /// outlive the TTL in [`Self::expire_stale_pending`] are dropped so their heights
    /// free the request window again — otherwise a response whose consensus-side
    /// processing dies leaves ghost ranges that block
    /// `find_range_of_heights_to_request` forever (observed as a fully wedged sync).
    pub pending_since: BTreeMap<OutboundRequestId, std::time::Instant>,

    /// The set of peers we are connected to in order to get values, certificates and votes.
    pub peers: BTreeMap<PeerId, Status<Ctx>>,

    /// Peer scorer for scoring peers based on their performance.
    pub peer_scorer: PeerScorer,

    /// HK: a peer's class was given at least once. From then on the rules of
    /// `handle::hk_sync_plan` hold; before, every peer's status sets the target.
    hk_classes_known: bool,

    /// HK: the dialled and the listed peers. A peer that is not named is public.
    hk_classes: BTreeMap<PeerId, HkPeerClass>,

    /// HK: the classes are read from the feed of the process before every input.
    hk_follow_feed: bool,

    /// HK: the version of the feed that was read last.
    hk_feed_version: u64,

    /// HK: the number of persistent peers of the node's configuration, when it was handed in.
    hk_persistent_configured: Option<usize>,

    /// HK: the interval at which the node sends its status.
    hk_status_interval: Duration,

    /// HK: when this state was made.
    hk_made_at: Instant,

    /// HK: the line that counts the persistent peers was written.
    hk_start_line_written: bool,

    /// HK: the tip as the rules saw it last, and when it moved last.
    hk_tip_seen: Ctx::Height,
    hk_tip_moved_at: Instant,

    /// HK: since when no dialled peer can serve the next height (`handle::hk_dialled_gap`).
    hk_dialled_gap_since: Option<Instant>,

    /// HK: the failed requests in a row of the peers that are not dialled.
    hk_strikes: BTreeMap<PeerId, u32>,

    /// HK: the peers that are set aside, each with the instant it ends.
    hk_set_aside: BTreeMap<PeerId, Instant>,

    /// HK: the line that says a range went to a peer that is not dialled, and how often it
    /// was written.
    hk_fallback_line: HkLogLimit,
    hk_fallback_lines: u64,
}

impl<Ctx> State<Ctx>
where
    Ctx: Context,
{
    pub fn new(
        // Random number generator for selecting peers
        rng: Box<dyn rand::RngCore + Send>,
        // Sync configuration
        config: Config,
    ) -> Self {
        let peer_scorer = match config.scoring_strategy {
            Strategy::Ema => PeerScorer::new(ema::ExponentialMovingAverage::default()),
        };

        let now = Instant::now();

        Self {
            rng,
            config,
            started: false,
            tip_height: Ctx::Height::ZERO,
            inflight_requests: BTreeMap::new(),
            pending_consensus_requests: BTreeMap::new(),
            pending_since: BTreeMap::new(),
            peers: BTreeMap::new(),
            peer_scorer,
            hk_classes_known: false,
            hk_classes: BTreeMap::new(),
            hk_follow_feed: false,
            hk_feed_version: 0,
            hk_persistent_configured: None,
            hk_status_interval: HK_STATUS_INTERVAL_DEFAULT,
            hk_made_at: now,
            hk_start_line_written: false,
            hk_tip_seen: Ctx::Height::ZERO,
            hk_tip_moved_at: now,
            hk_dialled_gap_since: None,
            hk_strikes: BTreeMap::new(),
            hk_set_aside: BTreeMap::new(),
            hk_fallback_line: HkLogLimit::new(),
            hk_fallback_lines: 0,
        }
    }

    /// HK: whether a peer's class was given at least once. Until then this state chooses as
    /// it does with no classes: every peer's status sets the target.
    pub fn hk_classes_known(&self) -> bool {
        self.hk_classes_known
    }

    /// HK: the class of a peer. A peer that was not named dialled or listed is public.
    pub fn hk_class_of(&self, peer: &PeerId) -> HkPeerClass {
        self.hk_classes
            .get(peer)
            .copied()
            .unwrap_or(HkPeerClass::Public)
    }

    /// HK: gives the class of a peer. It holds for the next choice: no status of the peer is
    /// waited for. A peer that becomes dialled is in good standing at once. Answers whether
    /// the peer's class changed.
    pub fn hk_set_peer_class(&mut self, peer: PeerId, class: HkPeerClass) -> bool {
        self.hk_classes_known = true;

        let changed = self.hk_class_of(&peer) != class;
        match class {
            HkPeerClass::Public => {
                self.hk_classes.remove(&peer);
            }
            HkPeerClass::Dialled | HkPeerClass::Listed => {
                self.hk_classes.insert(peer, class);
            }
        }

        if class == HkPeerClass::Dialled {
            self.hk_strikes.remove(&peer);
            self.hk_set_aside.remove(&peer);
        }

        changed
    }

    /// HK: from now on the classes are read from the feed of the process
    /// (`handle::hk_set_peer_class`) before every input. The sync actor of a node calls it
    /// once; a state that does not call it is given its classes directly.
    pub fn hk_follow_class_feed(&mut self) {
        self.hk_follow_feed = true;
    }

    /// HK: reads the feed of the process when this state follows it. Answers whether the
    /// classes were replaced.
    pub fn hk_take_followed_classes(&mut self) -> bool {
        if self.hk_follow_feed {
            self.hk_take_classes(hk_class_feed())
        } else {
            false
        }
    }

    /// HK: replaces the classes by those of `feed` when the feed changed since it was read
    /// last and a class was given to it. Answers whether the classes were replaced.
    pub fn hk_take_classes(&mut self, feed: &HkClassFeed) -> bool {
        if feed.version() == self.hk_feed_version {
            return false;
        }

        let snapshot = feed.snapshot();
        self.hk_feed_version = snapshot.version;

        if let Some(configured) = snapshot.persistent_configured {
            self.hk_persistent_configured = Some(configured);
        }

        if !snapshot.class_given {
            return false;
        }

        self.hk_classes_known = true;
        self.hk_classes = snapshot.classes;

        // A dialled peer is never set aside.
        let classes = &self.hk_classes;
        self.hk_strikes
            .retain(|peer, _| classes.get(peer) != Some(&HkPeerClass::Dialled));
        self.hk_set_aside
            .retain(|peer, _| classes.get(peer) != Some(&HkPeerClass::Dialled));

        true
    }

    /// HK: hands in the interval at which the node sends its status: the time the rules wait
    /// before peers that are not dialled are asked.
    pub fn hk_set_status_interval(&mut self, interval: Duration) {
        self.hk_status_interval = interval;
    }

    pub fn hk_status_interval(&self) -> Duration {
        self.hk_status_interval
    }

    /// HK: hands in the number of persistent peers of the node's configuration.
    pub fn hk_set_persistent_configured(&mut self, configured: usize) {
        self.hk_persistent_configured = Some(configured);
    }

    /// HK: when this state was made.
    pub fn hk_made_at(&self) -> Instant {
        self.hk_made_at
    }

    /// HK: notes at `now` that the tip moved, when it differs from the tip seen last.
    pub fn hk_note_tip(&mut self, now: Instant) {
        if self.tip_height != self.hk_tip_seen {
            self.hk_tip_seen = self.tip_height;
            self.hk_tip_moved_at = now;
        }
    }

    /// HK: when the tip moved last (the instant this state was made, if it never moved).
    pub fn hk_tip_moved_at(&self) -> Instant {
        self.hk_tip_moved_at
    }

    /// HK: what the rules read of the statuses held now.
    pub fn hk_peer_views(&self, now: Instant) -> Vec<HkPeerView> {
        self.peers
            .iter()
            .map(|(peer, status)| HkPeerView {
                class: self.hk_class_of(peer),
                tip: status.tip_height.as_u64(),
                history_min: status.history_min_height.as_u64(),
                set_aside: self.hk_is_set_aside(peer, now),
            })
            .collect()
    }

    /// HK: the target of a round of requests at `now` and the peers that may be asked
    /// (`handle::hk_sync_plan` over the statuses held now).
    pub fn hk_plan(&mut self, now: Instant) -> HkSyncPlan {
        self.hk_note_tip(now);

        let views = self.hk_peer_views(now);
        let our_tip = self.tip_height.as_u64();

        if self.hk_classes_known {
            self.hk_dialled_gap_since = hk_gap_since(
                self.hk_dialled_gap_since,
                hk_dialled_gap(&views, our_tip),
                now,
            );
        }

        hk_sync_plan(
            self.hk_classes_known,
            our_tip,
            &views,
            now,
            self.hk_tip_moved_at,
            self.hk_dialled_gap_since,
            self.hk_status_interval,
        )
    }

    /// HK: a peer for `range` among those `ask` allows, with the range it can provide.
    ///
    /// - [`HkAsk::Anyone`]: any peer that covers the range ([`Self::random_peer_with`]).
    /// - [`HkAsk::Dialled`]: a dialled peer that covers it, or nobody.
    /// - [`HkAsk::DialledThenOthers`]: a dialled peer that covers it; if there is none, a
    ///   peer that is not dialled and in good standing; if there is none, one that is set
    ///   aside.
    pub fn hk_peer_for(
        &mut self,
        range: &RangeInclusive<Ctx::Height>,
        ask: HkAsk,
        now: Instant,
    ) -> Option<(PeerId, RangeInclusive<Ctx::Height>)> {
        if ask == HkAsk::Anyone {
            return self.random_peer_with(range);
        }

        let mut dialled: BTreeMap<PeerId, Status<Ctx>> = BTreeMap::new();
        let mut in_good_standing: BTreeMap<PeerId, Status<Ctx>> = BTreeMap::new();
        let mut set_aside: BTreeMap<PeerId, Status<Ctx>> = BTreeMap::new();

        for (peer, status) in self.peers.iter() {
            if self.hk_class_of(peer) == HkPeerClass::Dialled {
                dialled.insert(*peer, status.clone());
            } else if self.hk_is_set_aside(peer, now) {
                set_aside.insert(*peer, status.clone());
            } else {
                in_good_standing.insert(*peer, status.clone());
            }
        }

        if let Some(found) = self.hk_peer_among(&dialled, range) {
            return Some(found);
        }

        if ask == HkAsk::Dialled {
            return None;
        }

        if let Some(found) = self.hk_peer_among(&in_good_standing, range) {
            return Some(found);
        }

        self.hk_peer_among(&set_aside, range)
    }

    /// HK: a peer of `peers` that covers `range` or a prefix of it, chosen by score.
    fn hk_peer_among(
        &mut self,
        peers: &BTreeMap<PeerId, Status<Ctx>>,
        range: &RangeInclusive<Ctx::Height>,
    ) -> Option<(PeerId, RangeInclusive<Ctx::Height>)> {
        let peers_range = Self::filter_peers_by_range(peers, range, None);
        let peer_ids = peers_range.keys().cloned().collect::<Vec<_>>();

        let peer_id = self.peer_scorer.select_peer(&peer_ids, &mut self.rng)?;
        peers_range
            .get(&peer_id)
            .map(|range| (peer_id, range.clone()))
    }

    /// HK: whether `peer` is set aside at `now`.
    pub fn hk_is_set_aside(&self, peer: &PeerId, now: Instant) -> bool {
        self.hk_set_aside.get(peer).is_some_and(|until| now < *until)
    }

    /// HK: one outcome of a request to `peer`, for its standing. Answers whether the peer
    /// is set aside by it. Nothing is kept while no class is known, and nothing for a
    /// dialled peer: a dialled peer is never set aside.
    pub fn hk_note_result(&mut self, peer: PeerId, outcome: HkOutcome, now: Instant) -> bool {
        if !self.hk_classes_known || self.hk_class_of(&peer) == HkPeerClass::Dialled {
            return false;
        }

        let strikes = self.hk_strikes.get(&peer).copied().unwrap_or(0);
        let (strikes, set_aside) = hk_strikes_after(strikes, outcome);

        if strikes == 0 {
            self.hk_strikes.remove(&peer);
        } else {
            self.hk_strikes.insert(peer, strikes);
        }

        if outcome == HkOutcome::Answered {
            self.hk_set_aside.remove(&peer);
        }

        if set_aside {
            self.hk_set_aside.insert(peer, now + HK_SET_ASIDE_TIME);
        }

        set_aside
    }

    /// HK: nothing is kept of a peer without a connection.
    pub fn hk_peer_disconnected(&mut self, peer: &PeerId) {
        self.hk_strikes.remove(peer);
        self.hk_set_aside.remove(peer);
    }

    /// HK: lets go of what is kept for peers without a status and of the times that ended.
    pub fn hk_forget_expired(&mut self, now: Instant) {
        let peers = &self.peers;
        self.hk_strikes.retain(|peer, _| peers.contains_key(peer));
        self.hk_set_aside
            .retain(|peer, until| now < *until && peers.contains_key(peer));
    }

    /// HK: once, when the number of persistent peers was handed in and the node runs for
    /// `handle::HK_START_LINE_AFTER`: that number, and how many dialled peers have a status.
    pub fn hk_start_line(&mut self, now: Instant) -> Option<(usize, usize)> {
        let since_start = now.saturating_duration_since(self.hk_made_at);
        if !hk_start_line_due(
            self.hk_persistent_configured,
            self.hk_start_line_written,
            since_start,
        ) {
            return None;
        }

        let configured = self.hk_persistent_configured?;
        self.hk_start_line_written = true;

        let connected = self
            .peers
            .keys()
            .filter(|peer| self.hk_class_of(peer) == HkPeerClass::Dialled)
            .count();

        Some((configured, connected))
    }

    /// HK: whether the line that says a range went to a peer that is not dialled is written
    /// at `now`, with the number of times it was held back (`handle::HkLogLimit`).
    pub fn hk_admit_fallback_line(&mut self, now: Instant) -> Option<u64> {
        let held_back = self.hk_fallback_line.admit_at(now)?;
        self.hk_fallback_lines = self.hk_fallback_lines.saturating_add(1);
        Some(held_back)
    }

    /// HK: how often that line was written.
    pub fn hk_fallback_lines(&self) -> u64 {
        self.hk_fallback_lines
    }

    /// HK-R5: drop pending-consensus entries older than `ttl` (ghost ranges from
    /// responses whose processing never completed), freeing the sync window.
    /// Returns how many requests were expired. Timestamps whose request is already
    /// gone (pruned/removed elsewhere) are discarded lazily here.
    pub fn expire_stale_pending(&mut self, ttl: std::time::Duration) -> usize {
        let now = std::time::Instant::now();
        let stale: Vec<OutboundRequestId> = self
            .pending_since
            .iter()
            .filter(|(_, t)| now.duration_since(**t) > ttl)
            .map(|(id, _)| id.clone())
            .collect();
        let mut expired = 0;
        for id in &stale {
            self.pending_since.remove(id);
            if self.pending_consensus_requests.remove(id).is_some() {
                expired += 1;
            }
        }
        let live = &self.pending_consensus_requests;
        self.pending_since.retain(|id, _| live.contains_key(id));
        expired
    }

    /// The maximum number of parallel requests that can be made to peers.
    /// If the configuration is set to 0, it defaults to 1.
    pub fn max_parallel_requests(&self) -> u64 {
        max(1, self.config.parallel_requests)
    }

    pub fn update_status(&mut self, status: Status<Ctx>) {
        self.peers.insert(status.peer_id, status);
    }

    /// Filter peers to only include those that can provide the given range of values, or at least a prefix of the range.
    ///
    /// If there is no peer with all requested values, select a peer that has a tip at or above the start of the range.
    /// Prefer peers that support batching (v2 sync protocol).
    /// Return the peer ID and the range of heights that the peer can provide.
    pub fn filter_peers_by_range(
        peers: &BTreeMap<PeerId, Status<Ctx>>,
        range: &RangeInclusive<Ctx::Height>,
        except: Option<PeerId>,
    ) -> HashMap<PeerId, RangeInclusive<Ctx::Height>> {
        // Peers that can provide the whole range of values.
        let peers_with_whole_range = peers
            .iter()
            .filter(|(peer, status)| {
                status.history_min_height <= *range.start()
                    && *range.start() <= *range.end()
                    && *range.end() <= status.tip_height
                    && except.is_none_or(|p| p != **peer)
            })
            .map(|(peer, _)| (*peer, range.clone()))
            .collect::<HashMap<_, _>>();

        // Prefer peers that have the whole range of values in their history.
        if !peers_with_whole_range.is_empty() {
            peers_with_whole_range
        } else {
            // Otherwise, just get the peers that can provide a prefix of the range.
            peers
                .iter()
                .filter(|(peer, status)| {
                    status.history_min_height <= *range.start()
                        && except.is_none_or(|p| p != **peer)
                })
                .map(|(peer, status)| (*peer, *range.start()..=status.tip_height))
                .filter(|(_, range)| !range.is_empty())
                .collect::<HashMap<_, _>>()
        }
    }

    /// Select at random a peer that can provide the given range of values, while excluding the given peer if provided.
    pub fn random_peer_with_except(
        &mut self,
        range: &RangeInclusive<Ctx::Height>,
        except: Option<PeerId>,
    ) -> Option<(PeerId, RangeInclusive<Ctx::Height>)> {
        // Filtered peers together with the range of heights they can provide.
        let peers_range = Self::filter_peers_by_range(&self.peers, range, except);

        // Select a peer at random.
        let peer_ids = peers_range.keys().cloned().collect::<Vec<_>>();
        self.peer_scorer
            .select_peer(&peer_ids, &mut self.rng)
            .map(|peer_id| (peer_id, peers_range.get(&peer_id).unwrap().clone()))
    }

    /// Same as [`Self::random_peer_with_except`] but without excluding any peer.
    pub fn random_peer_with(
        &mut self,
        range: &RangeInclusive<Ctx::Height>,
    ) -> Option<(PeerId, RangeInclusive<Ctx::Height>)>
    where
        Ctx: Context,
    {
        self.random_peer_with_except(range, None)
    }

    /// Get the request that contains the given height.
    ///
    /// Assumes a height cannot be in multiple pending requests.
    pub fn get_pending_consensus_request_id_by(
        &mut self,
        height: Ctx::Height,
    ) -> Option<(
        OutboundRequestId,
        PeerId,
        &mut Vec<RangeInclusive<Ctx::Height>>,
    )> {
        self.pending_consensus_requests.iter_mut().find_map(
            |(request_id, (ranges, stored_peer_id))| {
                if ranges.iter().any(|range| range.contains(&height)) {
                    Some((request_id.clone(), *stored_peer_id, ranges))
                } else {
                    None
                }
            },
        )
    }

    /// Return a new range of heights, trimming from the beginning any height
    /// that is validated by consensus.
    pub fn trim_validated_heights(
        &mut self,
        range: &RangeInclusive<Ctx::Height>,
    ) -> RangeInclusive<Ctx::Height> {
        let start = max(self.tip_height.increment(), *range.start());
        start..=*range.end()
    }

    /// Prunes all the heights that are <= `up_to_height` from all the pending_consensus_requests
    pub fn prune_pending_consensus_requests(&mut self, up_to_height: &Ctx::Height) {
        self.pending_consensus_requests.retain(|_, (ranges, _)| {
            // We first excise the `up_to_height` from the `ranges` and as a result, all the `ranges`
            // are going to be `[a, b]` with `b < up_to_height` or `a > up_to_height`.
            // We then retain all the ranges `a > up_to_height`, conversely, we remove all the ranges with `b < up_to_height`.
            let _ = excise_height(ranges, *up_to_height);
            ranges.retain(|range| range.end() > up_to_height);
            !ranges.is_empty()
        });
    }
}
