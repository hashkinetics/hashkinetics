use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use derive_where::derive_where;
use tracing::{debug, error, info, warn};

use malachitebft_core_types::{Context, Height};

use crate::co::Co;
use crate::scoring::SyncResult;
use crate::{
    perform, Effect, Error, HeightStartType, InboundRequestId, Metrics, OutboundRequestId, PeerId,
    RawDecidedValue, Request, Resume, State, Status, ValueRequest, ValueResponse,
};

#[derive_where(Debug)]
pub enum Input<Ctx: Context> {
    /// A tick has occurred
    Tick,

    /// A status update has been received from a peer
    Status(Status<Ctx>),

    /// Consensus just started a new height.
    /// The boolean indicates whether this was a restart or a new start.
    StartedHeight(Ctx::Height, HeightStartType),

    /// Consensus just decided on a new value
    Decided(Ctx::Height),

    /// A ValueSync request has been received from a peer
    ValueRequest(InboundRequestId, PeerId, ValueRequest<Ctx>),

    /// A (possibly empty or invalid) ValueSync response has been received
    ValueResponse(OutboundRequestId, PeerId, Option<ValueResponse<Ctx>>),

    /// Got a response from the application to our `GetDecidedValues` request
    GotDecidedValues(
        InboundRequestId,
        RangeInclusive<Ctx::Height>,
        Vec<RawDecidedValue<Ctx>>,
    ),

    /// A request for a value timed out
    SyncRequestTimedOut(OutboundRequestId, PeerId, Request<Ctx>),

    /// We received an invalid value (either certificate or value)
    InvalidValue(PeerId, Ctx::Height),

    /// An error occurred while processing a value
    ValueProcessingError(PeerId, Ctx::Height),
}

pub async fn handle<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    input: Input<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    // HK: the classes of the peers are read before every input, so a peer's new class
    // holds for the next choice, whichever input comes first.
    state.hk_take_followed_classes();

    match input {
        Input::Tick => on_tick(co, state, metrics).await,

        Input::Status(status) => on_status(co, state, metrics, status).await,

        Input::StartedHeight(height, restart) => on_started_height(state, height, restart).await,

        Input::Decided(height) => {
            on_decided(state, metrics, height).await?;

            // HK: a decided height makes room among the heights that may be asked for or
            // wait in consensus at one time. The next range is asked for now, when it
            // fits, and not at the next status, tick, response or timeout.
            refill_pipeline(co, state, metrics).await
        }

        Input::ValueRequest(request_id, peer_id, request) => {
            on_value_request(co, state, metrics, request_id, peer_id, request).await
        }

        Input::ValueResponse(request_id, peer_id, response) => {
            let requested_range = match take_inflight_if_peer_matches(state, &request_id, peer_id) {
                Ok(r) => r,
                Err(e) => {
                    static NOT_INFLIGHT: HkLogLimit = HkLogLimit::new();
                    if let Some(held_back) = NOT_INFLIGHT.admit() {
                        warn!(held_back, "Failed taking inflight request: {e}");
                    }

                    // This peer sent a response for a request id that is not related to the peer, and
                    // hence we update the score of the peer accordingly.
                    state.peer_scorer.update_score(peer_id, SyncResult::Failure);

                    // HK-R5: keep the pipeline moving regardless.
                    return refill_pipeline(co, state, metrics).await;
                }
            };

            let Some(response) = response else {
                debug!(%request_id, %peer_id, "Received invalid response");

                // Received an invalid value from this peer and hence update the peer's score accordingly.
                state.peer_scorer.update_score(peer_id, SyncResult::Failure);
                hk_note_request_result(state, peer_id, HkOutcome::Failed);

                // HK-R5: the freed inflight slot must be re-used immediately.
                return refill_pipeline(co, state, metrics).await;
            };

            let start = response.start_height;
            let end = response.end_height().unwrap_or(start);
            let range_len = end.as_u64() - start.as_u64() + 1;

            // verify that the heights of the certificates are also correct
            let mut current_height = start;
            for value in response.values.iter() {
                if value.certificate.height != current_height {
                    static WRONG_HEIGHTS: HkLogLimit = HkLogLimit::new();
                    if let Some(held_back) = WRONG_HEIGHTS.admit() {
                        warn!(%request_id, %peer_id, held_back, "Received response with wrong certificate heights: expected {}, got {}",
                            current_height, value.certificate.height);
                    }

                    // Received a value with invalid range of heights from this peer and hence update the peer's score accordingly.
                    state.peer_scorer.update_score(peer_id, SyncResult::Failure);
                    hk_note_request_result(state, peer_id, HkOutcome::Failed);

                    // HK-R5: the freed inflight slot must be re-used immediately.
                    return refill_pipeline(co, state, metrics).await;
                }
                current_height = current_height.increment();
            }

            // Check if the response is valid. A valid response starts at the requested start height,
            // has at least one value, and no more than the requested range.
            let is_valid = start.as_u64() == requested_range.start().as_u64()
                && start.as_u64() <= end.as_u64()
                && end.as_u64() <= requested_range.end().as_u64()
                && response.values.len() as u64 == range_len;

            if !is_valid {
                static WRONG_RANGE: HkLogLimit = HkLogLimit::new();
                if let Some(held_back) = WRONG_RANGE.admit() {
                    warn!(%request_id, %peer_id, held_back, "Received response for wrong range of heights: expected {}..={} ({} values), got {}..={} ({} values)",
                        requested_range.start().as_u64(), requested_range.end().as_u64(), range_len,
                        start.as_u64(), end.as_u64(), response.values.len() as u64);
                }

                // Received a value with invalid range of heights from this peer and hence update the peer's score accordingly.
                state.peer_scorer.update_score(peer_id, SyncResult::Failure);
                hk_note_request_result(state, peer_id, HkOutcome::Failed);

                // HK-R5: the freed inflight slot must be re-used immediately.
                return refill_pipeline(co, state, metrics).await;
            }

            // Only notify consensus to start processing the response after we've performed sanity checks on the response.
            perform!(
                co,
                Effect::NotifyConsensusToProcessSyncResponse(
                    request_id.clone(),
                    peer_id,
                    response.clone(),
                    Default::default()
                )
            );

            // The peer might have sent us a partial response, so we compute what the actual `end` of
            // the returned values is and update `pending_consensus_requests` accordingly.
            let actual_end = requested_range
                .start()
                .increment_by(response.values.len() as u64)
                .decrement()
                .unwrap();
            state.pending_consensus_requests.insert(
                request_id.clone(),
                (vec![RangeInclusive::new(start, actual_end)], peer_id),
            );
            // HK-R5: timestamp the hand-off so ghost entries can expire (see on_tick).
            state
                .pending_since
                .insert(request_id.clone(), std::time::Instant::now());

            // Update peer's response time.
            debug!(start = %start, num_values = %response.values.len(), %peer_id, "Received response from peer");
            if let Some(response_time) = metrics.value_response_received(start.as_u64()) {
                state.peer_scorer.update_score_with_metrics(
                    peer_id,
                    SyncResult::Success(response_time),
                    &metrics.scoring,
                );
            }
            hk_note_request_result(state, peer_id, HkOutcome::Answered);

            // HK-R5: the response freed an inflight slot — request the next batch NOW
            // instead of idling until the next peer status (≤10 s away).
            refill_pipeline(co, state, metrics).await
        }

        Input::GotDecidedValues(request_id, range, values) => {
            on_got_decided_values(co, state, metrics, request_id, range, values).await
        }

        Input::SyncRequestTimedOut(request_id, peer_id, request) => {
            match request {
                Request::ValueRequest(value_request) => {
                    static TIMED_OUT: HkLogLimit = HkLogLimit::new();
                    if let Some(held_back) = TIMED_OUT.admit() {
                        info!(%peer_id, range = %DisplayRange::<Ctx>(&value_request.range), held_back, "Sync request timed out");
                    }

                    state.peer_scorer.update_score(peer_id, SyncResult::Timeout);
                    hk_note_request_result(state, peer_id, HkOutcome::Failed);

                    match take_inflight_if_peer_matches(state, &request_id, peer_id) {
                        Ok(r) => r,
                        Err(e) => {
                            // This should NEVER happen because we should only be able to receive
                            // a time out from a request that we send.
                            error!("Failed taking inflight request: {e}");
                            return Ok(());
                        }
                    };

                    metrics.value_request_timed_out(value_request.range.start().as_u64());
                }
            };

            // HK-R5: the timed-out slot is free — retry from another peer immediately
            // (the scorer already de-prioritized the one that timed out).
            refill_pipeline(co, state, metrics).await
        }

        Input::InvalidValue(peer_id, height) => {
            static INVALID_VALUE: HkLogLimit = HkLogLimit::new();
            if let Some(held_back) = INVALID_VALUE.admit() {
                error!(%peer_id, %height, held_back, "Received invalid value");
            }

            state.peer_scorer.update_score(peer_id, SyncResult::Failure);
            hk_note_request_result(state, peer_id, HkOutcome::Invalid);

            on_invalid_value(state, height, peer_id)?;

            // HK-R5: the excised height freed window capacity — re-request it now.
            refill_pipeline(co, state, metrics).await
        }

        Input::ValueProcessingError(peer_id, height) => {
            error!(%peer_id, %height, "Error while processing value");

            // NOTE: In contrast to `Input::InvalidValue` we do not update the peer score here, as
            // this is an internal error and not a failure from the peer's side.

            on_invalid_value(state, height, peer_id)?;

            // HK-R5: the excised height freed window capacity — re-request it now.
            refill_pipeline(co, state, metrics).await
        }
    }
}

pub async fn on_tick<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(height.tip = %state.tip_height, "Broadcasting status");

    perform!(
        co,
        Effect::BroadcastStatus(state.tip_height, Default::default())
    );

    if let Some(inactive_threshold) = state.config.inactive_threshold {
        // If we are at or above the inactive threshold, we can prune inactive peers.
        state
            .peer_scorer
            .reset_inactive_peers_scores(inactive_threshold);
    }

    debug!("Peer scores: {:#?}", state.peer_scorer.get_scores());

    // HK-R5: free ghost ranges (responses whose consensus-side processing died) so
    // the request window can refill — a fully leaked window wedges sync forever.
    let stale_ttl = state.config.request_timeout.saturating_mul(4);
    let expired = state.expire_stale_pending(stale_ttl);
    if expired > 0 {
        warn!(%expired, "Expired stale pending-consensus sync requests (freeing the request window)");
    }

    // HK: what is kept per peer for the choice of a peer ends with the peer or with its time.
    let now = Instant::now();
    state.hk_forget_expired(now);

    // HK: once after the start, the persistent peers this node was given and how many of them
    // are connected as dialled peers.
    if let Some((configured, connected)) = state.hk_start_line(now) {
        if connected < configured {
            warn!(
                configured,
                connected,
                "Fewer persistent peers are connected than configured: only a dialled persistent peer's status sets the sync target freely. Check the persistent peers in this node's config and that they are reachable"
            );
        } else if configured == 0 {
            info!(
                configured,
                connected,
                "No persistent peer is configured: values are asked from the connected peers in good standing"
            );
        } else {
            info!(
                configured,
                connected,
                "All configured persistent peers are connected: their status sets the sync target"
            );
        }
    }

    // HK: with the classes of the peers known, the tips of the dialled peers set the target.
    if state.hk_classes_known() {
        return hk_request_by_plan(co, state, metrics).await;
    }

    // In the exceptional case where we stop getting `Status` updates from other peers, we initiate
    // the request of values from here up to the maximum `tip_height` we have seen so far.
    // See https://github.com/informalsystems/malachite/pull/15#pullrequestreview-3262021218
    let max_tip_height = state
        .peers
        .values()
        .map(|s| s.tip_height)
        .max()
        .unwrap_or(state.tip_height);

    // Only request values in case we're lagging behind.
    if state.tip_height < max_tip_height {
        request_values(co, state, max_tip_height, HkAsk::Anyone, metrics).await?;
    }

    Ok(())
}

pub async fn on_status<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    status: Status<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let peer_id = status.peer_id;
    let peer_height = status.tip_height;

    debug!(peer.id = %peer_id, peer.height = %peer_height, "Received peer status");

    state.update_status(status);

    if !state.started {
        // Consensus has not started yet, no need to sync (yet).
        return Ok(());
    }

    // HK: with the classes of the peers known, a status sets no target by itself: the target
    // comes from the statuses of the dialled peers, and from the others only by the rule of
    // `hk_sync_plan`.
    if state.hk_classes_known() {
        return hk_request_by_plan(co, state, metrics).await;
    }

    if peer_height > state.tip_height {
        static BEHIND: HkLogLimit = HkLogLimit::new();
        if let Some(held_back) = BEHIND.admit() {
            info!(
                height.tip = %state.tip_height,
                height.peer = %peer_height,
                held_back,
                "SYNC REQUIRED: Falling behind"
            );
        }

        // We are lagging behind on one of our peers at least.
        // Request values from any peer already at or above that peer's height.
        request_values(co, state, peer_height, HkAsk::Anyone, metrics).await?;
    }

    Ok(())
}

pub async fn on_started_height<Ctx>(
    state: &mut State<Ctx>,
    height: Ctx::Height,
    start_type: HeightStartType,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%height, is_restart=%start_type.is_restart(), "Consensus started new height");

    state.started = true;

    // In case of a start, core-consensus should have "consumed" everything from the `sync_input_queue`
    // up to the `height` height, so we remove those pending consensus requests.
    state.prune_pending_consensus_requests(&height);

    // The tip is the last decided value.
    state.tip_height = height.decrement().unwrap_or_default();
    state.hk_note_tip(Instant::now());

    Ok(())
}

pub async fn on_decided<Ctx>(
    state: &mut State<Ctx>,
    _metrics: &Metrics,
    height: Ctx::Height,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%height, "Consensus decided on new value");

    state.tip_height = height;
    state.hk_note_tip(Instant::now());

    // In case of decision, core-consensus should have "consumed" everything from the `sync_input_queue`
    // up to the `tip_height = height` height, so we remove those pending consensus requests.
    state.prune_pending_consensus_requests(&height);

    Ok(())
}

/// HK: the number of heights one answer covers at least before a longer request is cut to its
/// first heights. It is the batch size a node's configuration template gives a client.
pub const MIN_SERVED_HEIGHTS: u64 = 20;

/// HK: the most heights this node answers one value request with: its own `batch_size`, and
/// never fewer than [`MIN_SERVED_HEIGHTS`].
///
/// `batch_size` is the size of the requests this node sends as a client. An operator who sets
/// it low (0 and 1 included) still serves the usual batch to the peers that ask for it.
pub fn max_served_heights(batch_size: usize) -> u64 {
    (batch_size as u64).max(MIN_SERVED_HEIGHTS)
}

/// HK: the part of a requested range that this node serves.
///
/// A node serves the ranges a client of this protocol asks for: the first height is at least 1,
/// the first height is not above the last, and one answer covers at most `max_heights` heights.
///
/// - `None`: the range starts at height 0, or its first height is above its last, or
///   `max_heights` is 0. Such a request is answered with no values and the host is not asked.
/// - A range of more than `max_heights` heights: its first `max_heights` heights. The client
///   takes the shorter answer and asks on from the height that follows it.
/// - Any other range: the range as it came.
///
/// The rule sits here, in the server arm, because this is the one place every request passes
/// before the host is asked, and the one place that both knows this node's configuration and
/// can answer the peer.
///
/// No step wraps: the length is compared as `end - start` after the order check, and the cut
/// range ends at `start + (max_heights - 1)`, which is below `end`.
pub fn served_range<H>(range: &RangeInclusive<H>, max_heights: u64) -> Option<RangeInclusive<H>>
where
    H: Height,
{
    let start = range.start().as_u64();
    let end = range.end().as_u64();

    if start == 0 || start > end || max_heights == 0 {
        return None;
    }

    if end - start >= max_heights {
        let cut_end = range.start().increment_by(max_heights - 1);
        return Some(*range.start()..=cut_end);
    }

    Some(*range.start()..=*range.end())
}

pub async fn on_value_request<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    peer_id: PeerId,
    request: ValueRequest<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    // HK: the range rule comes before the host is asked and before the request is counted.
    let max_heights = max_served_heights(state.config.batch_size);

    let Some(range) = served_range(&request.range, max_heights) else {
        debug!(
            range = %DisplayRange::<Ctx>(&request.range), %peer_id,
            "Sync request outside what this node serves: answered with no values"
        );

        perform!(
            co,
            Effect::SendValueResponse(
                request_id,
                ValueResponse::new(*request.range.start(), Vec::new()),
                Default::default()
            )
        );

        return Ok(());
    };

    debug!(
        range = %DisplayRange::<Ctx>(&request.range),
        served = %DisplayRange::<Ctx>(&range),
        %peer_id,
        "Received request for values"
    );

    metrics.value_request_received(range.start().as_u64());

    perform!(
        co,
        Effect::GetDecidedValues(request_id, range, Default::default())
    );

    Ok(())
}

pub async fn on_got_decided_values<Ctx>(
    co: Co<Ctx>,
    _state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    range: RangeInclusive<Ctx::Height>,
    values: Vec<RawDecidedValue<Ctx>>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    // HK: one line per answered request would follow the rate of the peers' requests.
    static FROM_HOST: HkLogLimit = HkLogLimit::new();
    if let Some(held_back) = FROM_HOST.admit() {
        info!(range = %DisplayRange::<Ctx>(&range), held_back, "Received {} values from host", values.len());
    }

    let start = range.start();
    let end = range.end();

    // Validate response from host
    // HK: the count is taken with saturating steps, so it is a number for every range.
    let batch_size = end.as_u64().saturating_sub(start.as_u64()).saturating_add(1);
    if batch_size != values.len() as u64 {
        static FEWER_FROM_HOST: HkLogLimit = HkLogLimit::new();
        if let Some(held_back) = FEWER_FROM_HOST.admit() {
            warn!(
                held_back,
                "Received {} values from host, expected {batch_size}",
                values.len()
            )
        }
    }

    // Validate the height of each received value
    // HK: the values are read in place, and the expected height is counted from the start
    // with saturating steps.
    for (offset, value) in values.iter().enumerate() {
        let height = start.as_u64().saturating_add(offset as u64);
        if value.certificate.height.as_u64() != height {
            error!(
                "Received from host value for height {}, expected for height {height}",
                value.certificate.height
            );
        }
    }

    debug!(%request_id, range = %DisplayRange::<Ctx>(&range), "Sending response to peer");
    perform!(
        co,
        Effect::SendValueResponse(
            request_id,
            ValueResponse::new(*start, values),
            Default::default()
        )
    );

    metrics.value_response_sent(start.as_u64());

    Ok(())
}

fn on_invalid_value<Ctx>(
    state: &mut State<Ctx>,
    height: Ctx::Height,
    peer_id: PeerId,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let Some((request_id, stored_peer_id, ranges)) =
        state.get_pending_consensus_request_id_by(height)
    else {
        error!(%peer_id, %height, "Received height of invalid value for unknown request");
        return Ok(());
    };

    if stored_peer_id != peer_id {
        error!(%stored_peer_id, %peer_id, %request_id, "Received invalid value from wrong peer");
        return Ok(());
    }

    static FAILED_VERIFICATION: HkLogLimit = HkLogLimit::new();
    if let Some(held_back) = FAILED_VERIFICATION.admit() {
        warn!(
            %request_id, peer_id = %peer_id, stored_peer_id = %stored_peer_id, %height, held_back,
            "Received value at height failed consensus verification");
    }

    // remove the height of the invalid value from the ranges
    if let Err(msg) = excise_height(ranges, height) {
        error!(%msg, %request_id, %peer_id, %height, "Failed to break range");
        return Ok(());
    }

    // in case the ranges are now empty, remove the pending request altogether
    if ranges.is_empty() {
        state.pending_consensus_requests.remove(&request_id);
    }

    Ok(())
}

/// Excise `height` from the first (and only) range in `ranges` that contains it and then append up to two ranges
/// that exclude `height`. We assume that `ranges` does not contain a height more than once.
/// Return `Err` if no range contains `height` or if `height - 1` underflows.
pub fn excise_height<H>(ranges: &mut Vec<RangeInclusive<H>>, height: H) -> Result<(), String>
where
    H: Height,
{
    let Some(i) = ranges.iter_mut().position(|r| r.contains(&height)) else {
        return Err(format!("cannot find range with this height {:?}", height));
    };

    let range = ranges[i].clone();
    // always remove the range we want to "break" into two ranges and then re-push desired ranges
    ranges.remove(i);

    if range.start() != range.end() {
        if *range.start() == height {
            ranges.push(range.start().increment()..=*range.end());
        } else if *range.end() == height {
            let Some(new_end) = range.end().decrement() else {
                return Err(format!("cannot decrement {:?}", range.end()));
            };
            ranges.push(*range.start()..=new_end);
        } else {
            let Some(new_end) = height.decrement() else {
                return Err(format!("cannot decrement {:?}", height));
            };
            ranges.push(*range.start()..=new_end);
            ranges.push(height.increment()..=*range.end());
        }
    }

    Ok(())
}

// Returns the current number of heights we have requested (e.g., inflight requests) or that we
// are currently processing (e.g.., pending consensus verification).
fn current_number_of_heights<Ctx>(state: &State<Ctx>) -> u64
where
    Ctx: Context,
{
    let mut heights = 0;

    for (_, (range, _)) in state.inflight_requests.iter() {
        let requested_heights = range.end().as_u64() - range.start().as_u64() + 1;
        heights += requested_heights;
    }

    for (_, (ranges, _)) in state.pending_consensus_requests.iter() {
        let mut pending_consensus_heights = 0;

        for range in ranges {
            pending_consensus_heights += range.end().as_u64() - range.start().as_u64() + 1;
        }

        heights += pending_consensus_heights;
    }

    heights
}

/// Finds the earliest window `[a, b]` such that the window is "free" from overlaps with ranges, meaning:
/// - `a > exclusive_start_height`
/// - every x in `[a, b]` is not covered by any range in `ranges`
/// - `b` does not exceed `inclusive_up_to_height`
/// - the window length (number of elements) is ≤ `window_size`
///
/// "Earliest" means we pick the smallest valid `a`, then extend `b` as far as possible without
/// crossing the next blocking range, the `inclusive_up_to_height` cap, or the `window_size` limit.
///
/// Returns `None` if no such window exists.
///
/// Examples:
/// - If `window_size == 0`, there is no valid window.
/// - If `window_size == 1`, the window is a single element `[a, a]`.
fn compute_free_window<H>(
    exclusive_start_height: H,
    inclusive_up_to_height: H,
    window_size: u64,
    mut ranges: Vec<RangeInclusive<H>>,
) -> Option<RangeInclusive<H>>
where
    H: Height,
{
    // we can include at most `window_size` elements: grow from `a` by at most `n - 1` increments.
    let mut remaining_increments = match window_size {
        0 => return None,
        1 => 0,
        n => n - 1,
    };

    // order ranges by first `start()` and then `end()`
    ranges.sort_by(|a, b| match a.start().cmp(b.start()) {
        Ordering::Equal => a.end().cmp(b.end()),
        other => other,
    });

    // The desired free window corresponds to `a..b` where `a` is the start and `b` (declared later on) the end.
    // We do not yet know what `a` is, but we know that `a >= exclusive_start_height + 1` so we start from there.
    let mut a = exclusive_start_height.increment_by(1);
    if a > inclusive_up_to_height {
        // if `a` already exceeds `inclusive_up_to_height`, then there's no free window
        return None;
    }

    // we loop through all the ranges until we find the first `a` that is not covered by any of the `ranges`
    let mut i = 0;
    while i < ranges.len() {
        let r = &ranges[i];

        if a < *r.start() {
            // `a` lies strictly before this range; no later range can cover `a` and hence we can break
            break;
        } else if a <= *r.end() {
            // `a` is covered by a range; jump to just after this range and keep going **from here**
            a = r.end().increment();
            if a > inclusive_up_to_height {
                // if `a` exceeds `inclusive_up_to_height`, then there's no free window
                return None;
            }
            i += 1;
            continue;
        } else {
            // a > r.end(): this range is behind us; advance.
            i += 1;
        }
    }

    // determine the start of the first range after `a`: any range that `compute_free_window` returns
    // should not exceed that start
    let next_range_start = ranges.iter().find(|r| *r.start() >= a).map(|r| *r.start());

    // the end of the free window is `b` and we know it can be `a`, we then increment `b` as far as
    // possible to get the maximum possible free window
    let mut b = a;

    // increment `b` from `a` without crossing the next range, the `inclusive_up_to_height`, or the window size
    while remaining_increments > 0 {
        let next = b.increment_by(1);

        if next > inclusive_up_to_height {
            // we're about to exceed `inclusive_up_to_height`, so we cannot go any further
            break;
        }

        if let Some(s) = &next_range_start {
            if next >= *s {
                // we reached the next range, so we cannot go any further
                break;
            }
        }
        // if `next_range_start` is `None`, then we can keep incrementing `b` a `remaining_increments` times
        // and up to `inclusive_up_to_height`

        // the range `[a, next]` does not overlap any other range, so we can increment `b` and keep
        // trying to increment `b`
        b = next;
        remaining_increments -= 1;
    }

    Some(a..=b)
}

/// Find the earliest "free" range of height `[a, b]` that the node can request for such that:
/// - `a > exclusive_start_height`
/// - every x in `[a, b]` is not covered by any height in `state.pending_consensus_requests` and `state.inflight_requests`
/// - `b` does not exceed `inclusive_up_to_height`
/// - the return range length (number of elements) is ≤ `state.config.batch_size`
///
/// "Earliest" means we pick the smallest valid `a`, then extend `b` as far as possible without
/// crossing the next blocking range, the `inclusive_up_to_height` cap, or the `state.config.batch_size` limit.
///
/// Returns `None` if no such window exists.
fn find_range_of_heights_to_request<Ctx>(
    state: &State<Ctx>,
    up_to_height: Ctx::Height,
) -> Option<RangeInclusive<Ctx::Height>>
where
    Ctx: Context,
{
    let tip = state.tip_height;
    let batch_size = state.config.batch_size as u64;

    let ranges: Vec<_> = state
        .inflight_requests
        .values()
        .map(|(r, _)| r.clone())
        .chain(
            state
                .pending_consensus_requests
                .values()
                .flat_map(|(ranges, _)| ranges.iter().cloned()),
        )
        .collect();

    compute_free_window(tip, up_to_height, batch_size, ranges)
}

/// HK-R5: refill the request pipeline the moment capacity frees up (a response,
/// a failure, a timeout, or a decided height) instead of waiting for the next
/// Status/Tick.
///
/// Upstream only calls `request_values` from `on_tick` and `on_status`, which caps
/// sync throughput at ~(parallel_requests × batch_size) heights per status interval
/// (a burst-then-idle pipeline: ~25 heights per 10 s with defaults) and leaves freed
/// slots idle until the next status arrives. With this continuation the window stays
/// full and throughput is bounded by peer RTT + apply speed instead of the status
/// clock. See R5 in HashKinetics docs/C-PROGRAM-PLAN.md.
async fn refill_pipeline<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if !state.started {
        return Ok(());
    }

    // HK: with the classes of the peers known, the tips of the dialled peers set the target.
    if state.hk_classes_known() {
        return hk_request_by_plan(co, state, metrics).await;
    }

    let max_tip_height = state
        .peers
        .values()
        .map(|s| s.tip_height)
        .max()
        .unwrap_or(state.tip_height);

    if state.tip_height < max_tip_height {
        request_values(co, state, max_tip_height, HkAsk::Anyone, metrics).await?;
    }

    Ok(())
}

/// HK: the requests of one round when the classes of the peers are known. The target and the
/// peers that may be asked come from [`hk_sync_plan`], read over the statuses held now.
async fn hk_request_by_plan<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let plan = state.hk_plan(Instant::now());
    let tip = state.tip_height.as_u64();

    let Some(up_to) = plan.up_to.filter(|up_to| *up_to > tip) else {
        return Ok(());
    };

    static BEHIND: HkLogLimit = HkLogLimit::new();
    if let Some(held_back) = BEHIND.admit() {
        info!(
            height.tip = %state.tip_height,
            height.target = up_to,
            held_back,
            "SYNC REQUIRED: Falling behind"
        );
    }

    // No step wraps: the target is above the tip, and the tip plus their difference is the
    // target itself.
    let up_to_height = state.tip_height.increment_by(up_to - tip);

    request_values(co, state, up_to_height, plan.ask, metrics).await
}

/// Request multiple batches of values in parallel that are of height less than `up_to_height`.
///
/// HK: `ask` says which peers a range may go to ([`HkAsk`]).
async fn request_values<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    up_to_height: Ctx::Height,
    ask: HkAsk,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let max_parallel_requests = state.max_parallel_requests();

    if state.inflight_requests.len() as u64 >= max_parallel_requests {
        // HK: this line and the two lines below that end a round follow the rate of the
        // peers' statuses.
        static PARALLEL_REACHED: HkLogLimit = HkLogLimit::new();
        if let Some(held_back) = PARALLEL_REACHED.admit() {
            info!(
                %max_parallel_requests,
                inflight_requests = %state.inflight_requests.len(),
                held_back,
                "Maximum number of parallel inflight requests reached, skipping request for values"
            );
        }

        return Ok(());
    };

    // The maximum number of heights/values we can be waiting for at any point in time.
    // Should be equal to the capacity of the `sync_input_queue` so that we do not overflow this queue.
    let max_heights = state.config.batch_size as u64 * state.config.parallel_requests;

    loop {
        let Some(range) = find_range_of_heights_to_request(state, up_to_height) else {
            static NO_RANGE: HkLogLimit = HkLogLimit::new();
            if let Some(held_back) = NO_RANGE.admit() {
                info!(
                    %up_to_height,
                    held_back,
                    "Could not find a range to request"
                );
            }
            return Ok(());
        };

        let Some((peer_id, _)) = state.hk_peer_for(&range, ask, Instant::now()) else {
            // Normally we expect to always find a peer covering `range` because `request_values` is
            // only called from `on_tick` and `on_status` and `request_values` is always invoked
            // with an `up_to_height` argument (that we pass to `find_range_of_heights_to_request`)
            // that we know at least one peer has seen.
            // However, we still might fail to find a peer with the desired range if peers have
            // already garbage-collected older values and increased their `status.history_min_height`.
            // When this happens, value sync cannot proceed. Recovery may require switching to
            // state sync or to connecting to additional peers that still have this range.
            //
            // HK: while only dialled peers may be asked, a range none of them covers waits for
            // the rule that lets the other peers be asked ([`hk_sync_plan`]); that is no fault.
            if ask == HkAsk::Dialled {
                debug!(
                    range = %DisplayRange::<Ctx>(&range),
                    "No dialled peer covers the range: it waits"
                );
            } else {
                static NO_PEER: HkLogLimit = HkLogLimit::new();
                if let Some(held_back) = NO_PEER.admit() {
                    error!(
                        range_start = range.start().to_string(),
                        range_end = range.end().to_string(),
                        peers = state.peers.len(),
                        held_back,
                        "Could not find a peer with the desired range. Connect this node to a peer that still keeps these heights"
                    );
                }
            }

            return Ok(());
        };

        // Check that we can issue a request for the desired range without exceeding the `max_values`
        // and hence we won't overflow the consensus' `sync_input_queue`.
        let current_number_of_heights = current_number_of_heights(state);
        let asking_for_how_many_heights = range.end().as_u64() - range.start().as_u64() + 1;
        if current_number_of_heights + asking_for_how_many_heights > max_heights {
            static HEIGHTS_REACHED: HkLogLimit = HkLogLimit::new();
            if let Some(held_back) = HEIGHTS_REACHED.admit() {
                info!(
                    %current_number_of_heights,
                    %asking_for_how_many_heights,
                    %max_heights,
                    held_back,
                    "Maximum number of heights reached, skipping request for values"
                );
            }
            return Ok(());
        }

        // HK: a range that goes to a peer this node did not dial is counted, and one limited
        // line says by which rule.
        if let HkAsk::DialledThenOthers(why) = ask {
            if state.hk_class_of(&peer_id) != HkPeerClass::Dialled {
                HK_REQUESTS_TO_OTHERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(held_back) = state.hk_admit_fallback_line(Instant::now()) {
                    info!(
                        peer = %peer_id,
                        range = %DisplayRange::<Ctx>(&range),
                        held_back,
                        "{}",
                        why.line()
                    );
                }
            }
        }

        request_values_from_peer(&co, state, metrics, range.clone(), peer_id).await?;
    }
}

async fn request_values_from_peer<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    range: RangeInclusive<Ctx::Height>,
    peer: PeerId,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if range.is_empty() {
        debug!(range.sync = %DisplayRange::<Ctx>(&range), %peer, "Range is empty, skipping request");
        return Ok(());
    }

    // Skip over any heights in the range that are not waiting for a response
    // (meaning that they have been validated by consensus or a peer).
    let range = state.trim_validated_heights(&range);
    if range.is_empty() {
        warn!(
            range = %DisplayRange::<Ctx>(&range), %peer,
            "All values in range have been validated, skipping request"
        );
        return Ok(());
    }

    info!(range = %DisplayRange::<Ctx>(&range), %peer, "Requesting sync from peer");

    // Send request to peer
    let Some(request_id) = perform!(
        co,
        Effect::SendValueRequest(peer, ValueRequest::new(range.clone()), Default::default()),
        Resume::ValueRequestId(id) => id,
    ) else {
        warn!(range = %DisplayRange::<Ctx>(&range), %peer, "Failed to send sync request to peer");
        return Ok(());
    };

    metrics.value_request_sent(range.start().as_u64());

    // Store inflight request
    debug!(%request_id, range = %DisplayRange::<Ctx>(&range), %peer, "Sent sync request to peer");
    state.inflight_requests.insert(request_id, (range, peer));

    Ok(())
}

#[derive(thiserror::Error, Debug)]
pub enum InflightError {
    #[error("received response from unknown {request_id}")]
    UnknownRequestId { request_id: Box<OutboundRequestId> },

    #[error(
        "received response from wrong peer (expected {expected_peer_id}, got {actual_peer_id})"
    )]
    WrongPeer {
        expected_peer_id: Box<PeerId>,
        actual_peer_id: Box<PeerId>,
    },
}

// Deletes an inflight request if one exists under the provided `request_id` and stems from `peer_id`.
// Returns the requested range of this inflight request and the peer that issues the request.
fn take_inflight_if_peer_matches<Ctx>(
    state: &mut State<Ctx>,
    request_id: &OutboundRequestId,
    peer_id: PeerId,
) -> Result<RangeInclusive<Ctx::Height>, InflightError>
where
    Ctx: Context,
{
    let Some((requested_range, stored_peer_id)) = state.inflight_requests.get(request_id).cloned()
    else {
        return Err(InflightError::UnknownRequestId {
            request_id: Box::new(request_id.clone()),
        });
    };

    if stored_peer_id != peer_id {
        return Err(InflightError::WrongPeer {
            expected_peer_id: Box::new(stored_peer_id),
            actual_peer_id: Box::new(peer_id),
        });
    }

    // We received a response to a sync request from the corresponding peer, and hence this request
    // is not in flight anymore.
    state.inflight_requests.remove(request_id);

    Ok(requested_range)
}

// ---------------------------------------------------------------------------
// HK: whose status sets the sync target, and which peers are asked
// ---------------------------------------------------------------------------
//
// A node knows three classes of peer. A DIALLED peer is one whose id was authenticated on a
// connection this node dialled at a configured persistent address. A LISTED peer is one whose
// id is in the node's configured list of peer ids. Every other peer is PUBLIC.
//
// The rules below hold from the moment a peer's class is given for the first time
// ([`hk_set_peer_class`], or `State::hk_set_peer_class`). Before that moment every peer's
// status sets the target and every peer is asked by its own claims.
//
// - The highest tip among the dialled peers is the target, and a range goes to a dialled
//   peer that covers it.
// - When no dialled tip is above this node's tip and the tip stood still for one status
//   interval, the other peers in good standing are asked, up to the highest dialled tip plus
//   [`HK_ABOVE_DIALLED_TIP`].
// - When no dialled peer can serve the next height (none has sent a status, or their history
//   starts above it) for one status interval, the other peers in good standing are asked:
//   up to the dialled target, or, with no dialled status at all, at most
//   [`HK_LOOK_AHEAD_WITHOUT_DIALLED`] heights ahead.
// - A peer that is not dialled and fails [`HK_STRIKES_SET_ASIDE`] requests in a row, or sends
//   a value that does not verify, is set aside for [`HK_SET_ASIDE_TIME`]. It is still asked
//   when every peer that covers a range is set aside, so a node always has someone to ask.
//
// Every answer is checked by its commit certificate, whoever sent it. Nothing here closes a
// connection, and nothing here is a rule of validity.

/// HK: the class of a peer, as the sync rules read it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HkPeerClass {
    /// Its id was authenticated on a connection this node dialled at a configured persistent
    /// address.
    Dialled,
    /// Its id is in the configured list of peer ids.
    Listed,
    /// Every other peer.
    Public,
}

/// HK: how far above the highest dialled tip the other peers may be asked.
pub const HK_ABOVE_DIALLED_TIP: u64 = 2;

/// HK: how far ahead of its own tip a node asks while no dialled peer has sent a status.
pub const HK_LOOK_AHEAD_WITHOUT_DIALLED: u64 = 1_000;

/// HK: the failed requests in a row after which a peer that is not dialled is set aside.
pub const HK_STRIKES_SET_ASIDE: u32 = 3;

/// HK: how long a peer stays set aside.
pub const HK_SET_ASIDE_TIME: Duration = Duration::from_secs(600);

/// HK: the status interval the rules use until the node's own is handed in
/// (`State::hk_set_status_interval`): the interval of a node's configuration template.
pub const HK_STATUS_INTERVAL_DEFAULT: Duration = Duration::from_secs(10);

/// HK: how long after its start a node writes the line that counts its persistent peers.
pub const HK_START_LINE_AFTER: Duration = Duration::from_secs(60);

/// HK: the shortest time between two writes of one limited log line ([`HkLogLimit`]).
pub const HK_LOG_LINE_EVERY: Duration = Duration::from_secs(10);

/// HK: the most dialled and listed peers a class feed keeps ([`HkClassFeed`]).
pub const HK_CLASSES_KEPT: usize = 4_096;

/// HK: what the rules read of one peer's status.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HkPeerView {
    pub class: HkPeerClass,
    /// The tip the peer's status names.
    pub tip: u64,
    /// The first height the peer's status says it serves.
    pub history_min: u64,
    /// The peer is set aside now.
    pub set_aside: bool,
}

/// HK: why peers that are not dialled may be asked.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HkOthersWhy {
    /// No dialled tip is above this node's tip, and the tip stood still for one status
    /// interval.
    AboveDialledTips,
    /// A dialled tip is above this node's tip, and for one status interval no dialled peer
    /// could serve the next height.
    NoDialledPeerCovers,
    /// For one status interval no dialled peer had a status.
    NoDialledPeer,
}

impl HkOthersWhy {
    /// The text of the limited line that says a range went to a peer that is not dialled.
    pub const fn line(&self) -> &'static str {
        match self {
            Self::AboveDialledTips => {
                "No dialled peer is above this node's tip and the tip stood still for one status interval: the next heights are asked from other peers in good standing. No action"
            }
            Self::NoDialledPeerCovers => {
                "No dialled peer serves the heights this node needs: they are asked from other peers in good standing. If this lasts, check that a persistent peer of this node keeps that history"
            }
            Self::NoDialledPeer => {
                "No dialled peer has sent a status: values are asked from other peers in good standing. If this node has persistent peers, check their addresses in its config and that they are reachable"
            }
        }
    }
}

/// HK: which peers a range may go to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HkAsk {
    /// Every peer, by its own status: the choice while no peer's class was given.
    Anyone,
    /// Dialled peers only.
    Dialled,
    /// A dialled peer when one covers the range; otherwise a peer that is not dialled and in
    /// good standing; otherwise one that is set aside.
    DialledThenOthers(HkOthersWhy),
}

/// HK: what one round of requests asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HkSyncPlan {
    /// The height up to which values are asked for. `None`: nothing is asked now.
    pub up_to: Option<u64>,
    /// The peers a range may go to.
    pub ask: HkAsk,
}

impl HkSyncPlan {
    /// Nothing is asked now.
    pub const fn nothing() -> Self {
        Self {
            up_to: None,
            ask: HkAsk::Dialled,
        }
    }
}

/// HK: the highest tip among the dialled peers, if one of them has a status.
pub fn hk_highest_dialled_tip(peers: &[HkPeerView]) -> Option<u64> {
    peers
        .iter()
        .filter(|peer| peer.class == HkPeerClass::Dialled)
        .map(|peer| peer.tip)
        .max()
}

/// HK: whether a dialled peer's status covers `height`.
pub fn hk_dialled_serves(peers: &[HkPeerView], height: u64) -> bool {
    peers.iter().any(|peer| {
        peer.class == HkPeerClass::Dialled && peer.history_min <= height && height <= peer.tip
    })
}

/// HK: the highest tip above `above` among the peers that are not dialled: of those in good
/// standing when one of them is above, otherwise of those set aside.
pub fn hk_highest_other_tip(peers: &[HkPeerView], above: u64) -> Option<u64> {
    let highest = |set_aside: bool| {
        peers
            .iter()
            .filter(|peer| {
                peer.class != HkPeerClass::Dialled && peer.set_aside == set_aside && peer.tip > above
            })
            .map(|peer| peer.tip)
            .max()
    };

    highest(false).or_else(|| highest(true))
}

/// HK: whether no dialled peer can serve the height after `our_tip` although the dialled
/// peers do not stand at or below it: no dialled peer has a status, or a dialled tip is above
/// `our_tip` and no dialled status covers the next height.
pub fn hk_dialled_gap(peers: &[HkPeerView], our_tip: u64) -> bool {
    match hk_highest_dialled_tip(peers) {
        None => true,
        Some(tip) => tip > our_tip && !hk_dialled_serves(peers, our_tip.saturating_add(1)),
    }
}

/// HK: since when the gap of [`hk_dialled_gap`] lasts: it keeps its first instant while it
/// lasts and ends with it.
pub fn hk_gap_since(previous: Option<Instant>, gap: bool, now: Instant) -> Option<Instant> {
    if gap {
        Some(previous.unwrap_or(now))
    } else {
        None
    }
}

/// HK: whether at least one `interval` passed from `since` to `now`.
pub fn hk_waited(since: Instant, now: Instant, interval: Duration) -> bool {
    now.saturating_duration_since(since) >= interval
}

/// HK: the target of a round of requests and the peers that may be asked, from the tips and
/// the classes of the peers, the instant and the status interval.
///
/// - `classes_known` false: the highest tip of any peer, and anyone is asked.
/// - A dialled tip above `our_tip`: that tip. Dialled peers are asked; when no dialled peer
///   could serve the next height since `dialled_gap_since` and one interval passed, the
///   others are asked for what no dialled peer covers.
/// - No dialled tip above `our_tip`: nothing, until the tip stood still for one interval
///   (`tip_moved_at`); then the others are asked up to the highest dialled tip plus
///   [`HK_ABOVE_DIALLED_TIP`].
/// - No dialled status: nothing, until one interval passed since `dialled_gap_since`; then
///   the others are asked, at most [`HK_LOOK_AHEAD_WITHOUT_DIALLED`] heights ahead.
///
/// No step wraps: every sum saturates.
pub fn hk_sync_plan(
    classes_known: bool,
    our_tip: u64,
    peers: &[HkPeerView],
    now: Instant,
    tip_moved_at: Instant,
    dialled_gap_since: Option<Instant>,
    interval: Duration,
) -> HkSyncPlan {
    if !classes_known {
        return HkSyncPlan {
            up_to: peers.iter().map(|peer| peer.tip).max().filter(|tip| *tip > our_tip),
            ask: HkAsk::Anyone,
        };
    }

    let gap_waited = dialled_gap_since.is_some_and(|since| hk_waited(since, now, interval));

    match hk_highest_dialled_tip(peers) {
        Some(dialled_tip) if dialled_tip > our_tip => {
            let covered = hk_dialled_serves(peers, our_tip.saturating_add(1));
            let ask = if !covered && gap_waited {
                HkAsk::DialledThenOthers(HkOthersWhy::NoDialledPeerCovers)
            } else {
                HkAsk::Dialled
            };

            HkSyncPlan {
                up_to: Some(dialled_tip),
                ask,
            }
        }

        Some(dialled_tip) => {
            if !hk_waited(tip_moved_at, now, interval) {
                return HkSyncPlan::nothing();
            }

            let cap = dialled_tip.saturating_add(HK_ABOVE_DIALLED_TIP);
            match hk_highest_other_tip(peers, our_tip).map(|tip| tip.min(cap)) {
                Some(up_to) if up_to > our_tip => HkSyncPlan {
                    up_to: Some(up_to),
                    ask: HkAsk::DialledThenOthers(HkOthersWhy::AboveDialledTips),
                },
                _ => HkSyncPlan::nothing(),
            }
        }

        None => {
            if !gap_waited {
                return HkSyncPlan::nothing();
            }

            let cap = our_tip.saturating_add(HK_LOOK_AHEAD_WITHOUT_DIALLED);
            match hk_highest_other_tip(peers, our_tip).map(|tip| tip.min(cap)) {
                Some(up_to) if up_to > our_tip => HkSyncPlan {
                    up_to: Some(up_to),
                    ask: HkAsk::DialledThenOthers(HkOthersWhy::NoDialledPeer),
                },
                _ => HkSyncPlan::nothing(),
            }
        }
    }
}

/// HK: how a request to a peer ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HkOutcome {
    /// The peer answered with values of the range that was asked.
    Answered,
    /// No answer in time, or an answer that is not one for the request.
    Failed,
    /// A value of the answer did not verify.
    Invalid,
}

/// HK: the failed requests in a row of a peer that is not dialled, after one more outcome,
/// and whether the peer is set aside by it. An answer ends the row; the third failure in a
/// row and a value that does not verify set the peer aside and start the row again.
pub fn hk_strikes_after(strikes: u32, outcome: HkOutcome) -> (u32, bool) {
    match outcome {
        HkOutcome::Answered => (0, false),
        HkOutcome::Failed => {
            let strikes = strikes.saturating_add(1);
            if strikes >= HK_STRIKES_SET_ASIDE {
                (0, true)
            } else {
                (strikes, false)
            }
        }
        HkOutcome::Invalid => (0, true),
    }
}

/// HK: whether the line that counts the persistent peers is written now: once, when the
/// number configured was handed in and [`HK_START_LINE_AFTER`] passed since the start.
pub fn hk_start_line_due(configured: Option<usize>, written: bool, since_start: Duration) -> bool {
    configured.is_some() && !written && since_start >= HK_START_LINE_AFTER
}

/// HK: what a class feed holds at one moment ([`HkClassFeed::snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HkClassSnapshot {
    /// The feed's version at the moment of the read.
    pub version: u64,
    /// A peer's class was given at least once.
    pub class_given: bool,
    /// The dialled and the listed peers. A peer that is not named is public.
    pub classes: BTreeMap<PeerId, HkPeerClass>,
    /// The number of persistent peers of the node's configuration, when it was handed in.
    pub persistent_configured: Option<usize>,
}

#[derive(Debug)]
struct HkClassFeedInner {
    classes: BTreeMap<PeerId, HkPeerClass>,
    class_given: bool,
    persistent_configured: Option<usize>,
}

/// HK: the classes of the peers as the layer that knows them gives them, for the sync state
/// to read. A writer calls [`HkClassFeed::set_peer_class`]; a sync state reads the whole
/// feed when its version changed (`State::hk_take_classes`). Only dialled and listed peers
/// are kept, at most [`HK_CLASSES_KEPT`]: a peer that is not named is public.
#[derive(Debug)]
pub struct HkClassFeed {
    inner: Mutex<HkClassFeedInner>,
    /// Counts the changes of the feed. Read with no lock.
    version: AtomicU64,
}

impl Default for HkClassFeed {
    fn default() -> Self {
        Self::new()
    }
}

impl HkClassFeed {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(HkClassFeedInner {
                classes: BTreeMap::new(),
                class_given: false,
                persistent_configured: None,
            }),
            version: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HkClassFeedInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the class of a peer. Answers whether the feed changed by it: the first class
    /// ever given changes the feed, whatever it is. A dialled or listed peer that would be
    /// the first above [`HK_CLASSES_KEPT`] is not kept and stays public for the readers.
    pub fn set_peer_class(&self, peer: PeerId, class: HkPeerClass) -> bool {
        let mut inner = self.lock();

        let mut changed = match class {
            HkPeerClass::Public => inner.classes.remove(&peer).is_some(),
            HkPeerClass::Dialled | HkPeerClass::Listed => {
                if inner.classes.len() >= HK_CLASSES_KEPT && !inner.classes.contains_key(&peer) {
                    false
                } else {
                    inner.classes.insert(peer, class) != Some(class)
                }
            }
        };

        if !inner.class_given {
            inner.class_given = true;
            changed = true;
        }

        if changed {
            self.version
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        changed
    }

    /// Hands in the number of persistent peers of the node's configuration.
    pub fn set_persistent_configured(&self, configured: usize) {
        let mut inner = self.lock();

        if inner.persistent_configured != Some(configured) {
            inner.persistent_configured = Some(configured);
            self.version
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The number of changes of the feed so far. Read with no lock.
    pub fn version(&self) -> u64 {
        self.version.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// What the feed holds now.
    pub fn snapshot(&self) -> HkClassSnapshot {
        let inner = self.lock();

        HkClassSnapshot {
            version: self.version(),
            class_given: inner.class_given,
            classes: inner.classes.clone(),
            persistent_configured: inner.persistent_configured,
        }
    }
}

/// The feed of the process: the one a sync state follows after `State::hk_follow_class_feed`.
static HK_CLASS_FEED: HkClassFeed = HkClassFeed::new();

/// The peers of this process that were set aside for sync.
static HK_PEERS_SET_ASIDE: AtomicU64 = AtomicU64::new(0);

/// The requests of this process that went to a peer that is not dialled, by the rules.
static HK_REQUESTS_TO_OTHERS: AtomicU64 = AtomicU64::new(0);

/// HK: the class feed of the process.
pub fn hk_class_feed() -> &'static HkClassFeed {
    &HK_CLASS_FEED
}

/// HK: gives the class of a peer to the sync state of this process. The layer that knows the
/// classes calls it when a peer is admitted and again whenever the peer's class changes.
/// From the first call on, the rules of [`hk_sync_plan`] hold; before it, every peer's status
/// sets the target. Answers whether the feed changed.
pub fn hk_set_peer_class(peer: PeerId, class: HkPeerClass) -> bool {
    HK_CLASS_FEED.set_peer_class(peer, class)
}

/// HK: hands in the number of persistent peers of the node's configuration, for the line
/// that counts them after the start.
pub fn hk_set_persistent_peers_configured(configured: usize) {
    HK_CLASS_FEED.set_persistent_configured(configured)
}

/// HK: whether a peer's class was given to the feed of this process at least once.
pub fn hk_peer_classes_given() -> bool {
    HK_CLASS_FEED.lock().class_given
}

/// HK: how many times this process set a peer aside for sync. Read with no lock.
pub fn hk_sync_peers_set_aside() -> u64 {
    HK_PEERS_SET_ASIDE.load(std::sync::atomic::Ordering::Relaxed)
}

/// HK: how many value requests of this process went to a peer that is not dialled while the
/// classes of the peers were known. Read with no lock.
pub fn hk_sync_requests_to_others() -> u64 {
    HK_REQUESTS_TO_OTHERS.load(std::sync::atomic::Ordering::Relaxed)
}

/// HK: one outcome of a request to `peer_id`, for the peer's standing. A peer that is set
/// aside by it is counted and named in one limited line.
fn hk_note_request_result<Ctx>(state: &mut State<Ctx>, peer_id: PeerId, outcome: HkOutcome)
where
    Ctx: Context,
{
    if state.hk_note_result(peer_id, outcome, Instant::now()) {
        HK_PEERS_SET_ASIDE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        static SET_ASIDE: HkLogLimit = HkLogLimit::new();
        if let Some(held_back) = SET_ASIDE.admit() {
            info!(
                %peer_id,
                held_back,
                "Peer is set aside for sync for 10 minutes after requests to it failed; it is asked again when no other peer covers a range. No action unless it is one of your own nodes"
            );
        }
    }
}

/// HK: the state of one log line that a remote peer can cause. Such a line is written at
/// its first cause and then at most once per [`HK_LOG_LINE_EVERY`], however often its cause
/// occurs, and carries the number of times it was held back since it was last written.
#[derive(Debug)]
pub struct HkLogLimit {
    /// When the line was last written, and how often it was held back since then.
    state: Mutex<(Option<Instant>, u64)>,
}

impl Default for HkLogLimit {
    fn default() -> Self {
        Self::new()
    }
}

impl HkLogLimit {
    pub const fn new() -> Self {
        Self {
            state: Mutex::new((None, 0)),
        }
    }

    /// Returns `Some` when the line may be written now, with the number of times it was
    /// held back since it was last written, and `None` when it is held back.
    pub fn admit(&self) -> Option<u64> {
        self.admit_at(Instant::now())
    }

    /// [`HkLogLimit::admit`] for a given time.
    pub fn admit_at(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        let due = match state.0 {
            Some(last) => now.saturating_duration_since(last) >= HK_LOG_LINE_EVERY,
            None => true,
        };

        if due {
            let held_back = state.1;
            *state = (Some(now), 0);
            Some(held_back)
        } else {
            state.1 = state.1.saturating_add(1);
            None
        }
    }
}

struct DisplayRange<'a, Ctx: Context>(&'a RangeInclusive<Ctx::Height>);

impl<'a, Ctx: Context> core::fmt::Display for DisplayRange<'a, Ctx> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}..={}", self.0.start(), self.0.end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt;
    use rstest::rstest;

    use malachitebft_core_types::{
        Address, NilOrVal, Proposal, ProposalPart, PublicKey, Round, SignedExtension,
        SigningScheme, Validator, ValidatorSet, Value, ValueId, Vote, VoteType, VotingPower,
    };
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use crate::Config;

    /// fake height for tests that raps an u64 and provides the `Height` methods
    #[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
    struct H(u64);

    impl Height for H {
        const ZERO: Self = H(0);
        const INITIAL: Self = H(0);
        fn increment(&self) -> H {
            H(self.0 + 1)
        }
        fn decrement(&self) -> Option<H> {
            self.0.checked_sub(1).map(H)
        }

        fn increment_by(&self, n: u64) -> H {
            H(self.0 + n)
        }
        fn decrement_by(&self, _n: u64) -> Option<Self> {
            None
        }

        fn as_u64(&self) -> u64 {
            self.0
        }
    }

    impl fmt::Display for H {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "H({})", self.0)
        }
    }

    impl fmt::Debug for H {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "H({})", self.0)
        }
    }

    // helper to make a range quickly
    fn range(a: u64, b: u64) -> core::ops::RangeInclusive<H> {
        H(a)..=H(b)
    }

    #[rstest]
    #[case(H(10), H(100), 5,  vec![],                                   Some((11, 15)))] // empty ranges fits an entire window
    #[case(H(10), H(12),  10, vec![],                                   Some((11, 12)))] // capped by `inclusive_up_to_height`
    #[case(H(7),  H(100), 1,  vec![],                                   Some((8,  8 )))] // window size of 1 returns a single-element range
    #[case(H(7),  H(100), 0,  vec![],                                   None           )] // window size of 0 returns `None`
    #[case(H(10), H(10),  5,  vec![],                                   None           )] // `exclusive_start_height == inclusive_up_to_height` returns `None`
    #[case(H(10), H(9),   5,  vec![],                                   None           )] // `exclusive_start_height == inclusive_up_to_height` returns `None`
    #[case(H(9),  H(100), 4,  vec![range(10, 12)],                       Some((13, 16)))] // skips range [10, 12]
    #[case(H(9),  H(100), 10, vec![range(15, 20)],                       Some((10, 14)))] // stops at 14 before the next blocking range [15, 20]
    #[case(H(9),  H(100), 3,  vec![range(10,12), range(11,13), range(13,14)], Some((15, 17)))] // jumps over overlapping ranges
    #[case(H(0),  H(5),   100,vec![],                                   Some((1,  5 )))] // hits the `inclusive_up_to_height`
    #[case(H(0), H(100), 4,  vec![range(1,3), range(10,99)],           Some((4,  7 )))] // hole between `ranges`
    #[case(H(0), H(100), 10, vec![range(1,3), range(9,20)],            Some((4,  8 )))] // hole between `ranges` that is smaller than `window_size`
    fn compute_free_window_param(
        #[case] exclusive_start_height: H,
        #[case] inclusive_up_to_height: H,
        #[case] window_size: u64,
        #[case] ranges: Vec<RangeInclusive<H>>,
        #[case] expected: Option<(u64, u64)>,
    ) {
        let actual = compute_free_window(
            exclusive_start_height,
            inclusive_up_to_height,
            window_size,
            ranges,
        );
        match (actual, expected) {
            (None, None) => {}
            (Some(r), Some((s, e))) => {
                assert_eq!(*r.start(), H(s));
                assert_eq!(*r.end(), H(e));
            }
            (g, e) => panic!("mismatch\n  got: {:?}\n  exp: {:?}", g, e),
        }
    }

    // helper to normalize `Vec<RangeInclusive<H>>` for easy equality checks
    fn as_pairs(v: &[RangeInclusive<H>]) -> Vec<(u64, u64)> {
        let mut pairs: Vec<_> = v
            .iter()
            .map(|r| (r.start().as_u64(), r.end().as_u64()))
            .collect();
        pairs.sort_unstable();
        pairs
    }

    #[rstest]
    #[case(vec![range(5,5)],                          H(5),  vec![])] // single singleton range removed
    #[case(vec![range(1,3), range(5,5), range(9,11)], H(5),  vec![(1,3), (9,11)])] // singleton range removed but other ranges are kept
    #[case(vec![range(5,10)],                         H(5),  vec![(6,10)])] // height at the left edge trims left
    #[case(vec![range(5,10)],                         H(10), vec![(5,9)])] // height at the right edge trims right
    #[case(vec![range(5,10)],                         H(7),  vec![(5,6), (8,10)])] // height inside a range splits the range
    #[case(vec![range(1,3), range(5,7), range(9,11)], H(6),  vec![(1,3), (5,5), (7,7), (9,11)])] // multiple ranges, only the first matching is changed
    fn excise_height_ok(
        #[case] mut ranges: Vec<RangeInclusive<H>>,
        #[case] height: H,
        #[case] expected_pairs: Vec<(u64, u64)>,
    ) {
        excise_height(&mut ranges, height).unwrap();
        assert_eq!(as_pairs(&ranges), expected_pairs);
    }

    #[rstest]
    #[case(vec![range(5,7), range(9,12)], H(8), vec![(5,7), (9,12)])] // not found returns an `Error`
    fn excise_height_err(
        #[case] mut ranges: Vec<RangeInclusive<H>>,
        #[case] height: H,
        #[case] expected_pairs: Vec<(u64, u64)>,
    ) {
        let err = excise_height(&mut ranges, height).unwrap_err();
        assert!(err.contains("cannot find range"), "got: {}", err);
        assert_eq!(as_pairs(&ranges), expected_pairs);
    }

    // A context for the tests that drive the state machine. The sync rules read the
    // heights of a context and nothing else of it, so every other type is the smallest
    // one that its trait allows.

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestCtx;

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct TestAddress;

    impl fmt::Display for TestAddress {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "address")
        }
    }

    impl Address for TestAddress {}

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct TestValue;

    impl fmt::Display for TestValue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "value")
        }
    }

    impl Value for TestValue {
        type Id = TestValue;

        fn id(&self) -> TestValue {
            TestValue
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestPart;

    impl ProposalPart<TestCtx> for TestPart {
        fn is_first(&self) -> bool {
            true
        }

        fn is_last(&self) -> bool {
            true
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestProposal {
        value: TestValue,
        address: TestAddress,
    }

    impl Proposal<TestCtx> for TestProposal {
        fn height(&self) -> H {
            H(0)
        }

        fn round(&self) -> Round {
            Round::Nil
        }

        fn value(&self) -> &TestValue {
            &self.value
        }

        fn take_value(self) -> TestValue {
            self.value
        }

        fn pol_round(&self) -> Round {
            Round::Nil
        }

        fn validator_address(&self) -> &TestAddress {
            &self.address
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestValidator {
        address: TestAddress,
        public_key: Vec<u8>,
    }

    impl Validator<TestCtx> for TestValidator {
        fn address(&self) -> &TestAddress {
            &self.address
        }

        fn public_key(&self) -> &PublicKey<TestCtx> {
            &self.public_key
        }

        fn voting_power(&self) -> VotingPower {
            1
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestValidatorSet {
        validator: TestValidator,
    }

    impl ValidatorSet<TestCtx> for TestValidatorSet {
        fn count(&self) -> usize {
            1
        }

        fn total_voting_power(&self) -> VotingPower {
            1
        }

        fn get_by_address(&self, _address: &TestAddress) -> Option<&TestValidator> {
            Some(&self.validator)
        }

        fn get_by_index(&self, index: usize) -> Option<&TestValidator> {
            if index == 0 {
                Some(&self.validator)
            } else {
                None
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestVote {
        value: NilOrVal<TestValue>,
        address: TestAddress,
    }

    impl Vote<TestCtx> for TestVote {
        fn height(&self) -> H {
            H(0)
        }

        fn round(&self) -> Round {
            Round::Nil
        }

        fn value(&self) -> &NilOrVal<TestValue> {
            &self.value
        }

        fn take_value(self) -> NilOrVal<TestValue> {
            self.value
        }

        fn vote_type(&self) -> VoteType {
            VoteType::Prevote
        }

        fn validator_address(&self) -> &TestAddress {
            &self.address
        }

        fn extension(&self) -> Option<&SignedExtension<TestCtx>> {
            None
        }

        fn take_extension(&mut self) -> Option<SignedExtension<TestCtx>> {
            None
        }

        fn extend(self, _extension: SignedExtension<TestCtx>) -> Self {
            self
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestScheme;

    impl SigningScheme for TestScheme {
        type DecodingError = String;
        type Signature = Vec<u8>;
        type PublicKey = Vec<u8>;
        type PrivateKey = Vec<u8>;

        fn decode_signature(bytes: &[u8]) -> Result<Vec<u8>, String> {
            Ok(bytes.to_vec())
        }

        fn encode_signature(signature: &Vec<u8>) -> Vec<u8> {
            signature.clone()
        }
    }

    impl Context for TestCtx {
        type Address = TestAddress;
        type Height = H;
        type ProposalPart = TestPart;
        type Proposal = TestProposal;
        type Validator = TestValidator;
        type ValidatorSet = TestValidatorSet;
        type Value = TestValue;
        type Vote = TestVote;
        type Extension = ();
        type SigningScheme = TestScheme;

        fn select_proposer<'a>(
            &self,
            validator_set: &'a TestValidatorSet,
            _height: H,
            _round: Round,
        ) -> &'a TestValidator {
            &validator_set.validator
        }

        fn new_proposal(
            &self,
            _height: H,
            _round: Round,
            value: TestValue,
            _pol_round: Round,
            address: TestAddress,
        ) -> TestProposal {
            TestProposal { value, address }
        }

        fn new_prevote(
            &self,
            _height: H,
            _round: Round,
            value_id: NilOrVal<ValueId<TestCtx>>,
            address: TestAddress,
        ) -> TestVote {
            TestVote {
                value: value_id,
                address,
            }
        }

        fn new_precommit(
            &self,
            _height: H,
            _round: Round,
            value_id: NilOrVal<ValueId<TestCtx>>,
            address: TestAddress,
        ) -> TestVote {
            TestVote {
                value: value_id,
                address,
            }
        }
    }

    /// A peer id from a tag byte: a sha2-256 multihash (code 0x12, 32 bytes).
    fn peer(tag: u8) -> PeerId {
        let mut bytes = vec![0x12u8, 0x20];
        bytes.extend(std::iter::repeat(tag).take(32));
        PeerId::from_bytes(&bytes).expect("a sha2-256 multihash is a valid peer id")
    }

    /// The value requests the state machine sent: the peer, the first and the last height.
    type Asked = Vec<(PeerId, u64, u64)>;

    /// The effect handler of the tests: it records a sent value request and resumes the
    /// state machine. A sent request gets the id `out-<first height>`.
    fn record(asked: &mut Asked, effect: Effect<TestCtx>) -> Result<Resume<TestCtx>, String> {
        Ok(match effect {
            Effect::SendValueRequest(to, request, _) => {
                let first = request.range.start().as_u64();
                asked.push((to, first, request.range.end().as_u64()));
                Resume::ValueRequestId(Some(OutboundRequestId::new(format!("out-{first}"))))
            }
            _ => Resume::default(),
        })
    }

    /// One input through the state machine, the way the owner of a sync state runs it.
    fn drive(
        state: &mut State<TestCtx>,
        metrics: &Metrics,
        input: Input<TestCtx>,
        asked: &mut Asked,
    ) -> Result<(), Error<TestCtx>> {
        crate::process!(
            input: input,
            state: state,
            metrics: metrics,
            with: effect => record(asked, effect)
        )
    }

    /// A state of a started node at tip 0 that asks for two heights per request and for
    /// two requests at one time, so that at most four heights are asked for or wait in
    /// consensus. One peer has sent a status with a tip of 100.
    fn state_with_a_peer_ahead() -> State<TestCtx> {
        let config = Config::default()
            .with_batch_size(2)
            .with_parallel_requests(2);

        let mut state: State<TestCtx> = State::new(Box::new(StdRng::seed_from_u64(7)), config);

        state.started = true;
        state.update_status(Status {
            peer_id: peer(1),
            tip_height: H(100),
            history_min_height: H(1),
        });

        state
    }

    #[test]
    fn a_decided_height_asks_for_the_next_range_as_soon_as_it_fits() {
        let mut state = state_with_a_peer_ahead();
        let metrics = Metrics::new();
        let mut asked = Asked::new();

        // The values of the heights 1 to 4 were received and wait in consensus: the
        // four heights that may be out at one time are taken
        state.pending_consensus_requests.insert(
            OutboundRequestId::new("out-1"),
            (vec![range(1, 4)], peer(1)),
        );

        // Height 1 is decided: three heights still wait, and a range of two does not fit
        drive(&mut state, &metrics, Input::Decided(H(1)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(state.tip_height, H(1));
        assert_eq!(asked, Asked::new());

        // Height 2 is decided: two heights wait, and the next range is asked for at
        // once, with no status, tick, response or timeout in between
        drive(&mut state, &metrics, Input::Decided(H(2)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(asked, vec![(peer(1), 5, 6)]);
        assert!(state
            .inflight_requests
            .contains_key(&OutboundRequestId::new("out-5")));

        // Height 3 is decided: one height waits and two are asked for, so nothing more
        // fits. Height 4 is decided: the range after the one that is asked for fits
        drive(&mut state, &metrics, Input::Decided(H(3)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(asked, vec![(peer(1), 5, 6)]);

        drive(&mut state, &metrics, Input::Decided(H(4)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(asked, vec![(peer(1), 5, 6), (peer(1), 7, 8)]);
        assert!(state.pending_consensus_requests.is_empty());
    }

    #[test]
    fn a_decided_height_asks_for_nothing_before_consensus_has_started_or_at_the_tip_of_the_peers()
    {
        let metrics = Metrics::new();
        let mut asked = Asked::new();

        // Consensus has not started
        let mut state = state_with_a_peer_ahead();
        state.started = false;
        drive(&mut state, &metrics, Input::Decided(H(1)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(state.tip_height, H(1));
        assert_eq!(asked, Asked::new());

        // No peer is above the decided height
        let mut state = state_with_a_peer_ahead();
        drive(&mut state, &metrics, Input::Decided(H(100)), &mut asked)
            .expect("the decided height is taken");
        assert_eq!(state.tip_height, H(100));
        assert_eq!(asked, Asked::new());
        assert!(state.inflight_requests.is_empty());
    }
}
