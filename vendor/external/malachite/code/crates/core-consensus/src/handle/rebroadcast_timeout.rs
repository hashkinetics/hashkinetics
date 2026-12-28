use crate::handle::signature::try_sign_vote;
use crate::handle::vote::on_vote;
use crate::prelude::*;
use crate::types::SignedConsensusMsg;

/// The rebroadcast timeout of the current round has ended.
///
/// HK: three things happen, in this order.
///
/// 1. The next rebroadcast timeout of the round is scheduled. It comes first, so that nothing
///    below can end the ticking of the round: a step that returns early leaves the next tick
///    in place.
/// 2. What this node signed in the round is published again.
/// 3. The signature of each vote that is kept without one (`State::unsigned_prevote`,
///    `State::unsigned_precommit`) is asked for again, the prevote first, then the precommit
///    (`ask_again_for_unsigned_vote`). Only a node that is an active validator and is not
///    abstaining asks: the two conditions under which a vote is signed where it is derived
///    (`process_driver_output`, the `Vote` arm). The votes asked for are those kept when the
///    tick began: a vote that becomes kept during the tick waits for the next one. A signer
///    that gives no signature for the prevote does not keep the precommit from being asked
///    for: each kept vote has its own request at every tick. A precommit that is signed
///    while the prevote of its round is still kept without a signature ends the wait for
///    that prevote: it is let go and not asked for at a later tick
///    (`State::release_unsigned_prevote_behind`).
///
/// The asking runs on this node's own timer, for the round in progress only, with at most two
/// requests per tick; no message from a peer leads to a request.
#[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
pub async fn on_rebroadcast_timeout<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let (height, round) = (state.height(), state.round());

    // HK: the next tick first (point 1 above).
    #[cfg(feature = "metrics")]
    metrics.rebroadcast_timeouts.inc();

    let timeout = Timeout::rebroadcast(round);
    perform!(co, Effect::ScheduleTimeout(timeout, Default::default()));

    // Only rebroadcast if we're an active validator
    if state.is_active_validator() {
        if let Some(vote) = state.last_signed_prevote.as_ref() {
            info!(
                %height, %round, vote_height = %vote.height(), vote_round = %vote.round(),
                "Rebroadcasting vote at {:?} step",
                state.driver.step()
            );

            perform!(co, Effect::RepublishVote(vote.clone(), Default::default()));
        };

        if let Some(vote) = state.last_signed_precommit.as_ref() {
            info!(
                %height, %round, vote_height = %vote.height(), vote_round = %vote.round(),
                "Rebroadcasting vote at {:?} step",
                state.driver.step()
            );
            perform!(co, Effect::RepublishVote(vote.clone(), Default::default()));
        };

        if let Some(cert) = state.round_certificate() {
            if cert.enter_round == round {
                info!(
                    %cert.certificate.height,
                    %round,
                    %cert.certificate.round,
                    number_of_votes = cert.certificate.round_signatures.len(),
                    "Rebroadcasting round certificate"
                );
                perform!(
                    co,
                    Effect::RepublishRoundCertificate(cert.certificate.clone(), Default::default())
                );
            }
        };
    }

    // HK: the votes kept without a signature (point 3 above), as they stand now, before the
    // first of them is asked for.
    if state.is_active_validator() && !state.should_abstain() {
        let kept_prevote = state.unsigned_prevote.clone();
        let kept_precommit = state.unsigned_precommit.clone();

        if let Some(vote) = kept_prevote {
            ask_again_for_unsigned_vote(co, state, metrics, vote).await?;
        }

        if let Some(vote) = kept_precommit {
            ask_again_for_unsigned_vote(co, state, metrics, vote).await?;
        }
    }

    Ok(())
}

/// HK: ask this node's signer once more for the signature of `vote`, a vote that was kept
/// without one when the rebroadcast timeout ended.
///
/// - A vote that is not kept any more is left alone (the round changed while the vote before
///   it was applied, and a round that starts keeps no vote of the round before it).
/// - A vote whose height or round is not the current one, or whose height is decided (the
///   driver is in the commit step, and nothing more is signed for a decided height), is not
///   owed any more: it is released and no signature is asked for.
/// - Otherwise the signer is asked. When it signs, the steps follow that the `Vote` arm of
///   `process_driver_output` takes after a signature, in the same order: the signed vote is
///   applied through `on_vote` (verified, written to the WAL, counted, with every step of the
///   round that follows from it), published, and remembered for the rebroadcast. The vote is
///   released only after it was published: when `on_vote` returns an error, that error is
///   returned, the vote is still kept, and the next tick, which is already scheduled, asks
///   again (the HashKinetics signing provider answers a request for a vote it has signed at
///   this height with the signature it made then). When the signer gives no signature, the
///   vote stays kept and nothing else happens.
async fn ask_again_for_unsigned_vote<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    vote: Ctx::Vote,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if !state.keeps_unsigned_vote(&vote) {
        return Ok(());
    }

    if vote.height() != state.height()
        || vote.round() != state.round()
        || state.driver.step_is_commit()
    {
        debug!(
            vote_type = ?vote.vote_type(),
            vote_height = %vote.height(),
            vote_round = %vote.round(),
            height = %state.height(),
            round = %state.round(),
            "A vote kept without a signature is not owed any more: no signature is asked for it"
        );

        state.release_unsigned_vote(&vote);

        return Ok(());
    }

    let Some(signed_vote) = try_sign_vote(co, vote.clone()).await? else {
        debug!(
            vote_type = ?vote.vote_type(),
            round = %vote.round(),
            "This vote got no signature again and stays kept"
        );

        return Ok(());
    };

    info!(
        vote_type = ?vote.vote_type(),
        round = %vote.round(),
        "A vote kept without a signature is signed now: applying and publishing it"
    );

    // HK: a kept precommit that is signed here ends the wait for a prevote of its round
    // that is still kept without a signature, as a precommit does that is signed where it
    // is derived (`process_driver_output`, the `Vote` arm).
    if state.release_unsigned_prevote_behind(&signed_vote.message) {
        info!(
            round = %signed_vote.round(),
            "The precommit of this round is signed: the prevote kept without a signature is not owed any more and is not asked for again"
        );
    }

    on_vote(co, state, metrics, signed_vote.clone()).await?;

    perform!(
        co,
        Effect::PublishConsensusMsg(
            SignedConsensusMsg::Vote(signed_vote.clone()),
            Default::default()
        )
    );

    state.set_last_vote(signed_vote);

    state.release_unsigned_vote(&vote);

    Ok(())
}
