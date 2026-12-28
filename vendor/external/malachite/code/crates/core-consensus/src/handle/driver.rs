use malachitebft_core_driver::Input as DriverInput;
use malachitebft_core_driver::Output as DriverOutput;

use crate::handle::decide::decide;
use crate::handle::on_proposal;
use crate::handle::signature::try_sign_proposal;
use crate::handle::signature::try_sign_vote;
use crate::handle::vote::on_vote;
use crate::params::HIDDEN_LOCK_ROUND;
use crate::prelude::*;
use crate::types::{
    LivenessMsg, {LocallyProposedValue, SignedConsensusMsg},
};
use crate::util::pretty::PrettyVal;
use crate::Role;

use super::propose::on_propose;

#[async_recursion]
pub async fn apply_driver_input<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    input: DriverInput<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    match &input {
        DriverInput::NewRound(height, round, proposer) => {
            #[cfg(feature = "metrics")]
            metrics.round.set(round.as_i64());

            // Publishing the round certificate upon entering round > 0
            // is part of the new round synchronization mechanism, which
            // ensures all validators advance through rounds even in the
            // presence of asynchrony or Byzantine behavior. Moreover,
            // it guarantees that after GST, all correct replicas will receive
            // the round certificate and enter the same round within bounded time.
            if round > &Round::new(0) && state.is_active_validator() {
                if let Some(cert) = state.driver.round_certificate() {
                    if cert.enter_round == *round {
                        info!(
                            %cert.certificate.height,
                            %cert.enter_round,
                            number_of_votes = cert.certificate.round_signatures.len(),
                            "Sending round certificate"
                        );
                        perform!(
                            co,
                            Effect::PublishLivenessMsg(
                                LivenessMsg::SkipRoundCertificate(cert.certificate.clone()),
                                Default::default()
                            )
                        );
                    }
                }
            }

            let role = if state.address() == proposer {
                Role::Proposer
            } else if state.is_active_validator() {
                Role::Validator
            } else {
                Role::None
            };

            info!(%height, %round, %proposer, ?role, "Starting new round");

            state.last_signed_prevote = None;
            state.last_signed_precommit = None;
            // HK: a vote without a signature belongs to the round it was derived in. A round
            // that starts owes no vote of the round before it.
            state.clear_unsigned_votes();

            perform!(co, Effect::CancelAllTimeouts(Default::default()));
            perform!(
                co,
                Effect::StartRound(*height, *round, proposer.clone(), role, Default::default())
            );

            #[cfg(feature = "metrics")]
            metrics.rebroadcast_timeouts.inc();

            // Schedule rebroadcast timer
            let timeout = Timeout::rebroadcast(*round);
            perform!(co, Effect::ScheduleTimeout(timeout, Default::default()));
        }

        DriverInput::ProposeValue(round, _) => {
            perform!(
                co,
                Effect::CancelTimeout(Timeout::propose(*round), Default::default())
            );
        }

        DriverInput::Proposal(proposal, _validity) => {
            if proposal.height() != state.driver.height() {
                warn!(
                    "Received proposal for wrong height {}, current height: {}",
                    proposal.height(),
                    state.driver.height()
                );

                return Ok(());
            }
        }

        DriverInput::Vote(vote) => {
            if vote.height() != state.driver.height() {
                warn!(
                    "Received vote for wrong height {}, current height: {}",
                    vote.height(),
                    state.driver.height()
                );

                return Ok(());
            }
        }

        DriverInput::CommitCertificate(certificate) => {
            if certificate.height != state.driver.height() {
                warn!(
                    "Received commit certificate for wrong height {}, current height: {}",
                    certificate.height,
                    state.driver.height()
                );

                return Ok(());
            }
        }

        DriverInput::PolkaCertificate(certificate) => {
            if certificate.height != state.driver.height() {
                warn!(
                    "Received polka certificate for wrong height {}, current height: {}",
                    certificate.height,
                    state.driver.height()
                );

                return Ok(());
            }
        }

        DriverInput::TimeoutElapsed(_) => (),
    }

    // Record the step we were in
    let prev_step = state.driver.step();

    let outputs = state
        .driver
        .process(input)
        .map_err(|e| Error::DriverProcess(e))?;

    // Record the step we are now at
    let new_step = state.driver.step();

    // If the step has changed, update the metrics
    if prev_step != new_step {
        debug!(step.previous = ?prev_step, step.new = ?new_step, "Transitioned to new step");

        if let Some(valid) = &state.driver.valid_value() {
            if state.driver.step_is_propose() {
                info!(
                    round = %valid.round,
                    "Entering Propose step with a valid value"
                );
            }
        }

        #[cfg(feature = "metrics")]
        {
            metrics.step_end(prev_step);
            metrics.step_start(new_step);
        }
    }

    if prev_step != new_step && state.driver.step_is_prevote() {
        // Cancel the Propose timeout since we have moved from Propose to Prevote
        perform!(
            co,
            Effect::CancelTimeout(Timeout::propose(state.driver.round()), Default::default())
        );
    }

    process_driver_outputs(co, state, metrics, outputs).await?;

    Ok(())
}

async fn process_driver_outputs<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    outputs: Vec<DriverOutput<Ctx>>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    for output in outputs {
        process_driver_output(co, state, metrics, output).await?;
    }

    Ok(())
}

async fn process_driver_output<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    output: DriverOutput<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    match output {
        DriverOutput::NewRound(height, round) => {
            let proposer = state.get_proposer(height, round);
            apply_driver_input(
                co,
                state,
                metrics,
                DriverInput::NewRound(height, round, proposer.clone()),
            )
            .await
        }

        DriverOutput::Propose(proposal) => {
            info!(
                id = %proposal.value().id(),
                height = %proposal.height(),
                round = %proposal.round(),
                "Proposing value"
            );

            // Only sign and publish if we're an active validator.
            // HK-R8: and only if we're not abstaining-while-behind — signing a
            // proposal for a height the network has already passed burns an
            // irreplaceable one-time leaf for nothing.
            if state.is_active_validator() && !state.should_abstain() {
                // HK: a proposal the signer gives no signature for ends here, and only this
                // output ends: nothing is recorded, stored or published for it, and the
                // outputs that follow it are handled.
                //
                // The round then goes on as a round does in which this node saw no proposal:
                // the propose timeout of the proposal's round is scheduled here. No such
                // timeout runs at this point: the one a proposer starts with was cancelled
                // when its value arrived (`apply_driver_input`, the `ProposeValue` arm, which
                // comes before the signature is asked for), and a proposer that proposes the
                // valid value it holds starts its round without one. When the timeout ends,
                // this node prevotes nil, as a seat does that received no proposal, and the
                // round can end. This holds for a new value and for a re-proposed valid
                // value alike.
                let Some(signed_proposal) = try_sign_proposal(co, proposal.clone()).await? else {
                    debug!(
                        height = %proposal.height(),
                        round = %proposal.round(),
                        "This proposal got no signature: nothing is stored or published for it, \
                         and the propose timeout of its round is scheduled"
                    );

                    perform!(
                        co,
                        Effect::ScheduleTimeout(
                            Timeout::propose(proposal.round()),
                            Default::default()
                        )
                    );

                    return Ok(());
                };

                // HK: a proposal this node signs in this run is recorded here, once the
                // signature is made and before `on_proposal` runs, so `on_proposal` does not
                // hand its value to the host: that hand-over is for an own proposal that
                // reaches this run as an input only (`State::own_values_handed`).
                state
                    .own_values_handed
                    .insert((signed_proposal.round(), signed_proposal.value().id()));

                if signed_proposal.pol_round().is_defined() {
                    perform!(
                        co,
                        Effect::RestreamProposal(
                            signed_proposal.height(),
                            signed_proposal.round(),
                            signed_proposal.pol_round(),
                            signed_proposal.validator_address().clone(),
                            signed_proposal.value().id(),
                            Default::default()
                        )
                    );
                }

                on_proposal(co, state, metrics, signed_proposal.clone()).await?;

                // Proposal messages should not be broadcasted if they are implicit,
                // instead they should be inferred from the block parts.
                if state.params.value_payload.include_proposal() {
                    perform!(
                        co,
                        Effect::PublishConsensusMsg(
                            SignedConsensusMsg::Proposal(signed_proposal),
                            Default::default()
                        )
                    );
                };

                // Publishing the polka certificate of the re-proposed value
                // ensures all validators receive it, which is necessary for
                // them to accept the re-proposed value.
                if proposal.pol_round().is_defined() {
                    // Broadcast the polka certificate at pol_round.
                    // HK (v0.19.14): the certificate of the re-proposed value itself, looked up
                    // by round and value. A seat that does not hold it logs that and publishes
                    // none; the proposal itself is already out.
                    match state
                        .polka_certificate_at_round(proposal.pol_round(), &proposal.value().id())
                    {
                        Some(polka_certificate) => {
                            perform!(
                                co,
                                Effect::PublishLivenessMsg(
                                    LivenessMsg::PolkaCertificate(polka_certificate),
                                    Default::default()
                                )
                            );
                        }
                        None => {
                            warn!(
                                pol_round = %proposal.pol_round(),
                                value = %proposal.value().id(),
                                "No polka certificate held for the re-proposed value at its pol_round; none published"
                            );
                        }
                    }
                }
            }

            Ok(())
        }

        DriverOutput::Vote(vote) => {
            // Upon locking, in addition to publishing a Precommit message,
            // a validator must request the application to restream the proposal,
            // publish the proposal message, and publish the polka certificate.
            // In other words, it must ensure that all validators receive the same events
            // that led it to lock a value. Together with the timeout mechanisms,
            // this guarantees that after GST, all correct validators will update
            // their validValue and validRound to these values in this round.
            // As a result, Malachite ensures liveness, because all validators
            // will be aware of the most recently locked value, and whichever validator
            // becomes the leader in one of the following rounds will propose a value
            // that all correct validators can accept.
            // Importantly, this mechanism does not need to be enabled from round 0,
            // as it is expensive; it can be activated from any round as a last-resort
            // backup to guarantee liveness.
            if let (VoteType::Precommit, NilOrVal::Val(value_id)) = (vote.vote_type(), vote.value())
            {
                // Prune all votes and certificates for the previous rounds as we know we are not going to use them anymore.
                state.driver.prune_votes_and_certificates(vote.round());

                if state.driver.round() >= HIDDEN_LOCK_ROUND && state.is_active_validator() {
                    if let Some((signed_proposal, Validity::Valid)) = state
                        .driver
                        .proposal_and_validity_for_round_and_value(vote.round(), value_id.clone())
                    {
                        perform!(
                            co,
                            Effect::RestreamProposal(
                                signed_proposal.height(),
                                signed_proposal.round(),
                                signed_proposal.pol_round(),
                                signed_proposal.validator_address().clone(),
                                signed_proposal.value().id(),
                                Default::default()
                            )
                        );

                        if state.params.value_payload.include_proposal() {
                            perform!(
                                co,
                                Effect::PublishConsensusMsg(
                                    SignedConsensusMsg::Proposal(signed_proposal.clone()),
                                    Default::default()
                                )
                            );
                        }

                        // HK (v0.19.14): the certificate of the precommitted value itself (by
                        // round and value); a seat that does not hold it says so and publishes
                        // none.
                        match state.polka_certificate_at_round(vote.round(), value_id) {
                            Some(polka_certificate) => {
                                perform!(
                                    co,
                                    Effect::PublishLivenessMsg(
                                        LivenessMsg::PolkaCertificate(polka_certificate),
                                        Default::default()
                                    )
                                );
                            }
                            None => {
                                warn!(
                                    round = %vote.round(),
                                    value = %value_id,
                                    "No polka certificate held for the precommitted value at its round; none published"
                                );
                            }
                        }
                    }
                }
            }

            if state.is_active_validator() && state.should_abstain() {
                // HK-R8: corroborated peer evidence puts the network at least
                // `abstain_threshold` heights ahead — a vote at our stale height
                // is worthless by construction, but for a stateful hash-based
                // signer it burns an irreplaceable one-time leaf (a fresh
                // 32,768-leaf tree died in ~20 h of exactly this, in
                // production). Stay silent — indistinguishable from being
                // offline, which BFT tolerates — sync first, vote when caught
                // up. Logged once per height, not once per futile round.
                if state.last_abstain_logged != Some(state.height()) {
                    let our_height = state.height();
                    state.last_abstain_logged = Some(our_height);
                    // v0.19.10: name the evidence — which validators vouched for which
                    // height with a VERIFIED vote, their summed power against the
                    // total, and how many future-claim verifications have failed
                    // since the process started (a forgery signal). Until then this
                    // line named nobody, and an attack left no attributable trace.
                    let (claimants, weight, total) = state.abstain_evidence();
                    let claimants: Vec<String> = claimants
                        .iter()
                        .map(|(a, h, p)| format!("{a}@{}×{p}", h.as_u64()))
                        .collect();
                    info!(
                        height = %our_height,
                        peer_tip = ?state.corroborated_peer_tip().map(|h| h.as_u64()),
                        ?claimants,
                        weight,
                        total,
                        failed_claim_verifications_total = state.claim_verify_failures_total,
                        "R8: behind the network — abstaining from voting, preserving signer leaves"
                    );
                }
            } else if state.is_active_validator() {
                info!(
                    vote_type = ?vote.vote_type(),
                    value = %PrettyVal(vote.value().as_ref()),
                    round = %vote.round(),
                    "Voting",
                );

                let extended_vote = extend_vote(co, vote).await?;

                // HK: a vote the signer gives no signature for ends here, and only this vote
                // ends. The steps below need the signed vote (it is applied to this node's
                // own count, published, and remembered for the rebroadcast), so none of them
                // is taken now. The output is done without an error: the outputs that follow
                // it, the timeouts among them, and the inputs still pending for the height are
                // handled as they are after a signed vote.
                let Some(signed_vote) = try_sign_vote(co, extended_vote.clone()).await? else {
                    // THE VOTE WITHOUT A SIGNATURE. `extended_vote` is that vote, whole and
                    // unsigned, as it was handed to the signer. It is kept, one prevote and
                    // one precommit of the current round at most (`State::unsigned_prevote`,
                    // `State::unsigned_precommit`), and its signature is asked for again at
                    // every rebroadcast timeout of the round (`on_rebroadcast_timeout`), where
                    // the steps left out here are taken once the signer signs. Nothing is
                    // written to the WAL for it.
                    info!(
                        vote_type = ?extended_vote.vote_type(),
                        round = %extended_vote.round(),
                        "This vote got no signature and is kept: its signature is asked for again at the next rebroadcast timeout"
                    );

                    state.keep_unsigned_vote(extended_vote);

                    // The rebroadcast timer of the round is scheduled as it is after a signed
                    // vote, so the signature is asked for again one interval from now.
                    let timeout = Timeout::rebroadcast(state.driver.round());
                    perform!(co, Effect::ScheduleTimeout(timeout, Default::default()));

                    return Ok(());
                };

                // HK: a precommit signed here ends the wait for a prevote of its round that
                // is still kept without a signature: the signer gives no signature for a
                // prevote it has not signed once the precommit of the round is signed, so
                // the prevote is let go and no rebroadcast timeout asks for it again
                // (`State::release_unsigned_prevote_behind`).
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

                // Schedule rebroadcast timer
                let timeout = Timeout::rebroadcast(state.driver.round());
                perform!(co, Effect::ScheduleTimeout(timeout, Default::default()));
            }

            Ok(())
        }

        DriverOutput::Decide(consensus_round, proposal) => {
            info!(
                round = %consensus_round,
                height = %proposal.height(),
                value = %proposal.value().id(),
                "Decided",
            );

            decide(co, state, metrics).await?;

            Ok(())
        }

        DriverOutput::ScheduleTimeout(timeout) => {
            info!(round = %timeout.round, step = ?timeout.kind, "Scheduling timeout");

            perform!(co, Effect::ScheduleTimeout(timeout, Default::default()));

            Ok(())
        }

        DriverOutput::GetValue(height, round, timeout) => {
            // Only request values if we're an active validator.
            // HK-R8: skip while abstaining-behind — don't build a value we will
            // refuse to sign a proposal for.
            if state.is_active_validator() && !state.should_abstain() {
                if let Some(full_proposal) =
                    state.full_proposal_at_round_and_proposer(&height, round, state.address())
                {
                    info!(%height, %round, "Using already existing value");

                    let local_value = LocallyProposedValue {
                        height: full_proposal.proposal.height(),
                        round: full_proposal.proposal.round(),
                        value: full_proposal.builder_value.clone(),
                    };

                    on_propose(co, state, metrics, local_value).await?;
                } else {
                    info!(%height, %round, "Requesting value from application");

                    perform!(
                        co,
                        Effect::GetValue(height, round, timeout, Default::default())
                    );
                }
            }

            Ok(())
        }
    }
}

async fn extend_vote<Ctx: Context>(co: &Co<Ctx>, vote: Ctx::Vote) -> Result<Ctx::Vote, Error<Ctx>> {
    let VoteType::Precommit = vote.vote_type() else {
        return Ok(vote);
    };

    let NilOrVal::Val(value_id) = vote.value().as_ref().cloned() else {
        return Ok(vote);
    };

    let extension = perform!(
        co,


        Effect::ExtendVote(vote.height(), vote.round(), value_id, Default::default()),
        Resume::VoteExtension(extension) => extension);

    if let Some(extension) = extension {
        Ok(vote.extend(extension))
    } else {
        Ok(vote)
    }
}
