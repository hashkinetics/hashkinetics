use crate::handle::driver::apply_driver_input;
use crate::handle::vote::{journal_and_apply_vote, verify_signed_vote};
use crate::prelude::*;

use super::signature::{verify_polka_certificate, verify_round_certificate};

/// Handles the processing of a polka certificate.
///
/// This function is responsible for:
/// 1. Validating that the certificate's height matches the current state height
/// 2. Retrieving and verifying the validator set for the given height
/// 3. Verifying the polka certificate's validity using the validator set
/// 4. HK (v0.19.14): if valid, taking its prevotes one by one: a prevote whose validator has
///    none recorded for that round is verified on its own and, when it passes, written to
///    the log (WAL) and applied (`journal_and_apply_vote`)
/// 5. Applying the certificate to the consensus state if valid
///
/// Note: The certificate is sent to the driver as a single input to make sure a
/// `ProposalAndPolka...` input is generated and sent to the state machine
/// even in the presence of equivocating votes.
///
/// # Returns
/// * `Result<(), Error<Ctx>>` - Ok(()) if processing completed successfully (even if certificate was invalid),
///   or an error if there was a problem processing the certificate
pub async fn on_polka_certificate<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    certificate: PolkaCertificate<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    info!(%certificate.height, %certificate.round, "Received polka certificate");

    // Discard certificates for heights that do not match the current height.
    if certificate.height != state.height() {
        warn!(
            %certificate.height,
            consensus.height = %state.height(),
            "Polka certificate height mismatch"
        );

        return Ok(());
    }

    let validator_set = state.validator_set();

    let validity = verify_polka_certificate(
        co,
        certificate.clone(),
        validator_set.clone(),
        state.params.threshold_params,
    )
    .await?;

    if let Err(e) = validity {
        // HK (v0.19.14): a certificate that fails its check is named by its height, its
        // round and the number of its signatures; the certificate itself is not logged.
        warn!(
            %certificate.height,
            %certificate.round,
            signatures = certificate.polka_signatures.len(),
            "Invalid polka certificate: {e}"
        );
        return Ok(());
    }

    // HK (v0.19.14): the prevotes of a verified polka certificate are votes like any other.
    // Each one whose validator has no prevote recorded for that round is rebuilt from the
    // certificate (its height, round and value, the signer's address and signature), verified
    // on its own, written to the log (WAL) and given to the vote keeper, as a prevote that
    // arrives alone is (`journal_and_apply_vote`). Then the certificate is applied as a
    // whole, as before. So the certificate's prevotes are in the log before any vote of this
    // node that follows from them, and a node that reads its log back counts the same
    // prevotes in the same order and takes again every step that this count gives.
    // A step that only the certificate as a whole gives is taken in this run and is not
    // rebuilt from the log: when the vote keeper holds another prevote of one of the
    // certificate's signers for that round, that signer's prevote for the certificate's
    // value is not counted, the count can stay below the quorum, and the step then comes
    // from the certificate applied below, which is not written to the log.
    // A validator whose prevote for that round is recorded adds nothing to the count (one
    // prevote per validator per round), so its signature is neither verified on its own nor
    // written again. A prevote whose own signature does not verify is neither written nor
    // counted: the certificate check above counts the signatures that verify and passes over
    // the others. The height is this node's (checked above), the height the log is open for.
    // The certificate itself is not written to the log.
    for signature in &certificate.polka_signatures {
        let recorded = state
            .driver
            .votes()
            .per_round(certificate.round)
            .is_some_and(|votes| {
                votes
                    .get_vote(VoteType::Prevote, &signature.address)
                    .is_some()
            });

        if recorded {
            continue;
        }

        let vote = SignedVote::new(
            state.ctx.new_prevote(
                certificate.height,
                certificate.round,
                NilOrVal::Val(certificate.value_id.clone()),
                signature.address.clone(),
            ),
            signature.signature.clone(),
        );

        if !verify_signed_vote(co, state, &vote).await? {
            continue;
        }

        journal_and_apply_vote(co, state, metrics, vote).await?;
    }

    apply_driver_input(
        co,
        state,
        metrics,
        DriverInput::PolkaCertificate(certificate),
    )
    .await
}

/// Handles the processing of a round certificate.
///
/// This function is responsible for:
/// 1. Validating that the certificate's height matches the current state height
/// 2. Processing each vote signature in the round certificate
/// 3. Converting signatures into appropriate vote types (Prevote or Precommit)
/// 4. Verifying each vote's validity
/// 5. Applying valid votes to the consensus state
///
/// Note: The round certificate can be of type `2f+1` PrecommitAny or `f+1` SkipRound (*).
/// For round certificates, the votes are applied individually to the driver and once the
/// threshold is reached it is sent to the state machine; the certificate is not applied as a whole.
/// Presence of equivocating votes is not a problem, as the driver will ignore them while
/// the vote keeper will still be able to generate the threshold output using the existing
/// stored and incoming votes from the certificate.
///
/// (*) The certificate is verified in this function (`verify_round_certificate`) before any of
/// its votes is processed. A certificate that does not have enough valid votes to reach the
/// threshold for `PrecommitAny` or `SkipRound` is dropped, and none of its votes is applied.
///
/// # Returns
/// * `Result<(), Error<Ctx>>` - Ok(()) if processing completed successfully,
///   or an error if there was a problem processing the certificate
pub async fn on_round_certificate<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    certificate: RoundCertificate<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    info!(
        %certificate.height,
        %certificate.round,
        "Received round certificate"
    );

    // Discard certificates for heights that do not match the current height.
    if certificate.height != state.height() {
        debug!(
            %certificate.height,
            consensus.height = %state.height(),
            "Round certificate height mismatch"
        );

        return Ok(());
    }

    match certificate.cert_type {
        RoundCertificateType::Precommit => {
            if certificate.round < state.round() {
                debug!(
                    %certificate.round,
                    consensus.round = %state.round(),
                    "Precommit round certificate from older round"
                );
                return Ok(());
            }
        }
        RoundCertificateType::Skip => {
            if certificate.round <= state.round() {
                debug!(
                    %certificate.round,
                    consensus.round = %state.round(),
                    "Skip round certificate from same or older round"
                );
                return Ok(());
            }
        }
    }

    assert_eq!(certificate.height, state.height());

    let validator_set = state.validator_set();

    let validity = verify_round_certificate(
        co,
        certificate.clone(),
        validator_set.clone(),
        state.params.threshold_params,
    )
    .await?;

    if let Err(e) = validity {
        // HK (v0.19.14): as for a polka certificate: the height, the round and the number
        // of signatures; the certificate itself is not logged.
        warn!(
            %certificate.height,
            %certificate.round,
            signatures = certificate.round_signatures.len(),
            "Invalid round certificate: {e}"
        );
        return Ok(());
    }

    // For round certificates, we process only the votes, one by one. Polka and commit certificates
    // we process as a whole. HK (v0.19.14): a polka certificate's prevotes are processed one by one
    // first (`on_polka_certificate`), then the certificate as a whole.
    // The reason for this difference lies in how driver handles equivocated votes.
    //
    // If we were to process polka or commit certificates only vote by vote, any equivocated vote (i.e. a vote
    // that conflicts with an already received vote from the same validator) would be discarded. This would
    // cause us to ignore equivocated votes that are part of the certificate and which are important for
    // correct operation of the protocol. To avoid this, we process polka and commit certificates as a whole.
    //
    // For round certificates, however, this is not necessary. It suffices that at least one valid vote
    // (either from the certificate or already present in the system) is processed. Thus, discarding an
    // equivocated vote from the round certificate does not affect correctness.
    //
    // As a result, we decided to simplify the logic for round certificates by handling their votes individually.
    // This avoids extra complexity and edge case handling in the driver.
    for signature in certificate.round_signatures {
        let vote = {
            let vote_msg = match signature.vote_type {
                VoteType::Prevote => state.ctx.new_prevote(
                    certificate.height,
                    certificate.round,
                    signature.value_id,
                    signature.address,
                ),
                VoteType::Precommit => state.ctx.new_precommit(
                    certificate.height,
                    certificate.round,
                    signature.value_id,
                    signature.address,
                ),
            };
            SignedVote::new(vote_msg, signature.signature)
        };

        // v0.19.12 (HK): verify each vote before it is applied, and skip the ones that fail.
        // `verify_signed_vote` looks the signer up in the current validator set, checks
        // the vote's signature under that validator's key and then the vote's extension
        // when a precommit for a value carries one, and answers `false` when the signer
        // is unknown or a check fails (each of these failures logs a warn line there).
        // It also asserts that the vote is for the current height: the certificate's
        // height is asserted equal to ours above, and every vote here is built from that
        // height, so the assertion holds. A vote that passes is applied below as a
        // `DriverInput::Vote`; a vote that fails is not applied. The rebroadcast timeout
        // of the certificate's round is cancelled after the loop, whatever the votes were,
        // unless this node keeps a vote without a signature (below the loop).
        if !verify_signed_vote(co, state, &vote).await? {
            continue;
        }

        // HK (v0.19.14): a vote that passed is written to the log (WAL) and applied as a
        // vote that arrives alone is (`journal_and_apply_vote`): once, and not again when
        // the vote keeper holds it already.
        journal_and_apply_vote(co, state, metrics, vote).await?;
    }

    // HK: a node that keeps a vote without a signature keeps its rebroadcast timeout. That
    // timeout is what asks the signer for the vote again (`on_rebroadcast_timeout`), so it runs
    // until the vote is signed or its round ends. A timeout of a round the node has left is
    // ignored when it ends (`on_timeout_elapsed`), so keeping it costs nothing.
    if !state.has_unsigned_vote() {
        perform!(
            co,
            Effect::CancelTimeout(Timeout::rebroadcast(certificate.round), Default::default())
        );
    }

    Ok(())
}
