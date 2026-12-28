use crate::handle::driver::apply_driver_input;
use crate::handle::signature::verify_signature;
use crate::input::Input;
use crate::prelude::*;
use crate::state::BufferAdmission;
use crate::types::{ConsensusMsg, ProposedValue, SignedConsensusMsg, WalEntry};
use crate::util::pretty::PrettyProposal;

/// Handles an incoming consensus proposal message.
///
/// This handler processes proposals that can arrive from three sources:
/// 1. Network messages from other nodes
/// 2. Local proposals when this node is the proposer
/// 3. WAL replay during node restart
///
/// When acting as proposer (2), consensus core interacts with the application to get a proposed value for the current height and round.
/// In this case the proposal message is sent out to the network but also back to the consensus core.
///
/// # Arguments
/// * `co` - The context object containing configuration and external dependencies
/// * `state` - The current consensus state
/// * `metrics` - Metrics collection for monitoring
/// * `signed_proposal` - The signed proposal message to process
///
/// # Flow
/// 1. Validates proposal height and signature
/// 2. Queues messages if not ready to process (wrong height/round)
/// 3. Stores valid proposals and updates WAL if needed
/// 4. Processes the proposal through the driver if a full proposal is available
pub async fn on_proposal<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    signed_proposal: SignedProposal<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let consensus_height = state.height();
    let consensus_round = state.round();
    let proposal_height = signed_proposal.height();
    let proposal_round = signed_proposal.round();
    let proposer_address = signed_proposal.validator_address();

    // v0.19.10 (HK): no honest proposal carries round Nil (-1). Until now a
    // current-height proposal naming a current-set member with round Nil
    // reached `verify_signed_proposal` → `get_proposer` → `select_proposer`,
    // which asserts a defined round: a panic on the consensus actor from a
    // frame nobody signed (found while writing the v0.19.10 tests). Refuse it
    // here, before any other work; `pol_round` Nil stays legitimate (no polka).
    if proposal_round.is_nil() {
        warn!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            proposer = %proposer_address,
            "Received proposal with round Nil, dropping"
        );

        return Ok(());
    }

    // Discard proposals for heights lower than the current height.
    if proposal_height < consensus_height {
        debug!(
            consensus.height = %consensus_height,
            consensus.round = %consensus_round,
            proposal.height = %proposal_height,
            proposer = %proposer_address,
            "Received proposal for lower height, dropping"
        );

        return Ok(());
    }

    // Queue proposals for heights higher than the current height.
    if proposal_height > consensus_height {
        debug!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            "Received proposal for higher height {proposal_height}, queuing for later"
        );

        // HK-R8 (v0.19.10, VZ-2): a future-height proposal no longer records a
        // height claim. Until v0.19.10 it did, from the frame's proposer field,
        // before the signature and proposer-selection checks — a second keyless
        // way to fire R8. Proposals are a redundant signal (every height carries
        // 2f+1 votes, which now count only once their signatures verify) and the
        // only one whose verification is expensive: the sign-bytes carry the whole
        // transaction batch, milliseconds per MiB. The proposal is still buffered
        // for its own height, bounded and only once its signature verifies (`buffer_proposal`).
        buffer_proposal(co, state, metrics, signed_proposal).await?;

        return Ok(());
    }

    debug_assert_eq!(proposal_height, consensus_height);

    // Queue messages if driver is not initialized.
    // Process messages received for the current height.
    // Drop all others.
    if state.driver.round() == Round::Nil {
        debug!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            "Received proposal at round -1, queuing for later"
        );

        buffer_proposal(co, state, metrics, signed_proposal).await?;

        return Ok(());
    }

    if !verify_signed_proposal(co, state, &signed_proposal).await? {
        return Ok(());
    }

    info!(
        consensus.height = %consensus_height,
        consensus.round = %consensus_round,
        proposal.height = %proposal_height,
        proposal.round = %proposal_round,
        proposal.msg = %PrettyProposal::<Ctx>(&signed_proposal.message),
        proposer = %proposer_address,
        "Received proposal"
    );

    // Store the proposal in the full proposal keeper. The keeper answers whether it took
    // the proposal: it takes none for a height, round and value id it already holds a
    // proposal for (`FullProposalKeeper::store_new_proposal`).
    let newly_stored = state
        .full_proposal_keeper
        .store_new_proposal(signed_proposal.clone());

    // If consensus runs in a mode where it publishes proposals over the network,
    // we need to persist in the Write-Ahead Log before we actually send it over the network.
    //
    // HK: the proposal is written when the keeper took it, and only then. The log then holds
    // one entry for each proposal this handler stored, in the order they were stored, which
    // is what a replay needs to store them again. A proposal the keeper already holds is not
    // written a second time, however often it is delivered and under whatever signature: the
    // keeper keeps the copy it holds, and a replay of a second entry would store nothing.
    // Everything below is done for every delivery alike.
    if newly_stored && state.params.value_payload.include_proposal() {
        perform!(
            co,
            Effect::WalAppend(
                signed_proposal.height(),
                WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(signed_proposal.clone())),
                Default::default()
            )
        );
    }

    if state.params.value_payload.proposal_only() {
        // TODO - pass the received value up to the host that will verify and give back validity and extension.
        // Currently starknet Context defines value as BlockHash, we need a PoC app for this.
        let new_value = ProposedValue {
            height: signed_proposal.height(),
            round: signed_proposal.round(),
            valid_round: signed_proposal.pol_round(),
            proposer: signed_proposal.validator_address().clone(),
            value: signed_proposal.value().clone(),
            validity: Validity::Valid,
        };

        state.store_value(&new_value);
    }

    if let Some(full_proposal) = state.full_proposal_at_round_and_value(
        &proposal_height,
        proposal_round,
        signed_proposal.value(),
    ) {
        let proposal = full_proposal.proposal.clone();
        let validity = full_proposal.validity;

        // HK: the value of this node's OWN signed proposal goes to the host when that proposal
        // reaches consensus as an input: read back from the WAL at a start, or returned by a
        // peer. The engine holds the value (the WAL keeps a value before the proposal that
        // carries it is signed), while the host's store of values lives in memory: after a
        // start the host needs the value again, so that a decision on it commits.
        //
        // The rule, all three: the proposal's signer is this node's address; the mode is
        // `proposal-and-parts`; the pair (round, value id) is not yet in
        // `State::own_values_handed`. The pair is recorded with the hand-over, so the host is
        // called once per own proposal, height and run. A proposal signed in this run is
        // recorded where it is signed (`process_driver_output`, the `Propose` arm) and is
        // never handed back. Another seat's proposal whose value is held is not handed over
        // here: the own-address condition keeps this rule to the node's own proposals.
        //
        // The hand-over comes BEFORE the driver input below: the host is given the value
        // ahead of every vote and decision that input leads to.
        //
        // When the host answers, its proposed value arrives through `on_proposed_value`. The
        // value is held, so nothing is written to the WAL, and the driver receives this same
        // Proposal a second time. A Proposal in step Prevote or later is no transition of the
        // round state machine, and one for a round other than the driver's is no input to that
        // machine at all: once the input below has led to this node's prevote, the second one
        // asks for no signature. It is the input the driver also receives whenever a peer
        // sends a proposal again. If the host does not answer, nothing follows.
        if proposer_address == state.address()
            && state.params.value_payload.include_proposal()
            && state.params.value_payload.include_parts()
            && state
                .own_values_handed
                .insert((proposal_round, signed_proposal.value().id()))
        {
            perform!(
                co,
                Effect::VerifiedProposal(signed_proposal.clone(), Default::default())
            );
        }

        apply_driver_input(
            co,
            state,
            metrics,
            DriverInput::Proposal(proposal, validity),
        )
        .await?;
    } else {
        // HK (v0.19.12): hand the value of this VERIFIED proposal to the host.
        //
        // The HashKinetics proposal message carries the whole value (the batch bytes) and the
        // signature just checked covers it (the same verification refuses a proposal whose
        // id is not the hash of those bytes). In `proposal-and-parts` mode the value of a
        // verified proposal is handed to the host from here, as `Effect::VerifiedProposal`
        // below. If the host keeps the value, it answers with a proposed value, which
        // arrives through `on_proposed_value`, the same handler a reassembled stream's
        // value goes through; if not, it does not answer. That handler writes the value
        // to the WAL when it completes this proposal, so a replay feeds the proposal and
        // its value in the order they were processed.
        //
        // Only when no value is held for the proposal (our own proposals and re-proposals of
        // a value already held form a full proposal above, where the rule for this node's own
        // proposals is), and never in `proposal-only` mode (handled above) or `parts-only`
        // mode (its proposals are synthesized, not signed).
        if state.params.value_payload.include_proposal()
            && state.params.value_payload.include_parts()
        {
            perform!(
                co,
                Effect::VerifiedProposal(signed_proposal.clone(), Default::default())
            );
        }

        debug!(
            proposal.height = %proposal_height,
            proposal.round = %proposal_round,
            "No full proposal for this round yet, stored proposal for later"
        );
    }

    Ok(())
}

/// v0.19.10 (HK): buffer a proposal for a later height (or for the current height before the
/// driver has started) only after its signature verifies under the scheduled proposer's current
/// key. `State::buffer_admission` first confines it to the window, to a defined round, to the
/// proposer `select_proposer` names for (height, round) and to a free slot, so a frame that
/// cannot matter costs nothing; a verification costs milliseconds per MiB of value, bounded by
/// what the wire delivers. Until v0.19.10 every frame was buffered unverified and without limit.
async fn buffer_proposal<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    signed_proposal: SignedProposal<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let height = signed_proposal.height();
    let input = Input::Proposal(signed_proposal);
    match state.buffer_admission(&height, &input) {
        BufferAdmission::Drop => state.note_buffer_drop(&height),
        BufferAdmission::Admit => state.buffer_input(height, input, metrics),
        BufferAdmission::Verify(validator) => {
            let Input::Proposal(proposal) = &input else {
                return Ok(());
            };
            let signed_msg = proposal.clone().map(ConsensusMsg::Proposal);
            if verify_signature(co, signed_msg, &validator).await? {
                state.buffer_verified(height, input, metrics);
            } else {
                state.note_buffer_drop(&height);
            }
        }
    }

    Ok(())
}

pub async fn verify_signed_proposal<Ctx>(
    co: &Co<Ctx>,
    state: &State<Ctx>,
    signed_proposal: &SignedProposal<Ctx>,
) -> Result<bool, Error<Ctx>>
where
    Ctx: Context,
{
    let consensus_height = state.height();
    let proposal_height = signed_proposal.height();
    let proposal_round = signed_proposal.round();
    let proposer_address = signed_proposal.validator_address();

    assert_eq!(proposal_height, consensus_height);

    let validator_set = state.validator_set();

    let Some(proposer) = validator_set.get_by_address(proposer_address) else {
        warn!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            proposer = %proposer_address,
            "Received proposal from unknown validator"
        );

        return Ok(false);
    };

    let expected_proposer = state.get_proposer(proposal_height, proposal_round);

    if expected_proposer != proposer_address {
        warn!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            proposer = %proposer_address,
            expected = %expected_proposer,
            "Received proposal from a non-proposer"
        );

        return Ok(false);
    };

    let signed_msg = signed_proposal.clone().map(ConsensusMsg::Proposal);
    if !verify_signature(co, signed_msg, proposer).await? {
        warn!(
            consensus.height = %consensus_height,
            proposal.height = %proposal_height,
            proposer = %proposer_address,
            "Received invalid signature for proposal: {}",
            PrettyProposal::<Ctx>(&signed_proposal.message)
        );

        return Ok(false);
    }

    Ok(true)
}
