//! The consensus↔application message loop — mirrors the engine example's app.rs,
//! driving HkApp (which drives the verified hk-state chain).

use eyre::eyre;
use tracing::{debug, error, info, warn};

use malachitebft_app_channel::app::engine::host::Next;
use malachitebft_app_channel::app::types::core::Round;
use malachitebft_app_channel::app::types::LocallyProposedValue;
use malachitebft_app_channel::{AppMsg, Channels, NetworkMsg};

use hk_consensus::HkContext;

use crate::codec::HkCodec;
use crate::state::HkApp;

pub async fn run(state: &mut HkApp, channels: &mut Channels<HkContext>) -> eyre::Result<()> {
    use malachitebft_codec::Codec;

    while let Some(msg) = channels.consensus.recv().await {
        match msg {
            AppMsg::ConsensusReady { reply, .. } => {
                let start_height = state.start_height();
                info!(%start_height, "Consensus is ready");
                if reply.send((start_height, state.validator_set())).is_err() {
                    error!("Failed to send ConsensusReady reply");
                }
            }

            AppMsg::StartedRound { height, round, proposer, role: _, reply_value } => {
                info!(%height, %round, %proposer, "Started round");
                state.current_height = height;
                state.current_round = round;
                state.current_proposer = Some(proposer);

                let undecided = state.undecided_at(height, round);
                if reply_value.send(undecided).is_err() {
                    error!("Failed to send StartedRound reply");
                }
            }

            AppMsg::GetValue { height, round, timeout, reply } => {
                info!(%height, %round, "Consensus requests a value to propose");

                // R15b: the block-time floor — a round-0 proposer waits out the remainder of
                // `HK_MIN_BLOCK_INTERVAL_MS` since its last commit before it builds (clamped
                // to half the propose timeout; rounds > 0 never wait).
                let wait = state.propose_wait(round, timeout);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }

                let proposal = match state.previously_built(height, round) {
                    Some(p) => {
                        info!(value = %p.value.id(), "Re-using previously built value");
                        p
                    }
                    None => state.propose_value(height, round),
                };

                if reply.send(proposal.clone()).is_err() {
                    error!("Failed to send GetValue reply");
                }

                for stream_message in state.stream_proposal(proposal, Round::Nil) {
                    channels
                        .network
                        .send(NetworkMsg::PublishProposalPart(stream_message))
                        .await?;
                }
            }

            AppMsg::ExtendVote { reply, .. } => {
                if reply.send(None).is_err() {
                    error!("Failed to send ExtendVote reply");
                }
            }

            AppMsg::VerifyVoteExtension { reply, .. } => {
                if reply.send(Ok(())).is_err() {
                    error!("Failed to send VerifyVoteExtension reply");
                }
            }

            AppMsg::ReceivedProposalPart { from, part, reply } => {
                // v0.19.12: a received proposal's value is taken from the signed proposal
                // (`ReceivedVerifiedProposal` below), which carries the same bytes under
                // a signature the engine has checked. The parts are dropped on arrival:
                // nothing is buffered, reassembled or stored, and the engine is answered
                // `None`. This node still SENDS its own proposals as streams, for seats on
                // older releases.
                debug!(%from, sequence = %part.sequence, "Proposal part ignored: values come from signed proposals");
                if reply.send(None).is_err() {
                    error!("Failed to send ReceivedProposalPart reply");
                }
            }

            AppMsg::ReceivedVerifiedProposal { height, round, valid_round, proposer, value, reply } => {
                // v0.19.12: the engine verified this proposal under the scheduled
                // proposer's key (the signature, and that the id is the hash of the bytes) and
                // has no value for it yet. The proposal carries the whole batch and the
                // signature covers it. The engine writes the answer to its WAL.
                // v0.19.13: the answer is a value the host votes for, or `None`. A value the
                // host keeps but does not vote for is answered `None` like one it does not keep
                // (state.rs `received_verified_proposal`): the engine is handed no value for
                // that proposal, and the line below is written only for a value it is handed.
                let proposed_value =
                    state.received_verified_proposal(height, round, valid_round, proposer, value);
                if let Some(v) = &proposed_value {
                    info!(%height, %round, %proposer, value = %v.value.id(), "Value taken from the signed proposal");
                }
                if reply.send(proposed_value).is_err() {
                    error!("Failed to send ReceivedVerifiedProposal reply");
                }
            }

            AppMsg::Decided { certificate, extensions, reply } => {
                info!(
                    height = %certificate.height,
                    round = %certificate.round,
                    value = %certificate.value_id,
                    "Consensus decided — committing to the chain"
                );

                // v0.19.13: named here, before the certificate moves into `commit`.
                let decided_height = certificate.height;
                let decided_value = certificate.value_id;

                // v0.19.14: `commit` closes the height in this seat's sign record before it
                // does anything else: the seat signs nothing more for a decided height,
                // whether the commit below succeeds or the height is started again.
                match state.commit(certificate, extensions) {
                    Ok(()) => {
                        state.note_decided();
                        if reply
                            .send(Next::Start(state.current_height, state.validator_set()))
                            .is_err()
                        {
                            error!("Failed to send Decided reply");
                        }
                    }
                    Err(e) => {
                        let height = state.current_height;
                        // v0.19.13: the decided value did not commit. A value the store holds
                        // is remembered as refused for this height (the host does not hand it
                        // to the engine again when a round starts or when its proposal
                        // arrives, and does not serve the stored copy as its own proposal),
                        // and the height restarts after a wait that grows with each
                        // consecutive failure at this height, up to a cap
                        // (`state::restart_wait`). The node restarts the height, gets the
                        // value again through the sync arm, and tries the commit again.
                        // v0.19.14: it casts no vote and makes no proposal at this height
                        // meanwhile (`commit` closed the sign record for it).
                        let (failures, wait) = state.note_commit_failed(decided_height, decided_value);
                        error!(
                            %e,
                            %height,
                            value = %decided_value,
                            failures,
                            wait_ms = wait.as_millis() as u64,
                            "Commit failed — restarting height after the wait"
                        );
                        tokio::time::sleep(wait).await;
                        if reply
                            .send(Next::Restart(height, state.validator_set()))
                            .is_err()
                        {
                            error!("Failed to send Decided restart reply");
                        }
                    }
                }
            }

            AppMsg::ProcessSyncedValue { height, round, proposer, value_bytes, reply } => {
                info!(%height, %round, "Processing synced value");

                match HkCodec.decode(value_bytes) {
                    Ok(decoded) => {
                        let decoded: hk_consensus::HkValue = decoded;
                        // v0.19.10 (the VZ-2 review): a synced value's id is the hash of its
                        // bytes, recomputed HERE — never the id carried inside the wire value.
                        // The commit certificate signs the id, and the engine compares the
                        // value's id with the certificate's; until v0.19.10 that comparison
                        // read the carried field, so a sync peer answering our request could
                        // bind arbitrary bytes to a valid certificate. Rebuilding the value
                        // from its bytes makes the certificate bind the bytes.
                        let value = hk_consensus::HkValue::new(decoded.txs.clone());
                        if value.id != decoded.id {
                            error!(
                                %height, %round, carried = %decoded.id, actual = %value.id,
                                "synced value carries an id that is not the hash of its bytes — refusing"
                            );
                            if reply.send(None).is_err() {
                                error!("Failed to send ProcessSyncedValue reply");
                            }
                        } else {
                            let proposed = malachitebft_app_channel::app::types::ProposedValue {
                                height,
                                round,
                                valid_round: Round::Nil,
                                proposer,
                                value,
                                validity: malachitebft_app_channel::app::types::core::Validity::Valid,
                            };
                            state.store_undecided(proposed.clone());
                            if reply.send(Some(proposed)).is_err() {
                                error!("Failed to send ProcessSyncedValue reply");
                            }
                        }
                    }
                    Err(e) => {
                        error!(%e, "Failed to decode synced value");
                        if reply.send(None).is_err() {
                            error!("Failed to send ProcessSyncedValue reply");
                        }
                    }
                }
            }

            AppMsg::GetDecidedValue { height, reply } => {
                // R10 v2: RAM window first, then the on-disk block log.
                let raw = state.decided_value(height.as_u64());
                if reply.send(raw).is_err() {
                    error!("Failed to send GetDecidedValue reply");
                }
            }

            AppMsg::GetHistoryMinHeight { reply } => {
                if reply.send(state.earliest_height()).is_err() {
                    error!("Failed to send GetHistoryMinHeight reply");
                }
            }

            AppMsg::RestreamProposal { height, round, valid_round, address, value_id } => {
                info!(%height, %round, %valid_round, "Restreaming proposal");

                // v0.19.12: the value is looked up by id under every round of the height, as
                // `commit` does. It is stored under the round of the proposal that first
                // delivered it. A later re-proposal of the same value is completed inside the
                // engine, without the host being asked, when the engine holds the value for
                // its valid round, so the value can be held under an earlier round than
                // either round named here. When it is found, the stream below is built from
                // it for this round; when it is not, nothing is sent and the miss is logged.
                match state.find_undecided_in_height(height, value_id) {
                    Some(p) => {
                        let lpv = LocallyProposedValue { height, round, value: p.value };
                        // v0.19.12: the stream names the proposer who signed the proposal (this
                        // node for its own re-proposal, the original seat otherwise), which is
                        // what seats on older releases expect of a stream.
                        for stream_message in crate::state::proposal_stream(lpv, valid_round, address) {
                            channels
                                .network
                                .send(NetworkMsg::PublishProposalPart(stream_message))
                                .await?;
                        }
                    }
                    None => {
                        warn!(%height, %round, %valid_round, value = %value_id, "Restream asked for a value this node does not hold: no stream sent");
                    }
                }
            }
        }
    }

    Err(eyre!("Consensus channel closed unexpectedly"))
}
