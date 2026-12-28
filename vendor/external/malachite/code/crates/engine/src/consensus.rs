use core::fmt;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_recursion::async_recursion;
use async_trait::async_trait;
use derive_where::derive_where;
use eyre::eyre;
use ractor::{Actor, ActorProcessingErr, ActorRef, RpcReplyPort};
use tokio::time::Instant;
use tracing::{debug, error, error_span, info, warn};

use malachitebft_codec as codec;
use malachitebft_config::{ConsensusConfig, TimeoutConfig};
use malachitebft_core_consensus::util::pretty::{PrettyProposal, PrettyVote};
use malachitebft_core_consensus::{
    Effect, LivenessMsg, PeerId, Resumable, Resume, SignedConsensusMsg, VoteExtensionError,
};
use malachitebft_core_types::{
    Context, Height, Proposal, Round, Timeout, TimeoutKind, ValidatorSet, Validity, Value, ValueId,
    ValueOrigin, ValueResponse as CoreValueResponse, Vote, VoteType,
};
use malachitebft_metrics::Metrics;
use malachitebft_signing::{SigningProvider, SigningProviderExt};
use malachitebft_sync::{
    self as sync, HeightStartType, OutboundRequestId, Response, ValueResponse,
};

use crate::host::{HostMsg, HostRef, LocallyProposedValue, Next, ProposedValue};
use crate::network::{NetworkEvent, NetworkMsg, NetworkRef};
use crate::sync::Msg as SyncMsg;
use crate::sync::SyncRef;
use crate::util::events::{Event, TxEvent};
use crate::util::msg_buffer::MessageBuffer;
use crate::util::streaming::StreamMessage;
use crate::util::timers::{TimeoutElapsed, TimerScheduler};
use crate::wal::{Msg as WalMsg, WalEntry, WalRef};

pub use malachitebft_core_consensus::Error as ConsensusError;
pub use malachitebft_core_consensus::Params as ConsensusParams;
pub use malachitebft_core_consensus::State as ConsensusState;

pub mod state_dump;
use state_dump::StateDump;

/// Codec for consensus messages.
///
/// This trait is automatically implemented for any type that implements:
/// - [`codec::Codec<Ctx::ProposalPart>`]
/// - [`codec::Codec<SignedConsensusMsg<Ctx>>`]
/// - [`codec::Codec<PolkaCertificate<Ctx>>`]
/// - [`codec::Codec<StreamMessage<Ctx::ProposalPart>>`]
pub trait ConsensusCodec<Ctx>
where
    Ctx: Context,
    Self: codec::Codec<Ctx::ProposalPart>,
    Self: codec::Codec<SignedConsensusMsg<Ctx>>,
    Self: codec::Codec<LivenessMsg<Ctx>>,
    Self: codec::Codec<StreamMessage<Ctx::ProposalPart>>,
{
}

impl<Ctx, Codec> ConsensusCodec<Ctx> for Codec
where
    Ctx: Context,
    Self: codec::Codec<Ctx::ProposalPart>,
    Self: codec::Codec<SignedConsensusMsg<Ctx>>,
    Self: codec::Codec<LivenessMsg<Ctx>>,
    Self: codec::Codec<StreamMessage<Ctx::ProposalPart>>,
{
}

pub type ConsensusRef<Ctx> = ActorRef<Msg<Ctx>>;

pub struct Consensus<Ctx>
where
    Ctx: Context,
{
    ctx: Ctx,
    params: ConsensusParams<Ctx>,
    consensus_config: ConsensusConfig,
    signing_provider: Box<dyn SigningProvider<Ctx>>,
    network: NetworkRef<Ctx>,
    host: HostRef<Ctx>,
    wal: WalRef<Ctx>,
    sync: Option<SyncRef<Ctx>>,
    metrics: Metrics,
    tx_event: TxEvent<Ctx>,
    span: tracing::Span,
}

pub type ConsensusMsg<Ctx> = Msg<Ctx>;

#[derive_where(Debug)]
pub enum Msg<Ctx: Context> {
    /// Start consensus for the given height with the given validator set
    StartHeight(Ctx::Height, Ctx::ValidatorSet),

    /// Received an event from the gossip layer
    NetworkEvent(NetworkEvent<Ctx>),

    /// A timeout has elapsed
    TimeoutElapsed(TimeoutElapsed<Timeout>),

    /// The proposal builder has built a value and can be used in a new proposal consensus message
    ProposeValue(LocallyProposedValue<Ctx>),

    /// Received and assembled the full value proposed by a validator
    ReceivedProposedValue(ProposedValue<Ctx>, ValueOrigin),

    /// Instructs consensus to restart at a given height with the given validator set.
    ///
    /// On this input consensus resets the Write-Ahead Log.
    ///
    /// # Warning
    /// This operation should be used with extreme caution as it can lead to safety violations:
    /// 1. The application must clean all state associated with the height for which commit has failed
    /// 2. Since consensus resets its write-ahead log, the node may equivocate on proposals and votes
    ///    for the restarted height, potentially violating protocol safety
    RestartHeight(Ctx::Height, Ctx::ValidatorSet),

    /// Request to dump the current consensus state
    DumpState(RpcReplyPort<StateDump<Ctx>>),

    /// Process (i.e., verify commit certificate) the values of a sync response.
    ProcessSyncResponse(OutboundRequestId, PeerId, Response<Ctx>),
}

impl<Ctx: Context> fmt::Display for Msg<Ctx> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Msg::StartHeight(height, _) => write!(f, "StartHeight(height={height})"),
            Msg::NetworkEvent(event) => match event {
                NetworkEvent::Proposal(_, proposal) => write!(
                    f,
                    "NetworkEvent(Proposal height={} round={})",
                    proposal.height(),
                    proposal.round()
                ),
                NetworkEvent::ProposalPart(_, part) => {
                    write!(f, "NetworkEvent(ProposalPart sequence={})", part.sequence)
                }
                NetworkEvent::Vote(_, vote) => write!(
                    f,
                    "NetworkEvent(Vote height={} round={})",
                    vote.height(),
                    vote.round()
                ),
                _ => write!(f, "NetworkEvent"),
            },
            Msg::TimeoutElapsed(timeout) => write!(f, "TimeoutElapsed({})", timeout.display_key()),
            Msg::ProposeValue(value) => write!(
                f,
                "ProposeValue(height={} round={})",
                value.height, value.round
            ),
            Msg::ReceivedProposedValue(value, origin) => write!(
                f,
                "ReceivedProposedValue(height={} round={} origin={origin:?})",
                value.height, value.round
            ),
            Msg::RestartHeight(height, _) => write!(f, "RestartHeight(height={height})"),
            Msg::DumpState(_) => write!(f, "DumpState"),
            Msg::ProcessSyncResponse(request_id, peer_id, _) => write!(
                f,
                "ProcessSyncResponse(request_id={request_id}, peer_id={peer_id})"
            ),
        }
    }
}

impl<Ctx: Context> From<NetworkEvent<Ctx>> for Msg<Ctx> {
    fn from(event: NetworkEvent<Ctx>) -> Self {
        Self::NetworkEvent(event)
    }
}

type ConsensusInput<Ctx> = malachitebft_core_consensus::Input<Ctx>;

impl<Ctx: Context> From<TimeoutElapsed<Timeout>> for Msg<Ctx> {
    fn from(msg: TimeoutElapsed<Timeout>) -> Self {
        Msg::TimeoutElapsed(msg)
    }
}

type Timers = TimerScheduler<Timeout>;

/// HK: the sum of the three step timeouts of `config`: propose, prevote and precommit.
pub fn step_timeouts_sum(config: &TimeoutConfig) -> Duration {
    config.timeout_propose + config.timeout_prevote + config.timeout_precommit
}

/// HK: how long a rebroadcast timeout runs.
///
/// `running` holds the step timeouts of the height in progress: each one grows by its delta
/// whenever a timeout of its step elapses, and all go back to the configured values when a
/// height starts. `configured` holds the step timeouts as the node's configuration gives them.
///
/// While `vote_owed` is true (the signer has still to sign a prevote or a precommit of the
/// round in progress, see [`OwedVotes`]), the duration is the sum of the three CONFIGURED step
/// timeouts: a seat that owes a vote is asked for its signature again at a constant interval,
/// however many step timeouts of the height have elapsed. Otherwise the duration is the sum of
/// the three running step timeouts.
///
/// The rule sits here, in one function of plain values, and the `ScheduleTimeout` effect is
/// the only place that starts a rebroadcast timer: every rebroadcast timer is given its
/// duration by this function.
pub fn rebroadcast_duration(
    running: &TimeoutConfig,
    configured: &TimeoutConfig,
    vote_owed: bool,
) -> Duration {
    if vote_owed {
        step_timeouts_sum(configured)
    } else {
        step_timeouts_sum(running)
    }
}

/// HK: which of this node's own votes of the round in progress its signer has still to sign.
///
/// One flag per vote type. A flag is set when the last request for the signature of a vote of
/// that type was answered without a signature, and cleared when such a request is answered
/// with one; both are cleared when all timeouts are cancelled, which the consensus core asks
/// for whenever a round or a height starts. So a set flag always speaks of the round in
/// progress. A flag is also cleared once the core keeps the vote no more
/// ([`OwedVotes::core_keeps`]): the core lets a vote go without a request to the signer when
/// nothing more is signed for it. A proposal sets no flag: the core keeps no proposal without
/// a signature.
///
/// In memory only. The flags choose the duration of the rebroadcast timeout
/// ([`rebroadcast_duration`]) and nothing else: whether a signature is given is the signer's
/// decision at every request.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OwedVotes {
    prevote: bool,
    precommit: bool,
}

impl OwedVotes {
    /// The signer answered a request for the signature of a vote of type `vote_type`;
    /// `signed` says whether it gave the signature. Only the flag of that type changes.
    pub fn asked(&mut self, vote_type: VoteType, signed: bool) {
        match vote_type {
            VoteType::Prevote => self.prevote = !signed,
            VoteType::Precommit => self.precommit = !signed,
        }
    }

    /// All timeouts were cancelled (a round or a height starts): no vote is owed.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// The consensus core says which votes it keeps without a signature, after an input
    /// was processed: `prevote_kept` for a prevote, `precommit_kept` for a precommit. The
    /// flag of a vote the core keeps no more is cleared: no signature is asked for that
    /// vote again, so it is not owed. No flag is set here: a flag is set only by a request
    /// that was answered without a signature ([`OwedVotes::asked`]).
    pub fn core_keeps(&mut self, prevote_kept: bool, precommit_kept: bool) {
        self.prevote &= prevote_kept;
        self.precommit &= precommit_kept;
    }

    /// The signer has still to sign a prevote of the round in progress.
    pub fn prevote(&self) -> bool {
        self.prevote
    }

    /// The signer has still to sign a precommit of the round in progress.
    pub fn precommit(&self) -> bool {
        self.precommit
    }

    /// The signer has still to sign a prevote or a precommit of the round in progress.
    pub fn any(&self) -> bool {
        self.prevote || self.precommit
    }
}

/// The step timeouts of the height in progress (the running values).
pub struct Timeouts {
    config: TimeoutConfig,
}

impl Timeouts {
    pub fn new(config: TimeoutConfig) -> Self {
        Self { config }
    }

    fn reset(&mut self, config: TimeoutConfig) {
        self.config = config;
    }

    fn duration_for(&self, step: TimeoutKind) -> Duration {
        match step {
            TimeoutKind::Propose => self.config.timeout_propose,
            TimeoutKind::Prevote => self.config.timeout_prevote,
            TimeoutKind::Precommit => self.config.timeout_precommit,
            TimeoutKind::Rebroadcast => step_timeouts_sum(&self.config),
        }
    }

    /// HK: how long a rebroadcast timeout that is scheduled now runs: [`rebroadcast_duration`]
    /// over this height's running step timeouts.
    pub fn rebroadcast_duration(&self, configured: &TimeoutConfig, vote_owed: bool) -> Duration {
        rebroadcast_duration(&self.config, configured, vote_owed)
    }

    pub fn increase_timeout(&mut self, step: TimeoutKind) {
        let c = &mut self.config;
        match step {
            TimeoutKind::Propose => c.timeout_propose += c.timeout_propose_delta,
            TimeoutKind::Prevote => c.timeout_prevote += c.timeout_prevote_delta,
            TimeoutKind::Precommit => c.timeout_precommit += c.timeout_precommit_delta,
            TimeoutKind::Rebroadcast => {
                c.timeout_rebroadcast +=
                    c.timeout_propose_delta + c.timeout_prevote_delta + c.timeout_precommit_delta
            }
        };
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Unstarted,
    Ready,
    Running,
    Recovering,
}

/// Maximum number of messages to buffer while consensus is
/// in the `Unstarted` or `Recovering` phase
const MAX_BUFFER_SIZE: usize = 1024;

pub struct State<Ctx: Context> {
    /// Scheduler for timers
    timers: Timers,

    /// Timeouts configuration
    timeouts: Timeouts,

    /// HK: the votes of the round in progress that this node's signer has still to sign.
    /// While one is owed, the rebroadcast timeout runs for a constant duration.
    owed_votes: OwedVotes,

    /// The state of the consensus state machine
    consensus: ConsensusState<Ctx>,

    /// The set of peers we are connected to.
    connected_peers: BTreeSet<PeerId>,

    /// The current phase
    phase: Phase,

    /// A buffer of messages that were received while
    /// consensus was `Unstarted` or in the `Recovering` phase
    msg_buffer: MessageBuffer<Ctx>,
}

impl<Ctx> State<Ctx>
where
    Ctx: Context,
{
    pub fn height(&self) -> Ctx::Height {
        self.consensus.height()
    }

    fn set_phase(&mut self, phase: Phase) {
        if self.phase != phase {
            info!(prev = ?self.phase, new = ?phase, "Phase transition");
            self.phase = phase;
        }
    }
}

struct HandlerState<'a> {
    phase: Phase,
    timers: &'a mut Timers,
    timeouts: &'a mut Timeouts,
    owed_votes: &'a mut OwedVotes,
}

impl<Ctx> Consensus<Ctx>
where
    Ctx: Context,
{
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        ctx: Ctx,
        params: ConsensusParams<Ctx>,
        consensus_config: ConsensusConfig,
        signing_provider: Box<dyn SigningProvider<Ctx>>,
        network: NetworkRef<Ctx>,
        host: HostRef<Ctx>,
        wal: WalRef<Ctx>,
        sync: Option<SyncRef<Ctx>>,
        metrics: Metrics,
        tx_event: TxEvent<Ctx>,
        span: tracing::Span,
    ) -> Result<ActorRef<Msg<Ctx>>, ractor::SpawnErr> {
        let node = Self {
            ctx,
            params,
            consensus_config,
            signing_provider,
            network,
            host,
            wal,
            sync,
            metrics,
            tx_event,
            span,
        };

        let (actor_ref, _) = Actor::spawn(None, node, ()).await?;
        Ok(actor_ref)
    }

    async fn process_input(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        input: ConsensusInput<Ctx>,
    ) -> Result<(), ConsensusError<Ctx>> {
        let result: Result<(), ConsensusError<Ctx>> = malachitebft_core_consensus::process!(
            input: input,
            state: &mut state.consensus,
            metrics: &self.metrics,
            with: effect => {
                let handler_state = HandlerState {
                    phase: state.phase,
                    timers: &mut state.timers,
                    timeouts: &mut state.timeouts,
                    owed_votes: &mut state.owed_votes,
                };

                self.handle_effect(myself, handler_state, effect).await
            }
        );

        // HK: the core lets a vote it kept without a signature go, with no request to the
        // signer, when nothing more is signed for it (its height is decided, its round is
        // over, or the precommit of its round is signed). Such a vote is owed no more, so
        // its flag is cleared here, after every input, whatever the input came to: the
        // rebroadcast timeouts scheduled from here on run for their running duration again.
        state.owed_votes.core_keeps(
            state.consensus.unsigned_prevote.is_some(),
            state.consensus.unsigned_precommit.is_some(),
        );

        result
    }

    #[async_recursion]
    async fn process_buffered_msgs(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        is_restart: bool,
    ) {
        if state.msg_buffer.is_empty() {
            return;
        }

        if is_restart {
            state.msg_buffer = MessageBuffer::new(MAX_BUFFER_SIZE);
        }

        info!(count = %state.msg_buffer.len(), "Replaying buffered messages");

        while let Some(msg) = state.msg_buffer.pop() {
            debug!("Replaying buffered message: {msg}");

            if let Err(e) = self.handle_msg(myself.clone(), state, msg).await {
                error!("Error when handling buffered message: {e:?}");
            }
        }
    }

    async fn handle_msg(
        &self,
        myself: ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        msg: Msg<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        let is_restart = matches!(msg, Msg::RestartHeight(_, _));

        match msg {
            Msg::StartHeight(height, validator_set) | Msg::RestartHeight(height, validator_set) => {
                // Check that the validator set is not empty
                if validator_set.count() == 0 {
                    return Err(eyre!("Validator set for height {height} is empty").into());
                }

                self.tx_event
                    .send(|| Event::StartedHeight(height, is_restart));

                // Fetch entries from the WAL or reset the WAL if this is a restart
                let wal_entries = if is_restart {
                    self.wal_reset(height).await?;
                    vec![]
                } else {
                    self.wal_fetch(height).await?
                };

                if !wal_entries.is_empty() {
                    // Set the phase to `Recovering` while we replay the WAL
                    state.set_phase(Phase::Recovering);
                }

                // Start consensus for the given height
                let result = self
                    .process_input(
                        &myself,
                        state,
                        ConsensusInput::StartHeight(height, validator_set, is_restart),
                    )
                    .await;

                if let Err(e) = result {
                    error!(%height, "Error when starting height: {e}");
                }

                // Notify the sync actor that we have started a new height
                if let Some(sync) = &self.sync {
                    let start_type = HeightStartType::from_is_restart(is_restart);

                    if let Err(e) = sync.cast(SyncMsg::StartedHeight(height, start_type)) {
                        error!(%height, "Error when notifying sync of started height: {e}")
                    }
                }

                if !wal_entries.is_empty() {
                    self.wal_replay(&myself, state, height, wal_entries).await;
                }

                // Set the phase to `Running` now that we have replayed the WAL
                state.set_phase(Phase::Running);

                // Process any buffered messages, now that we are in the `Running` phase
                self.process_buffered_msgs(&myself, state, is_restart).await;

                Ok(())
            }

            Msg::ProposeValue(value) => {
                let result = self
                    .process_input(&myself, state, ConsensusInput::Propose(value.clone()))
                    .await;

                if let Err(e) = result {
                    error!(
                        height = %value.height, round = %value.round,
                        "Error when processing ProposeValue message: {e}"
                    );
                }

                self.tx_event.send(|| Event::ProposedValue(value));

                Ok(())
            }

            Msg::NetworkEvent(event) => {
                match event {
                    NetworkEvent::Listening(address) => {
                        info!(%address, "Listening");

                        if state.phase == Phase::Unstarted {
                            state.set_phase(Phase::Ready);

                            self.host.call_and_forward(
                                |reply_to| HostMsg::ConsensusReady { reply_to },
                                &myself,
                                |(height, validator_set)| {
                                    ConsensusMsg::StartHeight(height, validator_set)
                                },
                                None,
                            )?;
                        }
                    }

                    NetworkEvent::PeerConnected(peer_id) => {
                        if !state.connected_peers.insert(peer_id) {
                            // We already saw that peer, ignoring...
                            return Ok(());
                        }

                        info!(%peer_id, "Connected to peer");

                        let validator_set = state.consensus.validator_set();
                        let connected_peers = state.connected_peers.len();
                        let total_peers = validator_set.count().saturating_sub(1);

                        debug!(connected = %connected_peers, total = %total_peers, "Connected to another peer");

                        self.metrics.connected_peers.inc();
                    }

                    NetworkEvent::PeerDisconnected(peer_id) => {
                        info!(%peer_id, "Disconnected from peer");

                        if state.connected_peers.remove(&peer_id) {
                            self.metrics.connected_peers.dec();
                        }
                    }

                    NetworkEvent::Vote(from, vote) => {
                        self.tx_event
                            .send(|| Event::Received(SignedConsensusMsg::Vote(vote.clone())));

                        if let Err(e) = self
                            .process_input(&myself, state, ConsensusInput::Vote(vote))
                            .await
                        {
                            error!(%from, "Error when processing vote: {e}");
                        }
                    }

                    NetworkEvent::Proposal(from, proposal) => {
                        self.tx_event.send(|| {
                            Event::Received(SignedConsensusMsg::Proposal(proposal.clone()))
                        });

                        if state.consensus.params.value_payload.parts_only() {
                            error!(%from, "Properly configured peer should never send proposal messages in BlockPart mode");
                            return Ok(());
                        }

                        if let Err(e) = self
                            .process_input(&myself, state, ConsensusInput::Proposal(proposal))
                            .await
                        {
                            error!(%from, "Error when processing proposal: {e}");
                        }
                    }

                    NetworkEvent::PolkaCertificate(from, certificate) => {
                        if let Err(e) = self
                            .process_input(
                                &myself,
                                state,
                                ConsensusInput::PolkaCertificate(certificate),
                            )
                            .await
                        {
                            error!(%from, "Error when processing polka certificate: {e}");
                        }
                    }

                    NetworkEvent::RoundCertificate(from, certificate) => {
                        if let Err(e) = self
                            .process_input(
                                &myself,
                                state,
                                ConsensusInput::RoundCertificate(certificate),
                            )
                            .await
                        {
                            error!(%from, "Error when processing round certificate: {e}");
                        }
                    }

                    NetworkEvent::ProposalPart(from, part) => {
                        if state.consensus.params.value_payload.proposal_only() {
                            error!(%from, "Properly configured peer should never send proposal part messages in Proposal mode");
                            return Ok(());
                        }

                        self.host
                            .call_and_forward(
                                |reply_to| HostMsg::ReceivedProposalPart {
                                    from,
                                    part,
                                    reply_to,
                                },
                                &myself,
                                move |value| {
                                    Msg::ReceivedProposedValue(value, ValueOrigin::Consensus)
                                },
                                None,
                            )
                            .map_err(|e| {
                                eyre!("Error when forwarding proposal parts to host: {e}")
                            })?;
                    }

                    _ => {}
                }

                Ok(())
            }

            Msg::TimeoutElapsed(elapsed) => {
                let Some(timeout) = state.timers.intercept_timer_msg(elapsed) else {
                    // Timer was cancelled or already processed, ignore
                    return Ok(());
                };

                if let Err(e) = self.timeout_elapsed(&myself, state, timeout).await {
                    error!("Error when processing TimeoutElapsed message: {e:?}");
                }

                Ok(())
            }

            Msg::ReceivedProposedValue(value, origin) => {
                self.tx_event
                    .send(|| Event::ReceivedProposedValue(value.clone(), origin));

                let result = self
                    .process_input(&myself, state, ConsensusInput::ProposedValue(value, origin))
                    .await;

                if let Err(e) = result {
                    error!("Error when processing ReceivedProposedValue message: {e}");
                }

                Ok(())
            }

            Msg::DumpState(reply_to) => {
                let dump = StateDump::new(&state.consensus);

                if let Err(e) = reply_to.send(dump) {
                    error!("Failed to reply with state dump: {e}");
                }

                Ok(())
            }

            Msg::ProcessSyncResponse(
                request_id,
                peer_id,
                sync::Response::ValueResponse(ValueResponse {
                    start_height,
                    values,
                }),
            ) => {
                debug!(%start_height, %request_id, "Received sync response for processing with {} values", values.len());

                if values.is_empty() {
                    error!(%start_height, %request_id, "Received empty value sync response");
                    return Ok(());
                };

                // Process values sequentially starting from the lowest height
                let mut height = start_height;
                for value in values.iter() {
                    if let Err(e) = self
                        .process_sync_response(&myself, state, peer_id, height, value)
                        .await
                    {
                        error!(%start_height, %height, %request_id, "Failed to process sync response:{e:?}");
                    }

                    height = height.increment();
                }

                Ok(())
            }
        }
    }

    async fn process_sync_response(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        peer: PeerId,
        height: <Ctx as Context>::Height,
        value: &malachitebft_sync::RawDecidedValue<Ctx>,
    ) -> Result<(), ActorProcessingErr>
    where
        Ctx: Context,
    {
        self.process_input(
            myself,
            state,
            ConsensusInput::SyncValueResponse(CoreValueResponse::new(
                peer,
                value.value_bytes.clone(),
                value.certificate.clone(),
            )),
        )
        .await
        .map_err(|e| {
            error!(%height, error = ?e, "Error when processing received synced block");
            e.into()
        })
    }

    async fn timeout_elapsed(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        timeout: Timeout,
    ) -> Result<(), ActorProcessingErr> {
        // Make sure the associated timer is cancelled
        state.timers.cancel(&timeout);

        // Increase the timeout for the next round
        state.timeouts.increase_timeout(timeout.kind);

        // Print debug information if the timeout is for a prevote or precommit
        if matches!(
            timeout.kind,
            TimeoutKind::Prevote | TimeoutKind::Precommit | TimeoutKind::Rebroadcast
        ) {
            info!(step = ?timeout.kind, "Timeout elapsed");
            state.consensus.print_state();
        }

        // Process the timeout event
        self.process_input(myself, state, ConsensusInput::TimeoutElapsed(timeout))
            .await?;

        Ok(())
    }

    async fn wal_reset(&self, height: Ctx::Height) -> Result<(), ActorProcessingErr> {
        let result = ractor::call!(self.wal, WalMsg::Reset, height);

        match result {
            Ok(Ok(())) => {
                // Success
            }
            Ok(Err(e)) => {
                error!("Resetting the WAL failed: {e}");
            }
            Err(e) => {
                error!("Failed to send Reset command to WAL actor: {e}");
            }
        }

        Ok(())
    }

    async fn wal_fetch(
        &self,
        height: Ctx::Height,
    ) -> Result<Vec<WalEntry<Ctx>>, ActorProcessingErr> {
        use crate::wal::LogCall;

        let result = ractor::call!(self.wal, WalMsg::StartedHeight, height);

        // The log answers with the entries of this height that can be read, in order, up
        // to the first one that cannot (it says so itself when it stops early). A log that
        // answers with an error could not be made ready: the height starts with nothing
        // from it and the node goes on. The operator is told at the first such answer
        // after a start that the log answered (one line and one count for a run of them:
        // `crate::wal::FaultEpisodes`), as for an entry that could not be written
        // (`wal_append`). A log that owes a restart answers the start of a height it has not taken
        // yet with that until the restart is done; its thread reports that restart, once, and
        // no line is added here. A log that does not answer is gone, and no height is
        // started without a log: the process ends.
        match crate::wal::log_call(result, &crate::wal::FETCH_FAULTS) {
            LogCall::Done(None) => {
                // Nothing to replay
                debug!(%height, "No WAL entries to replay");
                Ok(Default::default())
            }

            LogCall::Done(Some(entries)) => {
                info!("Found {} WAL entries", entries.len());

                Ok(entries)
            }

            LogCall::Fault { why, first } => {
                if first {
                    error!(
                        %height,
                        "the engine log could not be made ready for height {height}: {why}. The height \
                         starts with nothing from the log; the node goes on and follows the chain. This \
                         seat may sign nothing new at this height and signs again at the next one. Check \
                         the disk of the node's home, and leave the log and sign_record.bin in place: \
                         the sign record covers the safety part of a log fault when it was live for \
                         every signature of the height. Further heights that start this way are not \
                         logged until the log answers the start of a height"
                    );
                } else {
                    debug!(
                        %height,
                        "the engine log could not be made ready for height {height}: {why}"
                    );
                }

                self.tx_event
                    .send(|| Event::WalReplayError(Arc::new(why.into())));
                Ok(Default::default())
            }

            LogCall::Gone(why) => {
                crate::wal::end_process_without_log("the start of a height", &why)
            }
        }
    }

    async fn wal_replay(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
        height: Ctx::Height,
        entries: Vec<WalEntry<Ctx>>,
    ) {
        use SignedConsensusMsg::*;

        assert_eq!(state.phase, Phase::Recovering);

        info!("Replaying {} WAL entries", entries.len());

        if entries.is_empty() {
            return;
        }

        self.tx_event
            .send(|| Event::WalReplayBegin(height, entries.len()));

        // The lines below name each entry by its height, its round and the id of its value
        // (a timeout: by its step and its round): a value is never written out, whatever its
        // size, and neither is a signature.
        for entry in entries {
            self.tx_event.send(|| Event::WalReplayEntry(entry.clone()));

            match entry {
                WalEntry::ConsensusMsg(Vote(vote)) => {
                    info!("Replaying vote: {}", PrettyVote::<Ctx>(&vote.message));

                    if let Err(e) = self
                        .process_input(myself, state, ConsensusInput::Vote(vote))
                        .await
                    {
                        error!("Error when replaying vote: {e}");

                        self.tx_event
                            .send(|| Event::WalReplayError(Arc::new(e.into())));
                    }
                }

                WalEntry::ConsensusMsg(Proposal(proposal)) => {
                    info!(
                        "Replaying proposal: {}",
                        PrettyProposal::<Ctx>(&proposal.message)
                    );

                    if let Err(e) = self
                        .process_input(myself, state, ConsensusInput::Proposal(proposal))
                        .await
                    {
                        error!("Error when replaying Proposal: {e}");

                        self.tx_event
                            .send(|| Event::WalReplayError(Arc::new(e.into())));
                    }
                }

                WalEntry::Timeout(timeout) => {
                    info!("Replaying timeout: {timeout:?}");

                    if let Err(e) = self.timeout_elapsed(myself, state, timeout).await {
                        error!("Error when replaying TimeoutElapsed: {e}");

                        self.tx_event.send(|| Event::WalReplayError(Arc::new(e)));
                    }
                }

                WalEntry::ProposedValue(value) => {
                    info!(
                        "Replaying proposed value: {}",
                        crate::wal::ValueSummary(&value)
                    );

                    if let Err(e) = self
                        .process_input(
                            myself,
                            state,
                            ConsensusInput::ProposedValue(value, ValueOrigin::Consensus),
                        )
                        .await
                    {
                        error!("Error when replaying LocallyProposedValue: {e}");

                        self.tx_event
                            .send(|| Event::WalReplayError(Arc::new(e.into())));
                    }
                }
            }
        }

        self.tx_event.send(|| Event::WalReplayDone(state.height()));
    }

    fn get_value(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        height: Ctx::Height,
        round: Round,
        timeout: Duration,
    ) -> Result<(), ActorProcessingErr> {
        // Call `GetValue` on the Host actor, and forward the reply
        // to the current actor, wrapping it in `Msg::ProposeValue`.
        self.host.call_and_forward(
            |reply_to| HostMsg::GetValue {
                height,
                round,
                timeout,
                reply_to,
            },
            myself,
            Msg::<Ctx>::ProposeValue,
            None,
        )?;

        Ok(())
    }

    async fn extend_vote(
        &self,
        height: Ctx::Height,
        round: Round,
        value_id: ValueId<Ctx>,
    ) -> Result<Option<Ctx::Extension>, ActorProcessingErr> {
        ractor::call!(self.host, |reply_to| HostMsg::ExtendVote {
            height,
            round,
            value_id,
            reply_to
        })
        .map_err(|e| eyre!("Failed to get earliest block height: {e:?}").into())
    }

    async fn verify_vote_extension(
        &self,
        height: Ctx::Height,
        round: Round,
        value_id: ValueId<Ctx>,
        extension: Ctx::Extension,
    ) -> Result<Result<(), VoteExtensionError>, ActorProcessingErr> {
        ractor::call!(self.host, |reply_to| HostMsg::VerifyVoteExtension {
            height,
            round,
            value_id,
            extension,
            reply_to
        })
        .map_err(|e| eyre!("Failed to verify vote extension: {e:?}").into())
    }

    async fn wal_append(
        &self,
        height: Ctx::Height,
        entry: WalEntry<Ctx>,
        phase: Phase,
    ) -> Result<(), ActorProcessingErr> {
        use crate::wal::LogCall;

        if phase == Phase::Recovering {
            return Ok(());
        }

        let result = ractor::call!(self.wal, WalMsg::Append, height, entry);

        // An entry that could not be written: the running process holds what the entry
        // would have held, so the input is processed and the seat keeps voting. The
        // operator is told at the first failure after a success (one line and one count
        // for a run of failures: `crate::wal::FaultEpisodes`). A log that does not answer
        // is gone: the process ends.
        match crate::wal::log_call(result, &crate::wal::APPEND_FAULTS) {
            LogCall::Done(()) => {
                // Success
            }
            LogCall::Fault { why, first: true } => {
                error!(
                    "an entry could not be written to the engine log: {why}. The node goes on and \
                     this seat keeps voting. Check the disk of the node's home; a start of this \
                     node inside this height may leave the seat without new signatures until the \
                     next height. Leave the log and sign_record.bin in place: the sign record \
                     covers the safety part of a log fault when it was live for every signature \
                     of the height. Further failed writes are not logged until a write succeeds"
                );
            }
            LogCall::Fault { why, first: false } => {
                debug!("an entry could not be written to the engine log: {why}");
            }
            LogCall::Gone(why) => crate::wal::end_process_without_log("append", &why),
        }

        Ok(())
    }

    async fn wal_flush(&self, phase: Phase) -> Result<(), ActorProcessingErr> {
        use crate::wal::LogCall;

        if phase == Phase::Recovering {
            return Ok(());
        }

        let result = ractor::call!(self.wal, WalMsg::Flush);

        // A flush that failed is handled as an entry that could not be written
        // (`wal_append`): the node goes on, the operator is told once per run of failures,
        // and a log that does not answer ends the process. A signature that follows a
        // failed flush is still held to its place by the sign record.
        match crate::wal::log_call(result, &crate::wal::FLUSH_FAULTS) {
            LogCall::Done(()) => {
                // Success
            }
            LogCall::Fault { why, first: true } => {
                error!(
                    "the engine log could not be flushed to disk: {why}. The node goes on and this \
                     seat keeps voting. Check the disk of the node's home; a start of this node \
                     inside this height may leave the seat without new signatures until the next \
                     height. Leave the log and sign_record.bin in place: the sign record covers \
                     the safety part of a log fault when it was live for every signature of the \
                     height. Further failed flushes are not logged until a flush succeeds"
                );
            }
            LogCall::Fault { why, first: false } => {
                debug!("the engine log could not be flushed to disk: {why}");
            }
            LogCall::Gone(why) => crate::wal::end_process_without_log("flush", &why),
        }

        Ok(())
    }

    async fn handle_effect(
        &self,
        myself: &ActorRef<Msg<Ctx>>,
        state: HandlerState<'_>,
        effect: Effect<Ctx>,
    ) -> Result<Resume<Ctx>, ActorProcessingErr> {
        match effect {
            Effect::ResetTimeouts(r) => {
                state.timeouts.reset(self.consensus_config.timeouts);
                Ok(r.resume_with(()))
            }

            Effect::CancelAllTimeouts(r) => {
                state.timers.cancel_all();

                // HK: the core cancels all timeouts when a round or a height starts. A vote
                // that the signer has still to sign belongs to the round that ends here, so
                // from here on no vote is owed.
                state.owed_votes.clear();

                Ok(r.resume_with(()))
            }

            Effect::CancelTimeout(timeout, r) => {
                state.timers.cancel(&timeout);
                Ok(r.resume_with(()))
            }

            Effect::ScheduleTimeout(timeout, r) => {
                // HK: a seat that owes a vote is asked for its signature again at a constant
                // interval, however many step timeouts of the height have elapsed: while the
                // signer has still to sign a prevote or a precommit of this round, a
                // rebroadcast timeout runs for the sum of the three configured step timeouts
                // (`rebroadcast_duration`). Every other timeout runs for its running value.
                let duration = match timeout.kind {
                    TimeoutKind::Rebroadcast => state.timeouts.rebroadcast_duration(
                        &self.consensus_config.timeouts,
                        state.owed_votes.any(),
                    ),
                    kind => state.timeouts.duration_for(kind),
                };
                state.timers.start_timer(timeout, duration);

                Ok(r.resume_with(()))
            }

            Effect::StartRound(height, round, proposer, role, r) => {
                self.wal_flush(state.phase).await?;

                let undecided_values =
                    ractor::call!(self.host, |reply_to| HostMsg::StartedRound {
                        height,
                        round,
                        proposer: proposer.clone(),
                        role,
                        reply_to,
                    })?;

                for value in undecided_values {
                    let _ = myself.cast(Msg::ReceivedProposedValue(value, ValueOrigin::Consensus));
                }

                self.tx_event
                    .send(|| Event::StartedRound(height, round, proposer, role));

                Ok(r.resume_with(()))
            }

            Effect::SignProposal(proposal, r) => {
                // HK (v0.19.14): the log (WAL) is asked to flush before the signature is made, so
                // that after a flush that succeeds everything this node has written to its log
                // is on disk before it signs. A flush that fails is logged and the signature is
                // made. While the log is being read back at a start, no flush is done.
                self.wal_flush(state.phase).await?;

                let (height, round) = (proposal.height(), proposal.round());

                let start = Instant::now();

                // HK: a signature that the signer does not give is an ordinary answer. The
                // core is resumed with `Resume::Continue`, which it reads as "no signature"
                // (`try_sign_proposal`), and goes on without this proposal; no flag is set,
                // because the core keeps no proposal
                // without a signature.
                match self.signing_provider.sign_proposal(proposal).await {
                    Ok(signed_proposal) => {
                        self.metrics
                            .signature_signing_time
                            .observe(start.elapsed().as_secs_f64());

                        Ok(r.resume_with(signed_proposal))
                    }
                    Err(_) => {
                        debug!(
                            %height, %round,
                            "The signer gave no signature for this proposal: the core goes on without it"
                        );

                        Ok(Resume::Continue)
                    }
                }
            }

            Effect::SignVote(vote, r) => {
                // HK (v0.19.14): the log (WAL) is asked to flush before the vote is signed, as
                // for a proposal above.
                self.wal_flush(state.phase).await?;

                let vote_type = vote.vote_type();
                let (height, round) = (vote.height(), vote.round());

                let start = Instant::now();

                // HK: a signature that the signer does not give is an ordinary answer. The
                // core is resumed with `Resume::Continue`, which it reads as "no signature"
                // (`try_sign_vote`): it keeps the vote and asks for its signature again at the
                // rebroadcast timeout. The answer is noted per vote type (`OwedVotes`): while
                // a vote of this round is owed, that timeout runs for a constant
                // duration.
                match self.signing_provider.sign_vote(vote).await {
                    Ok(signed_vote) => {
                        self.metrics
                            .signature_signing_time
                            .observe(start.elapsed().as_secs_f64());

                        state.owed_votes.asked(vote_type, true);

                        Ok(r.resume_with(signed_vote))
                    }
                    Err(_) => {
                        state.owed_votes.asked(vote_type, false);

                        debug!(
                            ?vote_type, %height, %round,
                            "The signer gave no signature for this vote: the core keeps the vote and asks again"
                        );

                        Ok(Resume::Continue)
                    }
                }
            }

            Effect::VerifySignature(msg, pk, r) => {
                use malachitebft_core_consensus::ConsensusMsg as Msg;

                let start = Instant::now();

                let result = match msg.message {
                    Msg::Vote(v) => {
                        self.signing_provider
                            .verify_signed_vote(&v, &msg.signature, &pk)
                            .await?
                    }
                    Msg::Proposal(p) => {
                        self.signing_provider
                            .verify_signed_proposal(&p, &msg.signature, &pk)
                            .await?
                    }
                };

                self.metrics
                    .signature_verification_time
                    .observe(start.elapsed().as_secs_f64());

                Ok(r.resume_with(result.is_valid()))
            }

            Effect::VerifyCommitCertificate(certificate, validator_set, thresholds, r) => {
                // HK-R6: verify against the validator set AS OF the certificate's
                // height when the context tracks set history. Consensus hands us its
                // CURRENT set, but a certificate arriving via sync/replay may predate
                // one or more validator-key rotations — checking it against the
                // rotated set yields UnknownValidator/InvalidSignature for perfectly
                // valid history (and used to park syncing nodes at rotation
                // boundaries). Falls back to the caller's set when no history exists.
                let validator_set = self
                    .ctx
                    .validator_set_at(certificate.height)
                    .unwrap_or(validator_set);

                let result = self
                    .signing_provider
                    .verify_commit_certificate(&self.ctx, &certificate, &validator_set, thresholds)
                    .await;

                Ok(r.resume_with(result))
            }

            Effect::VerifyPolkaCertificate(certificate, validator_set, thresholds, r) => {
                let result = self
                    .signing_provider
                    .verify_polka_certificate(&self.ctx, &certificate, &validator_set, thresholds)
                    .await;

                Ok(r.resume_with(result))
            }

            Effect::VerifyRoundCertificate(certificate, validator_set, thresholds, r) => {
                let result = self
                    .signing_provider
                    .verify_round_certificate(&self.ctx, &certificate, &validator_set, thresholds)
                    .await;

                Ok(r.resume_with(result))
            }

            Effect::ExtendVote(height, round, value_id, r) => {
                if let Some(extension) = self.extend_vote(height, round, value_id).await? {
                    let signed_extension = self
                        .signing_provider
                        .sign_vote_extension(extension)
                        .await
                        .inspect_err(|e| {
                            error!("Failed to sign vote extension: {e}");
                        })
                        .ok(); // Discard the vote extension if signing fails

                    Ok(r.resume_with(signed_extension))
                } else {
                    Ok(r.resume_with(None))
                }
            }

            Effect::VerifyVoteExtension(height, round, value_id, signed_extension, pk, r) => {
                let result = self
                    .signing_provider
                    .verify_signed_vote_extension(
                        &signed_extension.message,
                        &signed_extension.signature,
                        &pk,
                    )
                    .await?;

                if result.is_invalid() {
                    return Ok(r.resume_with(Err(VoteExtensionError::InvalidSignature)));
                }

                let result = self
                    .verify_vote_extension(height, round, value_id, signed_extension.message)
                    .await?;

                Ok(r.resume_with(result))
            }

            Effect::PublishConsensusMsg(msg, r) => {
                // Sync the WAL to disk before we broadcast the message
                // NOTE: The message has already been append to the WAL by the `WalAppend` effect.
                self.wal_flush(state.phase).await?;

                // Notify any subscribers that we are about to publish a message
                self.tx_event.send(|| Event::Published(msg.clone()));

                self.network
                    .cast(NetworkMsg::PublishConsensusMsg(msg))
                    .map_err(|e| eyre!("Error when broadcasting consensus message: {e:?}"))?;

                Ok(r.resume_with(()))
            }

            Effect::PublishLivenessMsg(msg, r) => {
                match msg {
                    LivenessMsg::Vote(ref msg) => {
                        self.tx_event.send(|| Event::RepublishVote(msg.clone()));
                    }
                    LivenessMsg::PolkaCertificate(ref certificate) => {
                        self.tx_event
                            .send(|| Event::PolkaCertificate(certificate.clone()));
                    }
                    LivenessMsg::SkipRoundCertificate(ref certificate) => {
                        self.tx_event
                            .send(|| Event::SkipRoundCertificate(certificate.clone()));
                    }
                }

                self.network
                    .cast(NetworkMsg::PublishLivenessMsg(msg))
                    .map_err(|e| eyre!("Error when broadcasting liveness message: {e:?}"))?;

                Ok(r.resume_with(()))
            }

            Effect::RepublishVote(msg, r) => {
                // Notify any subscribers that we are about to rebroadcast a vote
                self.tx_event.send(|| Event::RepublishVote(msg.clone()));

                self.network
                    .cast(NetworkMsg::PublishLivenessMsg(LivenessMsg::Vote(msg)))
                    .map_err(|e| eyre!("Error when rebroadcasting vote message: {e:?}"))?;

                Ok(r.resume_with(()))
            }

            Effect::RepublishRoundCertificate(certificate, r) => {
                // Notify any subscribers that we are about to rebroadcast a round certificate
                self.tx_event
                    .send(|| Event::RebroadcastRoundCertificate(certificate.clone()));

                self.network
                    .cast(NetworkMsg::PublishLivenessMsg(
                        LivenessMsg::SkipRoundCertificate(certificate),
                    ))
                    .map_err(|e| {
                        eyre!("Error when rebroadcasting round certificate message: {e:?}")
                    })?;

                Ok(r.resume_with(()))
            }

            Effect::GetValue(height, round, timeout, r) => {
                let timeout_duration = state.timeouts.duration_for(timeout.kind);

                self.get_value(myself, height, round, timeout_duration)
                    .map_err(|e| {
                        eyre!("Error when asking application for value to propose: {e:?}")
                    })?;

                Ok(r.resume_with(()))
            }

            Effect::RestreamProposal(height, round, valid_round, address, value_id, r) => {
                self.host
                    .cast(HostMsg::RestreamValue {
                        height,
                        round,
                        valid_round,
                        address,
                        value_id,
                    })
                    .map_err(|e| eyre!("Error when sending decided value to host: {e:?}"))?;

                Ok(r.resume_with(()))
            }

            // HK (v0.19.12): a proposal for the current height whose signature verified
            // and whose value consensus does not hold yet; in `proposal-and-parts` mode the core
            // also hands over this node's OWN signed proposal whose value it holds, when that
            // proposal reaches it as an input (read back from the WAL at a start, or sent by a
            // peer; one signed in this run is not handed back), once per round and value id of
            // a height and run (`on_proposal`, `State::own_values_handed`). Its own value goes to
            // the host; the
            // host's answer comes back as `Msg::ReceivedProposedValue` with origin `Consensus`.
            // If the host refuses the value it does not answer,
            // and the proposal stays stored without a value. This also runs while the WAL is
            // replayed: the host's store lives in memory and needs the value again after a
            // restart (the engine itself gets it from the WAL, in order).
            Effect::VerifiedProposal(proposal, r) => {
                self.host
                    .call_and_forward(
                        |reply_to| HostMsg::ReceivedVerifiedProposal {
                            height: proposal.height(),
                            round: proposal.round(),
                            valid_round: proposal.pol_round(),
                            proposer: proposal.validator_address().clone(),
                            value: proposal.value().clone(),
                            reply_to,
                        },
                        myself,
                        |value| Msg::<Ctx>::ReceivedProposedValue(value, ValueOrigin::Consensus),
                        None,
                    )
                    .map_err(|e| {
                        eyre!("Error when forwarding a verified proposal to host: {e}")
                    })?;

                Ok(r.resume_with(()))
            }

            Effect::Decide(certificate, extensions, r) => {
                assert!(!certificate.commit_signatures.is_empty());

                self.wal_flush(state.phase).await?;

                self.tx_event.send(|| Event::Decided(certificate.clone()));

                let height = certificate.height;

                self.host
                    .call_and_forward(
                        |reply_to| HostMsg::Decided {
                            certificate,
                            extensions,
                            reply_to,
                        },
                        myself,
                        |next| match next {
                            Next::Start(h, vs) => Msg::StartHeight(h, vs),
                            Next::Restart(h, vs) => Msg::RestartHeight(h, vs),
                        },
                        None,
                    )
                    .map_err(|e| eyre!("Error when sending decided value to host: {e:?}"))?;

                if let Some(sync) = &self.sync {
                    sync.cast(SyncMsg::Decided(height))
                        .map_err(|e| eyre!("Error when sending decided height to sync: {e:?}"))?;
                }

                Ok(r.resume_with(()))
            }

            Effect::InvalidSyncValue(peer, height, error, r) => {
                if let Some(sync) = &self.sync {
                    if let ConsensusError::InvalidCommitCertificate(certificate, e) = error {
                        error!(
                            %peer,
                            %certificate.height,
                            %certificate.round,
                            "Invalid certificate received: {e}"
                        );

                        sync.cast(SyncMsg::InvalidValue(peer, certificate.height))
                            .map_err(|e| {
                                eyre!("Error when notifying sync of invalid certificate: {e}")
                            })?;
                    } else {
                        sync.cast(SyncMsg::ValueProcessingError(peer, height))
                            .map_err(|e| {
                                eyre!("Error when notifying sync of value processing error: {e}")
                            })?;
                    }
                }

                Ok(r.resume_with(()))
            }

            Effect::ValidSyncValue(value, proposer, r) => {
                let certificate_height = value.certificate.height;
                let certificate_round = value.certificate.round;

                let Some(sync) = self.sync.clone() else {
                    warn!("Received sync response but sync actor is not available");
                    return Ok(r.resume_with(()));
                };

                self.host.call_and_forward(
                    |reply_to| HostMsg::ProcessSyncedValue {
                        height: certificate_height,
                        round: certificate_round,
                        proposer,
                        value_bytes: value.value_bytes,
                        reply_to,
                    },
                    myself,
                    move |proposed| {
                        if proposed.validity == Validity::Invalid
                            || proposed.value.id() != value.certificate.value_id
                        {
                            if let Err(e) =
                                sync.cast(SyncMsg::InvalidValue(value.peer, certificate_height))
                            {
                                error!("Error when notifying sync of received proposed value: {e}");
                            }
                        }

                        Msg::<Ctx>::ReceivedProposedValue(proposed, ValueOrigin::Sync)
                    },
                    None,
                )?;
                Ok(r.resume_with(()))
            }

            Effect::WalAppend(height, entry, r) => {
                self.wal_append(height, entry, state.phase).await?;
                Ok(r.resume_with(()))
            }
        }
    }
}

#[async_trait]
impl<Ctx> Actor for Consensus<Ctx>
where
    Ctx: Context,
{
    type Msg = Msg<Ctx>;
    type State = State<Ctx>;
    type Arguments = ();

    #[tracing::instrument(
        name = "consensus",
        parent = &self.span,
        skip_all,
    )]
    async fn pre_start(
        &self,
        myself: ActorRef<Msg<Ctx>>,
        _args: (),
    ) -> Result<State<Ctx>, ActorProcessingErr> {
        info!("Consensus is starting");

        self.network
            .cast(NetworkMsg::Subscribe(Box::new(myself.clone())))?;

        Ok(State {
            timers: Timers::new(Box::new(myself)),
            timeouts: Timeouts::new(self.consensus_config.timeouts),
            owed_votes: OwedVotes::default(),
            consensus: ConsensusState::new(
                self.ctx.clone(),
                self.params.clone(),
                self.consensus_config.queue_capacity,
            ),
            connected_peers: BTreeSet::new(),
            phase: Phase::Unstarted,
            msg_buffer: MessageBuffer::new(MAX_BUFFER_SIZE),
        })
    }

    #[tracing::instrument(
        name = "consensus",
        parent = &self.span,
        skip_all,
        fields(
            height = %state.consensus.height(),
            round = %state.consensus.round()
        )
    )]
    async fn post_start(
        &self,
        myself: ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        info!("Consensus has started");

        state.timers.cancel_all();

        // Now that the consensus actor has started, we inform the sync actor about it
        // so that the sync actor can send messages to the consensus actor.
        if let Some(sync) = self.sync.clone() {
            ractor::call!(sync, |reply_to| {
                SyncMsg::SetConsensusActor(myself.clone(), reply_to)
            })
            .map_err(|e| eyre!("Failed to set consensus actor: {e:?}"))?;
        }

        Ok(())
    }

    #[tracing::instrument(
        name = "consensus",
        parent = &self.span,
        skip_all,
        fields(
            height = %span_height(state.consensus.height(), &msg),
            round = %span_round(state.consensus.round(), &msg)
        )
    )]
    async fn handle(
        &self,
        myself: ActorRef<Msg<Ctx>>,
        msg: Msg<Ctx>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        if state.phase != Phase::Running && should_buffer(&msg) {
            let _span = error_span!("buffer", phase = ?state.phase).entered();
            state.msg_buffer.buffer(msg);
            return Ok(());
        }

        if let Err(e) = self.handle_msg(myself.clone(), state, msg).await {
            error!("Error when handling message: {e:?}");
        }

        Ok(())
    }

    #[tracing::instrument(
        name = "consensus",
        parent = &self.span,
        skip_all,
        fields(
            height = %state.consensus.height(),
            round = %state.consensus.round()
        )
    )]
    async fn post_stop(
        &self,
        _myself: ActorRef<Self::Msg>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        info!("Consensus has stopped");
        state.timers.cancel_all();
        Ok(())
    }
}

fn should_buffer<Ctx: Context>(msg: &Msg<Ctx>) -> bool {
    !matches!(
        msg,
        Msg::StartHeight(..)
            | Msg::NetworkEvent(NetworkEvent::Listening(..))
            | Msg::NetworkEvent(NetworkEvent::PeerConnected(..))
            | Msg::NetworkEvent(NetworkEvent::PeerDisconnected(..))
    )
}

/// Use the height we are about to start instead of the consensus state height
/// for the tracing span of the Consensus actor when starting a new height.
fn span_height<Ctx: Context>(height: Ctx::Height, msg: &Msg<Ctx>) -> Ctx::Height {
    if let Msg::StartHeight(h, _) = msg {
        *h
    } else {
        height
    }
}

/// Use round 0 instead of the consensus state round for the tracing span of
/// the Consensus actor when starting a new height.
fn span_round<Ctx: Context>(round: Round, msg: &Msg<Ctx>) -> Round {
    if let Msg::StartHeight(_, _) = msg {
        Round::new(0)
    } else {
        round
    }
}

/// The votes the signer has still to sign, as the consensus actor notes them. No actor runs
/// here: the rules are the flags and the function the actor uses.
#[cfg(test)]
mod hk_owed_votes_tests {
    use super::*;

    /// A vote the core keeps no more is owed no more: its flag is cleared, the flag of a
    /// vote the core still keeps stays, and the core's answer sets no flag.
    #[test]
    fn a_vote_the_core_keeps_no_more_is_owed_no_more() {
        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Prevote, false);
        owed.asked(VoteType::Precommit, false);
        assert!(owed.prevote() && owed.precommit());

        // The core keeps both votes: both are still owed.
        owed.core_keeps(true, true);
        assert!(owed.prevote() && owed.precommit());

        // The core let the prevote go and keeps the precommit.
        owed.core_keeps(false, true);
        assert!(!owed.prevote(), "a prevote the core keeps no more is not owed");
        assert!(owed.precommit(), "the precommit the core keeps is still owed");
        assert!(owed.any());

        // The core keeps the prevote alone: the precommit is owed no more, and the prevote,
        // whose flag was cleared, is not owed again by this answer.
        owed.core_keeps(true, false);
        assert_eq!(owed, OwedVotes::default(), "no flag is set by what the core keeps");
        assert!(!owed.any());

        // The core keeps both votes while no request was answered without a signature (a
        // vote that was signed and is not published yet): nothing is owed.
        owed.core_keeps(true, true);
        assert_eq!(owed, OwedVotes::default(), "no flag is set by what the core keeps");

        // A precommit that is owed stays owed while the core keeps it, whatever it says
        // of the prevote.
        owed.asked(VoteType::Precommit, false);
        owed.core_keeps(false, true);
        assert!(owed.precommit() && !owed.prevote());
    }

    /// While a vote is owed the rebroadcast timeout runs for the sum of the configured step
    /// timeouts; once the core keeps that vote no more, it runs for the sum of the running
    /// step timeouts again.
    #[test]
    fn the_rebroadcast_timeout_runs_for_its_running_duration_once_the_core_keeps_no_vote() {
        let configured = TimeoutConfig::default();

        // Step timeouts of the height have elapsed: the running values have grown.
        let mut running = configured;
        running.timeout_propose += Duration::from_secs(4);
        running.timeout_prevote += Duration::from_secs(2);
        assert_ne!(step_timeouts_sum(&running), step_timeouts_sum(&configured));

        let mut owed = OwedVotes::default();
        owed.asked(VoteType::Prevote, false);
        assert_eq!(
            rebroadcast_duration(&running, &configured, owed.any()),
            step_timeouts_sum(&configured),
            "a seat that owes a vote is asked again at the constant interval"
        );

        owed.core_keeps(false, false);
        assert_eq!(
            rebroadcast_duration(&running, &configured, owed.any()),
            step_timeouts_sum(&running),
            "no vote is owed: the running interval"
        );
    }
}
