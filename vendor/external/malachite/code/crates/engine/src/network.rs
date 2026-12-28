use async_trait::async_trait;
use bytes::Bytes;
use derive_where::derive_where;
use libp2p::identity::Keypair;
use libp2p::request_response;
use ractor::{Actor, ActorProcessingErr, ActorRef, RpcReplyPort};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, error, trace, warn};

use malachitebft_sync::{
    self as sync, InboundRequestId, OutboundRequestId, RawMessage, Request, Response,
};

use malachitebft_codec as codec;
use malachitebft_core_consensus::{LivenessMsg, SignedConsensusMsg};
use malachitebft_core_types::{
    Context, PolkaCertificate, RoundCertificate, SignedProposal, SignedVote,
};
use malachitebft_metrics::SharedRegistry;
use malachitebft_network::handle::CtrlHandle;
use malachitebft_network::{Channel, Config, Event, Multiaddr, PeerId};

use crate::consensus::ConsensusCodec;
use crate::sync::SyncCodec;
use crate::util::output_port::{OutputPort, OutputPortSubscriberTrait};
use crate::util::streaming::StreamMessage;

pub type NetworkRef<Ctx> = ActorRef<Msg<Ctx>>;
pub type NetworkMsg<Ctx> = Msg<Ctx>;

pub trait Subscriber<Msg>: OutputPortSubscriberTrait<Msg>
where
    Msg: Clone + ractor::Message,
{
    fn send(&self, msg: Msg);
}

impl<Msg, To> Subscriber<Msg> for ActorRef<To>
where
    Msg: Clone + ractor::Message,
    To: From<Msg> + ractor::Message,
{
    fn send(&self, msg: Msg) {
        if let Err(e) = self.cast(To::from(msg)) {
            error!("Failed to send message to subscriber: {e:?}");
        }
    }
}

pub struct Network<Ctx, Codec> {
    codec: Codec,
    span: tracing::Span,
    marker: PhantomData<Ctx>,
}

impl<Ctx, Codec> Network<Ctx, Codec> {
    pub fn new(codec: Codec, span: tracing::Span) -> Self {
        Self {
            codec,
            span,
            marker: PhantomData,
        }
    }
}

impl<Ctx, Codec> Network<Ctx, Codec>
where
    Ctx: Context,
    Codec: ConsensusCodec<Ctx>,
    Codec: SyncCodec<Ctx>,
    Codec: codec::HasEncodedLen<sync::Response<Ctx>>,
{
    pub async fn spawn(
        keypair: Keypair,
        config: Config,
        metrics: SharedRegistry,
        codec: Codec,
        span: tracing::Span,
    ) -> Result<ActorRef<Msg<Ctx>>, ractor::SpawnErr> {
        let args = Args {
            keypair,
            config: config.clone(),
            metrics,
        };

        let (actor_ref, _) = Actor::spawn(None, Self::new(codec, span), args).await?;
        Ok(actor_ref)
    }
}

pub struct Args {
    pub keypair: Keypair,
    pub config: Config,
    pub metrics: SharedRegistry,
}

#[derive_where(Clone, Debug, PartialEq, Eq)]
pub enum NetworkEvent<Ctx: Context> {
    Listening(Multiaddr),

    PeerConnected(PeerId),
    PeerDisconnected(PeerId),

    Vote(PeerId, SignedVote<Ctx>),

    Proposal(PeerId, SignedProposal<Ctx>),
    ProposalPart(PeerId, StreamMessage<Ctx::ProposalPart>),

    PolkaCertificate(PeerId, PolkaCertificate<Ctx>),

    RoundCertificate(PeerId, RoundCertificate<Ctx>),

    Status(PeerId, Status<Ctx>),

    SyncRequest(InboundRequestId, PeerId, Request<Ctx>),
    SyncResponse(OutboundRequestId, PeerId, Option<Response<Ctx>>),
}

pub enum State<Ctx: Context> {
    Stopped,
    Running {
        listen_addrs: Vec<Multiaddr>,
        peers: BTreeSet<PeerId>,
        output_port: OutputPort<NetworkEvent<Ctx>>,
        ctrl_handle: Box<CtrlHandle>,
        recv_task: JoinHandle<()>,
        inbound_requests: HkInboundRequests<request_response::InboundRequestId>,
    },
}

/// HK: the number of inbound sync requests the network actor holds for their reply before
/// it lets go of the old ones among them ([`HK_INBOUND_REQUEST_AGE`]).
pub const HK_INBOUND_REQUESTS_KEPT: usize = 1024;

/// HK: the age above which a held inbound sync request is let go once more than
/// [`HK_INBOUND_REQUESTS_KEPT`] are held. A requester gives a request up long before.
pub const HK_INBOUND_REQUEST_AGE: Duration = Duration::from_secs(60);

/// HK: the shortest time between two writes of one limited log line ([`HkLogLimit`]).
pub const HK_LOG_LINE_EVERY: Duration = Duration::from_secs(10);

/// The replies of this process for which no inbound sync request was held.
static HK_GONE_REPLIES: AtomicU64 = AtomicU64::new(0);

/// The inbound sync requests of this process that were let go before their reply.
static HK_INBOUND_LET_GO: AtomicU64 = AtomicU64::new(0);

/// HK: how many replies to inbound sync requests this process met for which no request was
/// held: the request was answered before, or was let go for its age. Such a reply is not
/// sent and is no error of the network actor. Read with no lock.
pub fn hk_gone_replies() -> u64 {
    HK_GONE_REPLIES.load(Ordering::Relaxed)
}

/// HK: how many inbound sync requests this process let go before their reply, because
/// more than [`HK_INBOUND_REQUESTS_KEPT`] were held and they were older than
/// [`HK_INBOUND_REQUEST_AGE`]. Read with no lock.
pub fn hk_inbound_requests_let_go() -> u64 {
    HK_INBOUND_LET_GO.load(Ordering::Relaxed)
}

/// HK: the inbound sync requests that wait for their reply, each with the target its reply
/// is sent to (`V`: for the network actor, the request id of the transport) and the time
/// it came.
///
/// A request is held from the moment it is handed on until its reply is taken
/// ([`HkInboundRequests::take`]). The number held is bounded over time: when a request
/// comes while more than [`HK_INBOUND_REQUESTS_KEPT`] are held, those older than
/// [`HK_INBOUND_REQUEST_AGE`] are let go. Nothing here touches a connection.
#[derive(Debug)]
pub struct HkInboundRequests<V> {
    /// The target of each held request and the place of the request in `by_order`.
    by_id: HashMap<InboundRequestId, (V, u64)>,
    /// The held requests in the order they came, each with the time it came.
    by_order: BTreeMap<u64, (InboundRequestId, Instant)>,
    /// The place the next request takes in `by_order`.
    next_place: u64,
    /// The replies met for which no request was held.
    gone_replies: u64,
    /// The requests let go before their reply.
    let_go: u64,
}

impl<V> Default for HkInboundRequests<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> HkInboundRequests<V> {
    pub fn new() -> Self {
        Self {
            by_id: HashMap::new(),
            by_order: BTreeMap::new(),
            next_place: 0,
            gone_replies: 0,
            let_go: 0,
        }
    }

    /// The number of requests held.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// The replies met by [`HkInboundRequests::take`] for which no request was held.
    pub fn gone_replies(&self) -> u64 {
        self.gone_replies
    }

    /// The requests let go by [`HkInboundRequests::hold`] before their reply.
    pub fn let_go(&self) -> u64 {
        self.let_go
    }

    /// Holds a request that came at `now` until its reply is taken. A request held before
    /// under the same id is replaced. Callers pass times that do not go back.
    ///
    /// Answers how many older requests were let go: none while at most
    /// [`HK_INBOUND_REQUESTS_KEPT`] are held; above that, every request older than
    /// [`HK_INBOUND_REQUEST_AGE`]. The request that comes is never let go by its own call.
    pub fn hold(&mut self, request_id: InboundRequestId, target: V, now: Instant) -> usize {
        let place = self.next_place;
        self.next_place = self.next_place.wrapping_add(1);

        if let Some((_, old_place)) = self.by_id.insert(request_id.clone(), (target, place)) {
            self.by_order.remove(&old_place);
        }
        self.by_order.insert(place, (request_id, now));

        if self.by_id.len() <= HK_INBOUND_REQUESTS_KEPT {
            return 0;
        }

        let mut let_go = 0usize;
        while let Some(oldest) = self.by_order.first_entry() {
            let since = oldest.get().1;
            if now.saturating_duration_since(since) <= HK_INBOUND_REQUEST_AGE {
                break;
            }
            let (old_id, _) = oldest.remove();
            self.by_id.remove(&old_id);
            let_go += 1;
        }

        if let_go > 0 {
            self.let_go = self.let_go.saturating_add(let_go as u64);
            HK_INBOUND_LET_GO.fetch_add(let_go as u64, Ordering::Relaxed);
        }
        let_go
    }

    /// Takes a held request out for its reply and answers its target. A request that is
    /// not held (its reply was taken before, or it was let go) is counted, here and in
    /// [`hk_gone_replies`], and answered with `None`.
    pub fn take(&mut self, request_id: &InboundRequestId) -> Option<V> {
        match self.by_id.remove(request_id) {
            Some((target, place)) => {
                self.by_order.remove(&place);
                Some(target)
            }
            None => {
                self.gone_replies = self.gone_replies.saturating_add(1);
                HK_GONE_REPLIES.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}

/// HK: the step of the network actor's handler that finds where a reply to an inbound sync
/// request goes. Its answer is the handler's own for this step, and an `Err` of the handler
/// ends the actor: so a reply for a request that is not held is never an `Err`.
/// `Ok(Some(target))`: the reply is sent to `target`, and the request is no longer held.
/// `Ok(None)`: no request is held under this id; it was counted ([`hk_gone_replies`]) and
/// nothing is sent.
pub fn hk_take_for_reply<V>(
    held: &mut HkInboundRequests<V>,
    request_id: &InboundRequestId,
) -> Result<Option<V>, ActorProcessingErr> {
    Ok(held.take(request_id))
}

/// HK: what becomes of an inbound sync request, by what its body decoded to
/// ([`hk_take_request_in`]).
#[derive(Debug)]
pub enum HkRequestTaken<T, V, E> {
    /// The body is a request. It is held under its id until its reply is taken, and it is
    /// handed on. `let_go` older requests were let go when it came
    /// ([`HkInboundRequests::hold`]).
    Held { request: T, let_go: usize },
    /// The body is no request (`why`). Nothing is held and nothing is handed on: the
    /// request is answered at once, with `body` sent to `target`.
    AnswerNow { target: V, body: Bytes, why: E },
}

/// HK: the step of the network actor's handler that takes an inbound sync request in.
/// `decoded` is what the body of the request decoded to, `target` is where its reply goes.
///
/// Every request that comes in leaves this step with its reply settled. A request is held
/// until the reply of the sync actor is taken for it. For a body that is no request the
/// step names the reply the handler sends at once, through the path every reply takes: no
/// bytes, to the target of the request; nothing is held for it. So the transport is given
/// a reply for a body that does not decode as it is for a request that was served, and
/// what it keeps for a request in service is freed in both cases. A requester reads a
/// reply of no bytes as a reply without a value.
pub fn hk_take_request_in<T, V, E>(
    held: &mut HkInboundRequests<V>,
    request_id: InboundRequestId,
    target: V,
    decoded: Result<T, E>,
    now: Instant,
) -> HkRequestTaken<T, V, E> {
    match decoded {
        Ok(request) => {
            let let_go = held.hold(request_id, target, now);

            HkRequestTaken::Held { request, let_go }
        }
        Err(why) => HkRequestTaken::AnswerNow {
            target,
            body: Bytes::new(),
            why,
        },
    }
}

/// HK: the state of one log line that a remote peer can cause. Such a line is written at
/// most once per [`HK_LOG_LINE_EVERY`] for the whole process, however often its cause
/// occurs, and carries the number of times it was held back since it was last written.
/// Each such line has a `static` of its own.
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
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

#[derive_where(Clone, Debug, PartialEq, Eq)]
pub struct Status<Ctx: Context> {
    pub tip_height: Ctx::Height,
    pub history_min_height: Ctx::Height,
}

impl<Ctx: Context> Status<Ctx> {
    pub fn new(tip_height: Ctx::Height, history_min_height: Ctx::Height) -> Self {
        Self {
            tip_height,
            history_min_height,
        }
    }
}

pub enum Msg<Ctx: Context> {
    /// Subscribe this actor to receive gossip events
    Subscribe(Box<dyn Subscriber<NetworkEvent<Ctx>>>),

    /// Publish a signed consensus message
    PublishConsensusMsg(SignedConsensusMsg<Ctx>),

    /// Publish a liveness message
    PublishLivenessMsg(LivenessMsg<Ctx>),

    /// Publish a proposal part
    PublishProposalPart(StreamMessage<Ctx::ProposalPart>),

    /// Broadcast status to all direct peers
    BroadcastStatus(Status<Ctx>),

    /// Send a request to a peer, returning the outbound request ID
    OutgoingRequest(PeerId, Request<Ctx>, RpcReplyPort<OutboundRequestId>),

    /// Send a response for a request to a peer
    OutgoingResponse(InboundRequestId, Response<Ctx>),

    /// Request the total number of bytes that are to be transmitted for this response
    GetResponseSize(Response<Ctx>, RpcReplyPort<usize>),

    /// Request for number of peers from gossip
    GetState { reply: RpcReplyPort<usize> },

    // Event emitted by the gossip layer
    #[doc(hidden)]
    NewEvent(Event),
}

#[async_trait]
impl<Ctx, Codec> Actor for Network<Ctx, Codec>
where
    Ctx: Context,
    Codec: Send + Sync + 'static,
    Codec: codec::Codec<Ctx::ProposalPart>,
    Codec: codec::Codec<SignedConsensusMsg<Ctx>>,
    Codec: codec::Codec<StreamMessage<Ctx::ProposalPart>>,
    Codec: codec::Codec<sync::Status<Ctx>>,
    Codec: codec::Codec<sync::Request<Ctx>>,
    Codec: codec::Codec<sync::Response<Ctx>>,
    Codec: codec::Codec<LivenessMsg<Ctx>>,
    Codec: codec::HasEncodedLen<sync::Response<Ctx>>,
{
    type Msg = Msg<Ctx>;
    type State = State<Ctx>;
    type Arguments = Args;

    async fn pre_start(
        &self,
        myself: ActorRef<Msg<Ctx>>,
        args: Args,
    ) -> Result<Self::State, ActorProcessingErr> {
        let handle = malachitebft_network::spawn(args.keypair, args.config, args.metrics).await?;

        let (mut recv_handle, ctrl_handle) = handle.split();

        let recv_task = tokio::spawn(async move {
            while let Some(event) = recv_handle.recv().await {
                if let Err(e) = myself.cast(Msg::NewEvent(event)) {
                    error!("Actor has died, stopping network: {e:?}");
                    break;
                }
            }
        });

        Ok(State::Running {
            listen_addrs: Vec::new(),
            peers: BTreeSet::new(),
            output_port: OutputPort::with_capacity(128),
            ctrl_handle: Box::new(ctrl_handle),
            recv_task,
            inbound_requests: HkInboundRequests::new(),
        })
    }

    async fn post_start(
        &self,
        _myself: ActorRef<Msg<Ctx>>,
        _state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        Ok(())
    }

    #[tracing::instrument(name = "network", parent = &self.span, skip_all)]
    async fn handle(
        &self,
        _myself: ActorRef<Msg<Ctx>>,
        msg: Msg<Ctx>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        let State::Running {
            listen_addrs,
            peers,
            output_port,
            ctrl_handle,
            inbound_requests,
            ..
        } = state
        else {
            return Ok(());
        };

        match msg {
            Msg::Subscribe(subscriber) => {
                for addr in listen_addrs.iter() {
                    subscriber.send(NetworkEvent::Listening(addr.clone()));
                }

                for peer in peers.iter() {
                    subscriber.send(NetworkEvent::PeerConnected(*peer));
                }

                subscriber.subscribe_to_port(output_port);
            }

            Msg::PublishConsensusMsg(msg) => match self.codec.encode(&msg) {
                Ok(data) => ctrl_handle.publish(Channel::Consensus, data).await?,
                Err(e) => error!("Failed to encode consensus message: {e:?}"),
            },

            Msg::PublishLivenessMsg(msg) => match self.codec.encode(&msg) {
                Ok(data) => ctrl_handle.publish(Channel::Liveness, data).await?,
                Err(e) => error!("Failed to encode liveness message: {e:?}"),
            },

            Msg::PublishProposalPart(msg) => {
                trace!(
                    stream_id = %msg.stream_id,
                    sequence = %msg.sequence,
                    "Broadcasting proposal part"
                );

                let data = self.codec.encode(&msg);
                match data {
                    Ok(data) => ctrl_handle.publish(Channel::ProposalParts, data).await?,
                    Err(e) => error!("Failed to encode proposal part: {e:?}"),
                }
            }

            Msg::BroadcastStatus(status) => {
                let status = sync::Status {
                    peer_id: ctrl_handle.peer_id(),
                    tip_height: status.tip_height,
                    history_min_height: status.history_min_height,
                };

                let data = self.codec.encode(&status);
                match data {
                    Ok(data) => ctrl_handle.broadcast(Channel::Sync, data).await?,
                    Err(e) => error!("Failed to encode status message: {e:?}"),
                }
            }

            Msg::OutgoingRequest(peer_id, request, reply_to) => {
                let request = self.codec.encode(&request);

                match request {
                    Ok(data) => {
                        let p2p_request_id = ctrl_handle.sync_request(peer_id, data).await?;
                        reply_to.send(OutboundRequestId::new(p2p_request_id))?;
                    }
                    Err(e) => error!("Failed to encode request message: {e:?}"),
                }
            }

            Msg::OutgoingResponse(request_id, response) => {
                // HK: the request is taken out before the reply is encoded, so a reply that
                // cannot be encoded leaves nothing held. A reply for a request that is not
                // held (its reply was taken before, or it was let go) is counted and nothing
                // is sent: the actor goes on.
                let Some(p2p_request_id) = hk_take_for_reply(inbound_requests, &request_id)?
                else {
                    static GONE_REPLY: HkLogLimit = HkLogLimit::new();
                    if let Some(held_back) = GONE_REPLY.admit() {
                        debug!(
                            %request_id,
                            held_back,
                            total = hk_gone_replies(),
                            "No inbound sync request is held for this reply: nothing is sent"
                        );
                    }
                    return Ok(());
                };

                let response = self.codec.encode(&response);

                match response {
                    Ok(data) => ctrl_handle.sync_reply(p2p_request_id, data).await?,
                    Err(e) => {
                        error!(%request_id, "Failed to encode response message: {e:?}");
                        return Ok(());
                    }
                };
            }

            Msg::GetResponseSize(response, reply_to) => {
                let encoded_len = self.codec.encoded_len(&response);

                match encoded_len {
                    Ok(size) => {
                        reply_to.send(size)?;
                    }
                    Err(e) => {
                        error!(?response, "Failed to encode response message: {e:?}");
                        return Ok(());
                    }
                };
            }

            Msg::NewEvent(Event::Listening(addr)) => {
                listen_addrs.push(addr.clone());
                output_port.send(NetworkEvent::Listening(addr));
            }

            Msg::NewEvent(Event::PeerConnected(peer_id)) => {
                peers.insert(peer_id);
                output_port.send(NetworkEvent::PeerConnected(peer_id));
            }

            Msg::NewEvent(Event::PeerDisconnected(peer_id)) => {
                peers.remove(&peer_id);
                output_port.send(NetworkEvent::PeerDisconnected(peer_id));
            }

            Msg::NewEvent(Event::LivenessMessage(Channel::Liveness, from, data)) => {
                let msg = match self.codec.decode(data) {
                    Ok(msg) => msg,
                    Err(e) => {
                        static LIVENESS_DECODE: HkLogLimit = HkLogLimit::new();
                        if let Some(held_back) = LIVENESS_DECODE.admit() {
                            error!(%from, held_back, "Failed to decode liveness message: {e:?}");
                        }
                        return Ok(());
                    }
                };

                let event = match msg {
                    LivenessMsg::PolkaCertificate(polka_cert) => {
                        NetworkEvent::PolkaCertificate(from, polka_cert)
                    }
                    LivenessMsg::SkipRoundCertificate(round_cert) => {
                        NetworkEvent::RoundCertificate(from, round_cert)
                    }
                    LivenessMsg::Vote(vote) => NetworkEvent::Vote(from, vote),
                };

                output_port.send(event);
            }

            Msg::NewEvent(Event::LivenessMessage(channel, from, _)) => {
                error!(%from, "Unexpected liveness message on {channel} channel");
                return Ok(());
            }

            Msg::NewEvent(Event::ConsensusMessage(Channel::Consensus, from, data)) => {
                let msg = match self.codec.decode(data) {
                    Ok(msg) => msg,
                    Err(e) => {
                        static CONSENSUS_DECODE: HkLogLimit = HkLogLimit::new();
                        if let Some(held_back) = CONSENSUS_DECODE.admit() {
                            error!(%from, held_back, "Failed to decode consensus message: {e:?}");
                        }
                        return Ok(());
                    }
                };

                let event = match msg {
                    SignedConsensusMsg::Vote(vote) => NetworkEvent::Vote(from, vote),
                    SignedConsensusMsg::Proposal(proposal) => {
                        NetworkEvent::Proposal(from, proposal)
                    }
                };

                output_port.send(event);
            }

            Msg::NewEvent(Event::ConsensusMessage(Channel::ProposalParts, from, data)) => {
                let msg: StreamMessage<Ctx::ProposalPart> = match self.codec.decode(data) {
                    Ok(stream_msg) => stream_msg,
                    Err(e) => {
                        static STREAM_DECODE: HkLogLimit = HkLogLimit::new();
                        if let Some(held_back) = STREAM_DECODE.admit() {
                            error!(%from, held_back, "Failed to decode stream message: {e:?}");
                        }
                        return Ok(());
                    }
                };

                trace!(
                    %from,
                    stream_id = %msg.stream_id,
                    sequence = %msg.sequence,
                    "Received proposal part"
                );

                output_port.send(NetworkEvent::ProposalPart(from, msg));
            }

            Msg::NewEvent(Event::ConsensusMessage(Channel::Sync, from, data)) => {
                let status: sync::Status<Ctx> = match self.codec.decode(data) {
                    Ok(status) => status,
                    Err(e) => {
                        static STATUS_DECODE: HkLogLimit = HkLogLimit::new();
                        if let Some(held_back) = STATUS_DECODE.admit() {
                            error!(%from, held_back, "Failed to decode status message: {e:?}");
                        }
                        return Ok(());
                    }
                };

                if from != status.peer_id {
                    static STATUS_PEER_ID: HkLogLimit = HkLogLimit::new();
                    if let Some(held_back) = STATUS_PEER_ID.admit() {
                        error!(%from, %status.peer_id, held_back, "Mismatched peer ID in status message");
                    }
                    return Ok(());
                }

                trace!(%from, tip_height = %status.tip_height, "Received status");

                output_port.send(NetworkEvent::Status(
                    status.peer_id,
                    Status::new(status.tip_height, status.history_min_height),
                ));
            }

            Msg::NewEvent(Event::ConsensusMessage(channel, from, _)) => {
                error!(%from, "Unexpected consensus message on {channel} channel");
                return Ok(());
            }

            Msg::NewEvent(Event::Sync(raw_msg)) => match raw_msg {
                RawMessage::Request {
                    request_id,
                    peer,
                    body,
                } => {
                    // HK: the request is held until its reply is taken. While more than
                    // `HK_INBOUND_REQUESTS_KEPT` are held, those older than
                    // `HK_INBOUND_REQUEST_AGE` are let go: a reply that comes for one of
                    // them later is counted and not sent.
                    //
                    // HK: a body that is no request is not held and not handed on. It is
                    // answered at once with a reply of no bytes, through the path every
                    // reply takes, so the transport frees what it keeps for a request in
                    // service (`hk_take_request_in`).
                    let decoded: Result<Request<Ctx>, _> = self.codec.decode(body);

                    let taken = hk_take_request_in(
                        inbound_requests,
                        InboundRequestId::new(request_id),
                        request_id,
                        decoded,
                        Instant::now(),
                    );

                    let (request, let_go) = match taken {
                        HkRequestTaken::Held { request, let_go } => (request, let_go),
                        HkRequestTaken::AnswerNow { target, body, why } => {
                            static REQUEST_DECODE: HkLogLimit = HkLogLimit::new();
                            if let Some(held_back) = REQUEST_DECODE.admit() {
                                error!(%peer, held_back, "Failed to decode sync request: {why:?}");
                            }

                            ctrl_handle.sync_reply(target, body).await?;

                            return Ok(());
                        }
                    };

                    if let_go > 0 {
                        static LET_GO: HkLogLimit = HkLogLimit::new();
                        if let Some(held_back) = LET_GO.admit() {
                            warn!(
                                let_go,
                                held = inbound_requests.len(),
                                held_back,
                                total = hk_inbound_requests_let_go(),
                                "Inbound sync requests that waited more than {} s for their reply are no longer held",
                                HK_INBOUND_REQUEST_AGE.as_secs()
                            );
                        }
                    }

                    output_port.send(NetworkEvent::SyncRequest(
                        InboundRequestId::new(request_id),
                        peer,
                        request,
                    ));
                }

                RawMessage::Response {
                    request_id,
                    peer,
                    body,
                } => {
                    let response = match self.codec.decode(body) {
                        Ok(response) => Some(response),
                        Err(e) => {
                            static RESPONSE_DECODE: HkLogLimit = HkLogLimit::new();
                            if let Some(held_back) = RESPONSE_DECODE.admit() {
                                error!(%peer, held_back, "Failed to decode sync response: {e:?}");
                            }
                            None
                        }
                    };

                    output_port.send(NetworkEvent::SyncResponse(
                        OutboundRequestId::new(request_id),
                        peer,
                        response,
                    ));
                }
            },

            Msg::GetState { reply } => {
                let number_peers = match state {
                    State::Stopped => 0,
                    State::Running { peers, .. } => peers.len(),
                };
                reply.send(number_peers)?;
            }
        }

        Ok(())
    }

    async fn post_stop(
        &self,
        _myself: ActorRef<Msg<Ctx>>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        let state = std::mem::replace(state, State::Stopped);

        if let State::Running {
            ctrl_handle,
            recv_task,
            ..
        } = state
        {
            ctrl_handle.wait_shutdown().await?;
            recv_task.await?;
        }

        Ok(())
    }
}

/// The step that takes an inbound sync request in. No actor and no connection runs here:
/// the rule is the function the network actor's handler uses.
#[cfg(test)]
mod hk_request_tests {
    use super::*;

    fn id(n: usize) -> InboundRequestId {
        InboundRequestId::new(n)
    }

    /// A body that is no request is answered at once: the step names the target of the
    /// reply and a reply of no bytes, and it holds nothing, so no reply is waited for and
    /// the requests that are held stay as they were.
    #[test]
    fn a_body_that_is_no_request_is_answered_at_once_with_no_bytes_and_is_not_held() {
        let now = Instant::now();
        let mut held = HkInboundRequests::<u32>::new();
        assert_eq!(held.hold(id(1), 11, now), 0);

        let decoded: Result<&str, &str> = Err("two numbers were expected");
        let taken = hk_take_request_in(&mut held, id(2), 22, decoded, now);

        match taken {
            HkRequestTaken::AnswerNow { target, body, why } => {
                assert_eq!(target, 22, "the reply goes to the request that came");
                assert!(body.is_empty(), "the reply has no bytes: {body:?}");
                assert_eq!(why, "two numbers were expected");
            }
            HkRequestTaken::Held { request, .. } => {
                panic!("a body that is no request is not handed on: {request:?}")
            }
        }

        assert_eq!(held.len(), 1, "nothing is held for a body that is no request");
        assert_eq!(held.take(&id(1)), Some(11), "the request held before is as it was");
        assert!(held.is_empty());
    }

    /// A body that is a request is held under its id until its reply is taken, and the
    /// step hands the request on.
    #[test]
    fn a_body_that_is_a_request_is_held_for_its_reply_and_handed_on() {
        let now = Instant::now();
        let mut held = HkInboundRequests::<u32>::new();

        let decoded: Result<&str, &str> = Ok("a range of heights");
        let taken = hk_take_request_in(&mut held, id(7), 70, decoded, now);

        match taken {
            HkRequestTaken::Held { request, let_go } => {
                assert_eq!(request, "a range of heights");
                assert_eq!(let_go, 0);
            }
            HkRequestTaken::AnswerNow { why, .. } => {
                panic!("a request is not answered before the sync actor has served it: {why:?}")
            }
        }

        assert_eq!(held.len(), 1, "the request waits for its reply");
        assert_eq!(held.take(&id(7)), Some(70), "its reply goes to its own target");
        assert!(held.is_empty());
    }
}
