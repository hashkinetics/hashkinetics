//! HkCodec — BINCODE wire/WAL codec for HkContext (P2.5; the v0 JSON codec's DTO
//! structure is kept verbatim). DTOs decompose engine wrapper types into plain serde
//! fields; hash-based signatures travel as raw bytes. Satisfies: ConsensusCodec
//! (ProposalPart + SignedConsensusMsg + LivenessMsg + StreamMessage), WalCodec
//! (+ ProposedValue), SyncCodec (Status/Request/Response) + HasEncodedLen<Response>.
//!
//! Why bincode: JSON serialized every `Bytes` payload as a number array (~3.7×), so a
//! 2.7 MB core proof cost ~11 MB on the wire (measured: MessageTooLarge at 8 MiB).
//! Bincode is non-human-readable, so the format-aware tx/batch byte fields ride RAW —
//! a 1.24 MB aggregate costs ~1.24 MB. SAFETY: consensus signing uses the manual
//! `to_sign_bytes` layouts and the value id hashes the raw batch bytes — neither
//! touches this codec, so signature domains are unchanged. WAL format changes ⇒ a
//! codec swap needs a --fresh devnet.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

// Hash-based consensus signatures travel as raw bytes (LMS/HSS). On the decode side they go
// through `sig` below (RZ-1); the block store's certificate DTO still uses `From<Vec<u8>>`.
type RawSig = Vec<u8>;

/// RZ-1 (v0.19.9): a consensus signature is exactly `CONSENSUS_SIG_LEN` = 9,140 bytes — every
/// consensus key is a `generate_consensus` tree, so no honest vote, proposal or certificate
/// signature has another length. A gossiped signature of the wrong length is refused HERE, at
/// decode, before the engine sees the message: a vote for a height above ours is buffered
/// unverified until that height arrives, and without this gate a wrong-length blob (up to the
/// pubsub message cap) would sit in that queue. The verifier refuses the same lengths again
/// (`hk_consensus::hashsig_scheme::verify`), so this is the cheap first refusal, not the only one.
fn sig(raw: RawSig) -> Result<HkSig, JsonError> {
    if raw.len() != hk_crypto::hashsig::CONSENSUS_SIG_LEN {
        return Err(Box::new(bincode::ErrorKind::Custom(format!(
            "consensus signature must be {} bytes, got {}",
            hk_crypto::hashsig::CONSENSUS_SIG_LEN,
            raw.len()
        ))));
    }
    Ok(HkSig(raw))
}

/// v0.19.10: no honest vote, proposal or certificate carries round Nil (-1) — the driver only
/// emits defined rounds, and the proposer lookup (`select_proposer`) asserts one. The wire format
/// admits the value, so a gossiped round Nil is refused HERE, at decode, before the engine sees
/// the message; the core-consensus handlers refuse it again (the cheap first refusal, not the only
/// one). `pol_round` Nil stays legitimate: it means "no polka".
fn defined_round(round: Round, what: &str) -> Result<Round, JsonError> {
    if round.is_nil() {
        return Err(Box::new(bincode::ErrorKind::Custom(format!(
            "{what} carries round Nil"
        ))));
    }
    Ok(round)
}

use malachitebft_codec::{Codec, HasEncodedLen};

use malachitebft_app_channel::app::streaming::{StreamContent, StreamId, StreamMessage};
use malachitebft_app_channel::app::types::core::{
    CommitCertificate, CommitSignature, NilOrVal, PolkaCertificate, PolkaSignature, Round,
    RoundCertificate, RoundCertificateType, RoundSignature, SignedProposal, SignedVote, Validity,
    VoteType,
};
use malachitebft_app_channel::app::types::sync::RawDecidedValue;
use malachitebft_app_channel::app::types::{PeerId, ProposedValue};
use malachitebft_core_consensus::{LivenessMsg, SignedConsensusMsg};
use malachitebft_network::Channel;
use malachitebft_sync::{Request, Response, Status, ValueRequest, ValueResponse};

use hk_consensus::{
    HkAddress, HkContext, HkHeight, HkProposal, HkProposalPart, HkSig, HkValue, HkValueId, HkVote,
};

#[derive(Copy, Clone, Debug)]
pub struct HkCodec;

type JsonError = bincode::Error; // codec error alias (name kept to minimize churn)

fn enc<T: Serialize>(value: &T) -> Result<Bytes, JsonError> {
    bincode::serialize(value).map(Bytes::from)
}

fn dec<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, JsonError> {
    bincode::deserialize(bytes)
}

// ---------------------------------------------------------------------------
// The shape of a gossip frame: one decode per channel, for the engine and for relay
// ---------------------------------------------------------------------------

/// Does `bytes`, received on `channel`, have the shape of a message of that channel?
///
/// Each arm is the function the engine's own decode for the channel runs
/// (`decode_consensus_frame`, `decode_liveness_frame`, `decode_stream_frame`,
/// `decode_status_frame`; the `Codec` impls below call the same four), so this check and the
/// engine give one verdict on every input: a frame the engine would decode is never held
/// back for its shape, and a frame the engine would not decode never passes. The decoded
/// message is dropped; only the verdict leaves.
///
/// What the shape is, per channel:
///   * `Consensus`: a signed vote or a signed proposal with a defined round and a signature
///     of exactly `CONSENSUS_SIG_LEN` bytes. A proposal's `pol_round` may be Nil.
///   * `Liveness`: a signed vote under the same rules (a vote that is sent again travels
///     here, a vote for nil included), or a polka or round certificate with a defined round
///     whose signatures all have that length.
///   * `ProposalParts`: a stream message.
///   * `Sync`: a status.
///
/// No rule reads the length of a frame: a vote for nil is 32 bytes shorter than a vote for a
/// value (`RawVote::value`), and a proposal carries its whole value. Bytes behind the message
/// are not read (`dec` decodes the front of its input), here exactly as in the engine's
/// decode. Nothing is checked against consensus state: no height, no signer, no signature.
///
/// Total for any input: the decode works on the slice and never panics. A byte field (a
/// value, a tx batch, a stream id, a peer id) is copied only after its length was checked
/// against the input that is left. A list (a signature, a certificate's signatures) reserves
/// at most 1 MiB ahead of its elements whatever length it claims (serde's bound for a
/// sequence), then grows one decoded element at a time, and a length that the input cannot
/// back ends the decode with an error. The cost is one decode of the frame, which copies its
/// byte fields once.
pub fn relay_shape(channel: Channel, bytes: &[u8]) -> Result<(), bincode::Error> {
    match channel {
        Channel::Consensus => decode_consensus_frame(bytes).map(drop),
        Channel::Liveness => decode_liveness_frame(bytes).map(drop),
        Channel::ProposalParts => decode_stream_frame(bytes).map(drop),
        Channel::Sync => decode_status_frame(bytes).map(drop),
    }
}

// ---------------------------------------------------------------------------
// Plain payloads: Value + ProposalPart (both serde-derive directly)
// ---------------------------------------------------------------------------

impl Codec<HkValue> for HkCodec {
    type Error = JsonError;
    fn decode(&self, bytes: Bytes) -> Result<HkValue, Self::Error> {
        dec(&bytes)
    }
    fn encode(&self, msg: &HkValue) -> Result<Bytes, Self::Error> {
        enc(msg)
    }
}

impl Codec<HkProposalPart> for HkCodec {
    type Error = JsonError;
    fn decode(&self, bytes: Bytes) -> Result<HkProposalPart, Self::Error> {
        dec(&bytes)
    }
    fn encode(&self, msg: &HkProposalPart) -> Result<Bytes, Self::Error> {
        enc(msg)
    }
}

// ---------------------------------------------------------------------------
// Votes & proposals (structured DTOs; extensions never produced in v0)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawVote {
    typ: VoteType,
    height: HkHeight,
    round: Round,
    value: NilOrVal<HkValueId>,
    validator_address: HkAddress,
}

impl From<&HkVote> for RawVote {
    fn from(v: &HkVote) -> Self {
        Self {
            typ: v.typ,
            height: v.height,
            round: v.round,
            value: v.value.clone(),
            validator_address: v.validator_address,
        }
    }
}

impl From<RawVote> for HkVote {
    fn from(r: RawVote) -> Self {
        HkVote {
            typ: r.typ,
            height: r.height,
            round: r.round,
            value: r.value,
            validator_address: r.validator_address,
            extension: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct RawProposal {
    height: HkHeight,
    round: Round,
    value: HkValue,
    pol_round: Round,
    validator_address: HkAddress,
}

impl From<&HkProposal> for RawProposal {
    fn from(p: &HkProposal) -> Self {
        Self {
            height: p.height,
            round: p.round,
            value: p.value.clone(),
            pol_round: p.pol_round,
            validator_address: p.validator_address,
        }
    }
}

impl From<RawProposal> for HkProposal {
    fn from(r: RawProposal) -> Self {
        HkProposal {
            height: r.height,
            round: r.round,
            value: r.value,
            pol_round: r.pol_round,
            validator_address: r.validator_address,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum RawSignedConsensusMsg {
    Vote { vote: RawVote, signature: RawSig },
    Proposal { proposal: RawProposal, signature: RawSig },
}

/// What a frame of the consensus channel decodes to: the engine's decode
/// (`Codec<SignedConsensusMsg<HkContext>>::decode`) and the consensus arm of [`relay_shape`]
/// are this one function. No rule reads the frame's length, and `pol_round` may be Nil.
fn decode_consensus_frame(bytes: &[u8]) -> Result<SignedConsensusMsg<HkContext>, JsonError> {
    let raw: RawSignedConsensusMsg = dec(bytes)?;
    Ok(match raw {
        RawSignedConsensusMsg::Vote { vote, signature } => {
            defined_round(vote.round, "consensus vote")?;
            SignedConsensusMsg::Vote(SignedVote {
                message: vote.into(),
                signature: sig(signature)?,
            })
        }
        RawSignedConsensusMsg::Proposal { proposal, signature } => {
            defined_round(proposal.round, "consensus proposal")?;
            SignedConsensusMsg::Proposal(SignedProposal {
                message: proposal.into(),
                signature: sig(signature)?,
            })
        }
    })
}

impl Codec<SignedConsensusMsg<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<SignedConsensusMsg<HkContext>, Self::Error> {
        decode_consensus_frame(&bytes)
    }

    fn encode(&self, msg: &SignedConsensusMsg<HkContext>) -> Result<Bytes, Self::Error> {
        let raw = match msg {
            SignedConsensusMsg::Vote(v) => RawSignedConsensusMsg::Vote {
                vote: RawVote::from(&v.message),
                signature: v.signature.0.clone(),
            },
            SignedConsensusMsg::Proposal(p) => RawSignedConsensusMsg::Proposal {
                proposal: RawProposal::from(&p.message),
                signature: p.signature.0.clone(),
            },
        };
        enc(&raw)
    }
}

// ---------------------------------------------------------------------------
// Liveness messages
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawPolkaSignature {
    address: HkAddress,
    signature: RawSig,
}

#[derive(Serialize, Deserialize)]
struct RawPolkaCertificate {
    height: HkHeight,
    round: Round,
    value_id: HkValueId,
    polka_signatures: Vec<RawPolkaSignature>,
}

#[derive(Serialize, Deserialize)]
struct RawRoundSignature {
    vote_type: VoteType,
    value_id: NilOrVal<HkValueId>,
    address: HkAddress,
    signature: RawSig,
}

#[derive(Serialize, Deserialize)]
struct RawRoundCertificate {
    height: HkHeight,
    round: Round,
    cert_type: RoundCertificateType,
    round_signatures: Vec<RawRoundSignature>,
}

#[derive(Serialize, Deserialize)]
enum RawLivenessMsg {
    Vote { vote: RawVote, signature: RawSig },
    PolkaCertificate(RawPolkaCertificate),
    SkipRoundCertificate(RawRoundCertificate),
}

/// What a frame of the liveness channel decodes to: the engine's decode
/// (`Codec<LivenessMsg<HkContext>>::decode`) and the liveness arm of [`relay_shape`] are this
/// one function. A vote on this channel follows the rules of a vote on the consensus channel:
/// no rule reads its length, so a vote for nil decodes like a vote for a value.
fn decode_liveness_frame(bytes: &[u8]) -> Result<LivenessMsg<HkContext>, JsonError> {
    let raw: RawLivenessMsg = dec(bytes)?;
    Ok(match raw {
        RawLivenessMsg::Vote { vote, signature } => {
            defined_round(vote.round, "liveness vote")?;
            LivenessMsg::Vote(SignedVote {
                message: vote.into(),
                signature: sig(signature)?,
            })
        }
        RawLivenessMsg::PolkaCertificate(c) => {
            LivenessMsg::PolkaCertificate(PolkaCertificate {
                height: c.height,
                round: defined_round(c.round, "polka certificate")?,
                value_id: c.value_id,
                polka_signatures: c
                    .polka_signatures
                    .into_iter()
                    .map(|s| {
                        Ok(PolkaSignature { address: s.address, signature: sig(s.signature)? })
                    })
                    .collect::<Result<Vec<_>, JsonError>>()?,
            })
        }
        RawLivenessMsg::SkipRoundCertificate(c) => {
            LivenessMsg::SkipRoundCertificate(RoundCertificate {
                height: c.height,
                round: defined_round(c.round, "round certificate")?,
                cert_type: c.cert_type,
                round_signatures: c
                    .round_signatures
                    .into_iter()
                    .map(|s| {
                        Ok(RoundSignature {
                            vote_type: s.vote_type,
                            value_id: s.value_id,
                            address: s.address,
                            signature: sig(s.signature)?,
                        })
                    })
                    .collect::<Result<Vec<_>, JsonError>>()?,
            })
        }
    })
}

impl Codec<LivenessMsg<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<LivenessMsg<HkContext>, Self::Error> {
        decode_liveness_frame(&bytes)
    }

    fn encode(&self, msg: &LivenessMsg<HkContext>) -> Result<Bytes, Self::Error> {
        let raw = match msg {
            LivenessMsg::Vote(v) => RawLivenessMsg::Vote {
                vote: RawVote::from(&v.message),
                signature: v.signature.0.clone(),
            },
            LivenessMsg::PolkaCertificate(c) => RawLivenessMsg::PolkaCertificate(RawPolkaCertificate {
                height: c.height,
                round: c.round,
                value_id: c.value_id,
                polka_signatures: c
                    .polka_signatures
                    .iter()
                    .map(|s| RawPolkaSignature {
                        address: s.address,
                        signature: s.signature.0.clone(),
                    })
                    .collect(),
            }),
            LivenessMsg::SkipRoundCertificate(c) => {
                RawLivenessMsg::SkipRoundCertificate(RawRoundCertificate {
                    height: c.height,
                    round: c.round,
                    cert_type: c.cert_type.clone(),
                    round_signatures: c
                        .round_signatures
                        .iter()
                        .map(|s| RawRoundSignature {
                            vote_type: s.vote_type,
                            value_id: s.value_id.clone(),
                            address: s.address,
                            signature: s.signature.0.clone(),
                        })
                        .collect(),
                })
            }
        };
        enc(&raw)
    }
}

// ---------------------------------------------------------------------------
// Proposal-part streaming
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawStreamMessage {
    stream_id: Bytes,
    sequence: u64,
    content: RawStreamContent,
}

#[derive(Serialize, Deserialize)]
enum RawStreamContent {
    Data(HkProposalPart),
    Fin,
}

/// What a frame of the proposal-parts channel decodes to: the engine's decode
/// (`Codec<StreamMessage<HkProposalPart>>::decode`) and the proposal-parts arm of
/// [`relay_shape`] are this one function.
fn decode_stream_frame(bytes: &[u8]) -> Result<StreamMessage<HkProposalPart>, JsonError> {
    let raw: RawStreamMessage = dec(bytes)?;
    Ok(StreamMessage::new(
        StreamId::new(raw.stream_id),
        raw.sequence,
        match raw.content {
            RawStreamContent::Data(p) => StreamContent::Data(p),
            RawStreamContent::Fin => StreamContent::Fin,
        },
    ))
}

impl Codec<StreamMessage<HkProposalPart>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<StreamMessage<HkProposalPart>, Self::Error> {
        decode_stream_frame(&bytes)
    }

    fn encode(&self, msg: &StreamMessage<HkProposalPart>) -> Result<Bytes, Self::Error> {
        let raw = RawStreamMessage {
            stream_id: msg.stream_id.to_bytes(),
            sequence: msg.sequence,
            content: match &msg.content {
                StreamContent::Data(p) => RawStreamContent::Data(p.clone()),
                StreamContent::Fin => RawStreamContent::Fin,
            },
        };
        enc(&raw)
    }
}

// ---------------------------------------------------------------------------
// WAL: ProposedValue
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawProposedValue {
    height: HkHeight,
    round: Round,
    valid_round: Round,
    proposer: HkAddress,
    value: HkValue,
    valid: bool,
}

impl Codec<ProposedValue<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<ProposedValue<HkContext>, Self::Error> {
        let raw: RawProposedValue = dec(&bytes)?;
        Ok(ProposedValue {
            height: raw.height,
            round: raw.round,
            valid_round: raw.valid_round,
            proposer: raw.proposer,
            value: raw.value,
            validity: if raw.valid { Validity::Valid } else { Validity::Invalid },
        })
    }

    fn encode(&self, msg: &ProposedValue<HkContext>) -> Result<Bytes, Self::Error> {
        enc(&RawProposedValue {
            height: msg.height,
            round: msg.round,
            valid_round: msg.valid_round,
            proposer: msg.proposer,
            value: msg.value.clone(),
            valid: msg.validity == Validity::Valid,
        })
    }
}

// ---------------------------------------------------------------------------
// Sync: Status / Request / Response
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawStatus {
    peer_id: PeerId,
    tip_height: HkHeight,
    history_min_height: HkHeight,
}

/// What a frame of the sync channel decodes to: the engine's decode
/// (`Codec<Status<HkContext>>::decode`) and the sync arm of [`relay_shape`] are this one
/// function.
fn decode_status_frame(bytes: &[u8]) -> Result<Status<HkContext>, JsonError> {
    let raw: RawStatus = dec(bytes)?;
    Ok(Status {
        peer_id: raw.peer_id,
        tip_height: raw.tip_height,
        history_min_height: raw.history_min_height,
    })
}

impl Codec<Status<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<Status<HkContext>, Self::Error> {
        decode_status_frame(&bytes)
    }

    fn encode(&self, msg: &Status<HkContext>) -> Result<Bytes, Self::Error> {
        enc(&RawStatus {
            peer_id: msg.peer_id,
            tip_height: msg.tip_height,
            history_min_height: msg.history_min_height,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct RawValueRequest {
    start: HkHeight,
    end: HkHeight,
}

impl Codec<Request<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<Request<HkContext>, Self::Error> {
        let raw: RawValueRequest = dec(&bytes)?;
        Ok(Request::ValueRequest(ValueRequest { range: raw.start..=raw.end }))
    }

    fn encode(&self, msg: &Request<HkContext>) -> Result<Bytes, Self::Error> {
        match msg {
            Request::ValueRequest(r) => enc(&RawValueRequest {
                start: *r.range.start(),
                end: *r.range.end(),
            }),
        }
    }
}

// pub(crate): the block store (P3.0/WS-B) persists commit certificates in exactly the
// DTO the sync codec puts on the wire — one encoding, one truth.
#[derive(Serialize, Deserialize)]
pub(crate) struct RawCommitSignature {
    pub(crate) address: HkAddress,
    pub(crate) signature: RawSig,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RawCommitCertificate {
    pub(crate) height: HkHeight,
    pub(crate) round: Round,
    pub(crate) value_id: HkValueId,
    pub(crate) commit_signatures: Vec<RawCommitSignature>,
}

impl From<&CommitCertificate<HkContext>> for RawCommitCertificate {
    fn from(c: &CommitCertificate<HkContext>) -> Self {
        Self {
            height: c.height,
            round: c.round,
            value_id: c.value_id,
            commit_signatures: c
                .commit_signatures
                .iter()
                .map(|s| RawCommitSignature {
                    address: s.address,
                    signature: s.signature.0.clone(),
                })
                .collect(),
        }
    }
}

impl From<RawCommitCertificate> for CommitCertificate<HkContext> {
    fn from(c: RawCommitCertificate) -> Self {
        CommitCertificate {
            height: c.height,
            round: c.round,
            value_id: c.value_id,
            commit_signatures: c
                .commit_signatures
                .into_iter()
                .map(|s| CommitSignature {
                    address: s.address,
                    signature: s.signature.into(),
                })
                .collect(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct RawSyncedValue {
    value_bytes: Bytes,
    certificate: RawCommitCertificate,
}

#[derive(Serialize, Deserialize)]
struct RawValueResponse {
    start_height: HkHeight,
    values: Vec<RawSyncedValue>,
}

impl Codec<Response<HkContext>> for HkCodec {
    type Error = JsonError;

    fn decode(&self, bytes: Bytes) -> Result<Response<HkContext>, Self::Error> {
        let raw: RawValueResponse = dec(&bytes)?;
        Ok(Response::ValueResponse(ValueResponse {
            start_height: raw.start_height,
            values: raw
                .values
                .into_iter()
                .map(|v| -> Result<RawDecidedValue<HkContext>, JsonError> {
                    // v0.19.10: a commit certificate never carries round Nil; the sync handler
                    // looks the proposer up by round before verifying the certificate.
                    defined_round(v.certificate.round, "commit certificate")?;
                    Ok(RawDecidedValue {
                        value_bytes: v.value_bytes,
                        certificate: v.certificate.into(),
                    })
                })
                .collect::<Result<Vec<_>, JsonError>>()?,
        }))
    }

    fn encode(&self, msg: &Response<HkContext>) -> Result<Bytes, Self::Error> {
        match msg {
            Response::ValueResponse(r) => enc(&RawValueResponse {
                start_height: r.start_height,
                values: r
                    .values
                    .iter()
                    .map(|v| RawSyncedValue {
                        value_bytes: v.value_bytes.clone(),
                        certificate: RawCommitCertificate::from(&v.certificate),
                    })
                    .collect(),
            }),
        }
    }
}

/// The bytes the codec writes in front of a byte field or a list: its length as a u64
/// (`enc` is bincode's fixed-width encoding).
const LEN_PREFIX: usize = 8;

/// The encoded size of a part that holds no byte field and no list (a height, a round, an
/// id, an address): counted by the serializer `enc` writes with, nothing is built.
fn part_len<T: Serialize>(part: &T) -> Result<usize, JsonError> {
    let len = bincode::serialized_size(part)?;
    usize::try_from(len).map_err(|_| Box::new(bincode::ErrorKind::SizeLimit))
}

impl HasEncodedLen<Response<HkContext>> for HkCodec {
    /// The number of bytes `encode` writes for `msg`, summed from the lengths of its parts in
    /// the order `RawValueResponse` lays them out. No value and no signature is copied and
    /// nothing is encoded: a value or a signature adds its length, a fixed part its size.
    fn encoded_len(&self, msg: &Response<HkContext>) -> Result<usize, JsonError> {
        match msg {
            Response::ValueResponse(r) => {
                // `start_height`, then the list of values.
                let mut len = part_len(&r.start_height)?.saturating_add(LEN_PREFIX);
                for v in &r.values {
                    let c = &v.certificate;
                    // `value_bytes`, then the certificate: `height`, `round`, `value_id` and
                    // the list of signatures.
                    len = len
                        .saturating_add(LEN_PREFIX)
                        .saturating_add(v.value_bytes.len())
                        .saturating_add(part_len(&c.height)?)
                        .saturating_add(part_len(&c.round)?)
                        .saturating_add(part_len(&c.value_id)?)
                        .saturating_add(LEN_PREFIX);
                    for s in &c.commit_signatures {
                        // `address`, then the signature's bytes.
                        len = len
                            .saturating_add(part_len(&s.address)?)
                            .saturating_add(LEN_PREFIX)
                            .saturating_add(s.signature.0.len());
                    }
                }
                Ok(len)
            }
        }
    }
}

#[cfg(test)]
mod rz1_tests {
    //! RZ-1 (2026-10-22): the wire decoder refuses a consensus signature of the wrong length
    //! before the engine sees the message, and round-trips the right length untouched.
    use super::*;
    use hk_crypto::hashsig::CONSENSUS_SIG_LEN;

    type SCM = SignedConsensusMsg<HkContext>;
    type LM = LivenessMsg<HkContext>;

    fn addr() -> HkAddress {
        HkAddress::new([7u8; HkAddress::LENGTH])
    }
    fn vote() -> HkVote {
        HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr())
    }
    fn proposal() -> HkProposal {
        HkProposal::new(
            HkHeight::new(7),
            Round::new(0),
            HkValue::new(Bytes::from_static(b"txs")),
            Round::Nil,
            addr(),
        )
    }
    const BAD_LENS: [usize; 5] = [0, 10, CONSENSUS_SIG_LEN - 1, CONSENSUS_SIG_LEN + 1, 4 * CONSENSUS_SIG_LEN];

    #[test]
    fn rz1_consensus_messages_with_a_wrong_length_signature_fail_to_decode() {
        let codec = HkCodec;
        // The right length round-trips (the bytes are not verified here; that is the engine's job).
        let good_sig = HkSig(vec![0xAB; CONSENSUS_SIG_LEN]);
        let good = SCM::Vote(SignedVote { message: vote(), signature: good_sig.clone() });
        let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &good).unwrap();
        let back = <HkCodec as Codec<SCM>>::decode(&codec, bytes.clone()).expect("the right length decodes");
        assert_eq!(<HkCodec as Codec<SCM>>::encode(&codec, &back).unwrap(), bytes);
        let good_p = SCM::Proposal(SignedProposal { message: proposal(), signature: good_sig.clone() });
        let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &good_p).unwrap();
        assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_ok());
        // Every other length is refused — a vote, a proposal, a liveness vote, a polka
        // certificate with one wrong-length signature among right ones.
        for len in BAD_LENS {
            let bad = HkSig(vec![0xAB; len]);
            let v = SCM::Vote(SignedVote { message: vote(), signature: bad.clone() });
            let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &v).unwrap();
            assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_err(), "vote, {len} bytes");
            let p = SCM::Proposal(SignedProposal { message: proposal(), signature: bad.clone() });
            let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &p).unwrap();
            assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_err(), "proposal, {len} bytes");
            let lv = LM::Vote(SignedVote { message: vote(), signature: bad.clone() });
            let bytes = <HkCodec as Codec<LM>>::encode(&codec, &lv).unwrap();
            assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_err(), "liveness vote, {len} bytes");
            let polka = LM::PolkaCertificate(PolkaCertificate {
                height: HkHeight::new(7),
                round: Round::new(0),
                value_id: HkValueId::new([1u8; 32]),
                polka_signatures: vec![
                    PolkaSignature { address: addr(), signature: good_sig.clone() },
                    PolkaSignature { address: HkAddress::new([8u8; HkAddress::LENGTH]), signature: bad.clone() },
                ],
            });
            let bytes = <HkCodec as Codec<LM>>::encode(&codec, &polka).unwrap();
            assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_err(), "polka certificate, {len} bytes");
        }
        // A polka certificate whose signatures all have the right length decodes.
        let polka = LM::PolkaCertificate(PolkaCertificate {
            height: HkHeight::new(7),
            round: Round::new(0),
            value_id: HkValueId::new([1u8; 32]),
            polka_signatures: vec![PolkaSignature { address: addr(), signature: good_sig }],
        });
        let bytes = <HkCodec as Codec<LM>>::encode(&codec, &polka).unwrap();
        assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_ok());
    }

    /// v0.19.10: a vote, proposal, liveness vote or certificate whose round is Nil is refused at
    /// decode (the proposer lookup downstream asserts a defined round); `pol_round` Nil still decodes.
    #[test]
    fn v0_19_10_round_nil_fails_to_decode_pol_round_nil_still_decodes() {
        let codec = HkCodec;
        let good_sig = HkSig(vec![0xAB; CONSENSUS_SIG_LEN]);
        let nil_vote = HkVote::new_prevote(HkHeight::new(7), Round::Nil, NilOrVal::Nil, addr());
        let v = SCM::Vote(SignedVote { message: nil_vote.clone(), signature: good_sig.clone() });
        let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &v).unwrap();
        assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_err(), "consensus vote, round Nil");
        let lv = LM::Vote(SignedVote { message: nil_vote, signature: good_sig.clone() });
        let bytes = <HkCodec as Codec<LM>>::encode(&codec, &lv).unwrap();
        assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_err(), "liveness vote, round Nil");
        let nil_proposal = HkProposal::new(
            HkHeight::new(7),
            Round::Nil,
            HkValue::new(Bytes::from_static(b"txs")),
            Round::Nil,
            addr(),
        );
        let p = SCM::Proposal(SignedProposal { message: nil_proposal, signature: good_sig.clone() });
        let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &p).unwrap();
        assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_err(), "proposal, round Nil");
        for round in [Round::Nil] {
            let polka = LM::PolkaCertificate(PolkaCertificate {
                height: HkHeight::new(7),
                round,
                value_id: HkValueId::new([1u8; 32]),
                polka_signatures: vec![PolkaSignature { address: addr(), signature: good_sig.clone() }],
            });
            let bytes = <HkCodec as Codec<LM>>::encode(&codec, &polka).unwrap();
            assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_err(), "polka certificate, round Nil");
            let rc = LM::SkipRoundCertificate(RoundCertificate {
                height: HkHeight::new(7),
                round,
                cert_type: RoundCertificateType::Skip,
                round_signatures: vec![RoundSignature {
                    vote_type: VoteType::Prevote,
                    value_id: NilOrVal::Nil,
                    address: addr(),
                    signature: good_sig.clone(),
                }],
            });
            let bytes = <HkCodec as Codec<LM>>::encode(&codec, &rc).unwrap();
            assert!(<HkCodec as Codec<LM>>::decode(&codec, bytes).is_err(), "round certificate, round Nil");
        }
        // The honest shape still round-trips: round 0 with pol_round Nil (no polka).
        let good_p = SCM::Proposal(SignedProposal { message: proposal(), signature: good_sig });
        let bytes = <HkCodec as Codec<SCM>>::encode(&codec, &good_p).unwrap();
        assert!(<HkCodec as Codec<SCM>>::decode(&codec, bytes).is_ok(), "round 0, pol_round Nil decodes");
    }
}

#[cfg(test)]
mod relay_shape_tests {
    //! The relay check and the engine's decode are one function per channel: every frame this
    //! codec writes passes both, and on every other input the two give one verdict. The
    //! encoded length of a sync response is the length of its encoding.
    use super::*;
    use hk_consensus::{HkProposalFin, HkProposalInit};
    use hk_crypto::hashsig::CONSENSUS_SIG_LEN;

    type SCM = SignedConsensusMsg<HkContext>;
    type LM = LivenessMsg<HkContext>;
    type SM = StreamMessage<HkProposalPart>;
    type ST = Status<HkContext>;

    const CHANNELS: [Channel; 4] = [Channel::Consensus, Channel::Liveness, Channel::ProposalParts, Channel::Sync];

    fn addr(tag: u8) -> HkAddress {
        HkAddress::new([tag; HkAddress::LENGTH])
    }
    fn value_id() -> HkValueId {
        HkValueId::new([3u8; 32])
    }
    fn vote_with(typ: VoteType, value: NilOrVal<HkValueId>, round: Round, sig_len: usize) -> SignedVote<HkContext> {
        let height = HkHeight::new(7);
        let message = match typ {
            VoteType::Prevote => HkVote::new_prevote(height, round, value, addr(7)),
            VoteType::Precommit => HkVote::new_precommit(height, round, value, addr(7)),
        };
        SignedVote { message, signature: HkSig(vec![0xAB; sig_len]) }
    }
    fn vote(typ: VoteType, value: NilOrVal<HkValueId>) -> SignedVote<HkContext> {
        vote_with(typ, value, Round::new(2), CONSENSUS_SIG_LEN)
    }
    fn proposal_with(round: Round, pol_round: Round, txs: Bytes, sig_len: usize) -> SCM {
        let message = HkProposal::new(HkHeight::new(7), round, HkValue::new(txs), pol_round, addr(7));
        SCM::Proposal(SignedProposal { message, signature: HkSig(vec![0xAB; sig_len]) })
    }
    fn proposal(pol_round: Round, txs: Bytes) -> SCM {
        proposal_with(Round::new(2), pol_round, txs, CONSENSUS_SIG_LEN)
    }
    fn polka() -> LM {
        LM::PolkaCertificate(PolkaCertificate {
            height: HkHeight::new(7),
            round: Round::new(2),
            value_id: value_id(),
            polka_signatures: vec![
                PolkaSignature { address: addr(7), signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN]) },
                PolkaSignature { address: addr(8), signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN]) },
            ],
        })
    }
    /// A round certificate whose two signatures are for nil and for a value.
    fn round_certificate(cert_type: RoundCertificateType) -> LM {
        LM::SkipRoundCertificate(RoundCertificate {
            height: HkHeight::new(7),
            round: Round::new(2),
            cert_type,
            round_signatures: vec![
                RoundSignature {
                    vote_type: VoteType::Prevote,
                    value_id: NilOrVal::Nil,
                    address: addr(7),
                    signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN]),
                },
                RoundSignature {
                    vote_type: VoteType::Precommit,
                    value_id: NilOrVal::Val(value_id()),
                    address: addr(8),
                    signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN]),
                },
            ],
        })
    }
    fn stream(sequence: u64, content: StreamContent<HkProposalPart>) -> SM {
        StreamMessage::new(StreamId::new(Bytes::from(vec![9u8; 16])), sequence, content)
    }
    fn status() -> ST {
        // A sha2-256 multihash (code 0x12, 32 bytes) is a valid peer id.
        let mut mh = vec![0x12u8, 0x20];
        mh.extend([5u8; 32]);
        let peer_id = PeerId::from_bytes(&mh).expect("a sha2-256 multihash is a valid peer id");
        Status { peer_id, tip_height: HkHeight::new(7), history_min_height: HkHeight::new(1) }
    }

    fn scm(msg: &SCM) -> Vec<u8> {
        <HkCodec as Codec<SCM>>::encode(&HkCodec, msg).expect("a consensus message encodes").to_vec()
    }
    fn lm(msg: &LM) -> Vec<u8> {
        <HkCodec as Codec<LM>>::encode(&HkCodec, msg).expect("a liveness message encodes").to_vec()
    }
    fn sm(msg: &SM) -> Vec<u8> {
        <HkCodec as Codec<SM>>::encode(&HkCodec, msg).expect("a stream message encodes").to_vec()
    }
    fn st(msg: &ST) -> Vec<u8> {
        <HkCodec as Codec<ST>>::encode(&HkCodec, msg).expect("a status encodes").to_vec()
    }

    /// A frame as this codec writes it, and the channel it travels on.
    struct Frame {
        what: &'static str,
        channel: Channel,
        bytes: Vec<u8>,
    }
    fn frame(what: &'static str, channel: Channel, bytes: Vec<u8>) -> Frame {
        Frame { what, channel, bytes }
    }
    fn nil() -> NilOrVal<HkValueId> {
        NilOrVal::Nil
    }
    fn val() -> NilOrVal<HkValueId> {
        NilOrVal::Val(value_id())
    }

    /// Every kind of message of the consensus channel.
    fn consensus_frames() -> Vec<Frame> {
        let c = Channel::Consensus;
        vec![
            frame("a prevote for nil", c, scm(&SCM::Vote(vote(VoteType::Prevote, nil())))),
            frame("a precommit for a value", c, scm(&SCM::Vote(vote(VoteType::Precommit, val())))),
            frame("a proposal without a pol_round", c, scm(&proposal(Round::Nil, Bytes::from_static(b"txs")))),
            frame("a proposal with a pol_round and an empty value", c, scm(&proposal(Round::new(1), Bytes::new()))),
            frame("a precommit for nil", c, scm(&SCM::Vote(vote(VoteType::Precommit, nil())))),
            frame("a prevote for a value", c, scm(&SCM::Vote(vote(VoteType::Prevote, val())))),
        ]
    }
    /// Every kind of message of the liveness channel.
    fn liveness_frames() -> Vec<Frame> {
        let c = Channel::Liveness;
        vec![
            frame("a liveness precommit for nil", c, lm(&LM::Vote(vote(VoteType::Precommit, nil())))),
            frame("a polka certificate", c, lm(&polka())),
            frame("a round certificate of skip type", c, lm(&round_certificate(RoundCertificateType::Skip))),
            frame("a liveness prevote for nil", c, lm(&LM::Vote(vote(VoteType::Prevote, nil())))),
            frame("a liveness prevote for a value", c, lm(&LM::Vote(vote(VoteType::Prevote, val())))),
            frame("a liveness precommit for a value", c, lm(&LM::Vote(vote(VoteType::Precommit, val())))),
            frame("a round certificate of precommit type", c, lm(&round_certificate(RoundCertificateType::Precommit))),
        ]
    }
    /// Every kind of message of the proposal-parts channel, and the status of the sync channel.
    fn part_and_status_frames() -> Vec<Frame> {
        let c = Channel::ProposalParts;
        let init = HkProposalPart::Init(HkProposalInit {
            height: HkHeight::new(7),
            round: Round::new(2),
            pol_round: Round::Nil,
            proposer: addr(7),
        });
        let batch = HkProposalPart::TxBatch(Bytes::from_static(b"a tx batch"));
        let fin = HkProposalPart::Fin(HkProposalFin { value_id: value_id() });
        vec![
            frame("the first part of a stream", c, sm(&stream(0, StreamContent::Data(init)))),
            frame("a tx batch part", c, sm(&stream(1, StreamContent::Data(batch)))),
            frame("the closing part", c, sm(&stream(2, StreamContent::Data(fin)))),
            frame("the end of a stream", c, sm(&stream(3, StreamContent::Fin))),
            frame("a status", Channel::Sync, st(&status())),
        ]
    }
    fn all_frames() -> Vec<Frame> {
        let mut all = consensus_frames();
        all.extend(liveness_frames());
        all.extend(part_and_status_frames());
        all
    }

    /// The engine's own decode for the channel (the `Codec` impl its network actor calls).
    fn engine_accepts(channel: Channel, frame: &[u8]) -> bool {
        let bytes = Bytes::copy_from_slice(frame);
        match channel {
            Channel::Consensus => <HkCodec as Codec<SCM>>::decode(&HkCodec, bytes).is_ok(),
            Channel::Liveness => <HkCodec as Codec<LM>>::decode(&HkCodec, bytes).is_ok(),
            Channel::ProposalParts => <HkCodec as Codec<SM>>::decode(&HkCodec, bytes).is_ok(),
            Channel::Sync => <HkCodec as Codec<ST>>::decode(&HkCodec, bytes).is_ok(),
        }
    }

    /// The engine's decode of `frame`, encoded again; `None` when the frame does not decode.
    fn decoded_and_encoded(channel: Channel, frame: &[u8]) -> Option<Vec<u8>> {
        let bytes = Bytes::copy_from_slice(frame);
        match channel {
            Channel::Consensus => <HkCodec as Codec<SCM>>::decode(&HkCodec, bytes).ok().map(|m| scm(&m)),
            Channel::Liveness => <HkCodec as Codec<LM>>::decode(&HkCodec, bytes).ok().map(|m| lm(&m)),
            Channel::ProposalParts => <HkCodec as Codec<SM>>::decode(&HkCodec, bytes).ok().map(|m| sm(&m)),
            Channel::Sync => <HkCodec as Codec<ST>>::decode(&HkCodec, bytes).ok().map(|m| st(&m)),
        }
    }

    fn sig_len_ok(signature: &[u8]) -> bool {
        signature.len() == CONSENSUS_SIG_LEN
    }

    /// The shape rules written out once more, apart from the codec's decode functions: the
    /// frame decodes as the channel's wire form, every round except a proposal's `pol_round`
    /// is defined, and every signature has `CONSENSUS_SIG_LEN` bytes. Nothing else.
    fn rules_accept(channel: Channel, frame: &[u8]) -> bool {
        match channel {
            Channel::Consensus => match bincode::deserialize::<RawSignedConsensusMsg>(frame) {
                Ok(RawSignedConsensusMsg::Vote { vote, signature }) => !vote.round.is_nil() && sig_len_ok(&signature),
                Ok(RawSignedConsensusMsg::Proposal { proposal, signature }) => {
                    !proposal.round.is_nil() && sig_len_ok(&signature)
                }
                Err(_) => false,
            },
            Channel::Liveness => match bincode::deserialize::<RawLivenessMsg>(frame) {
                Ok(RawLivenessMsg::Vote { vote, signature }) => !vote.round.is_nil() && sig_len_ok(&signature),
                Ok(RawLivenessMsg::PolkaCertificate(c)) => {
                    !c.round.is_nil() && c.polka_signatures.iter().all(|s| sig_len_ok(&s.signature))
                }
                Ok(RawLivenessMsg::SkipRoundCertificate(c)) => {
                    !c.round.is_nil() && c.round_signatures.iter().all(|s| sig_len_ok(&s.signature))
                }
                Err(_) => false,
            },
            Channel::ProposalParts => bincode::deserialize::<RawStreamMessage>(frame).is_ok(),
            Channel::Sync => bincode::deserialize::<RawStatus>(frame).is_ok(),
        }
    }

    /// The verdicts of the relay check, of the engine's decode and of the shape rules.
    fn verdicts(channel: Channel, frame: &[u8]) -> (bool, bool, bool) {
        (relay_shape(channel, frame).is_ok(), engine_accepts(channel, frame), rules_accept(channel, frame))
    }
    const PASS: (bool, bool, bool) = (true, true, true);
    const NO_PASS: (bool, bool, bool) = (false, false, false);

    /// Each frame whole, cut at every length, and with every single byte changed in two ways:
    /// the relay check, the engine's decode and the shape rules give one verdict, none panics,
    /// and a frame that lacks its end never passes.
    fn one_verdict_on_every_cut_and_every_changed_byte(frames: Vec<Frame>) {
        for f in frames {
            assert_eq!(verdicts(f.channel, &f.bytes), PASS, "{}", f.what);
            for cut in 0..f.bytes.len() {
                assert_eq!(verdicts(f.channel, &f.bytes[..cut]), NO_PASS, "{} cut to {cut} bytes", f.what);
            }
            let mut changed = f.bytes.clone();
            for at in 0..changed.len() {
                for mask in [0x01u8, 0xFF] {
                    changed[at] ^= mask;
                    let v = verdicts(f.channel, &changed);
                    assert!(v == PASS || v == NO_PASS, "{}, byte {at} changed by {mask:#04x}: {v:?}", f.what);
                    changed[at] ^= mask;
                }
            }
            assert_eq!(changed, f.bytes);
        }
    }

    #[test]
    fn every_frame_this_codec_writes_passes_the_relay_check_and_the_engine_decode() {
        for f in all_frames() {
            assert_eq!(verdicts(f.channel, &f.bytes), PASS, "{}", f.what);
            assert_eq!(
                decoded_and_encoded(f.channel, &f.bytes).as_deref(),
                Some(&f.bytes[..]),
                "{}: it decodes to the message that was encoded",
                f.what
            );
        }
        // A proposal and a tx batch part that carry a 25 MB value.
        let big = Bytes::from(vec![0x42u8; 25 * 1024 * 1024]);
        let frame = scm(&proposal(Round::Nil, big.clone()));
        assert!(frame.len() > big.len());
        assert_eq!(verdicts(Channel::Consensus, &frame), PASS, "a proposal with a 25 MB value");
        drop(frame);
        let frame = sm(&stream(1, StreamContent::Data(HkProposalPart::TxBatch(big))));
        assert_eq!(verdicts(Channel::ProposalParts, &frame), PASS, "a tx batch part of 25 MB");
    }

    #[test]
    fn a_vote_for_nil_of_either_type_passes_on_the_consensus_and_the_liveness_channel() {
        for typ in [VoteType::Prevote, VoteType::Precommit] {
            let for_nil = scm(&SCM::Vote(vote(typ, nil())));
            let for_value = scm(&SCM::Vote(vote(typ, val())));
            assert_eq!(verdicts(Channel::Consensus, &for_nil), PASS, "{typ:?} for nil, consensus channel");
            assert_eq!(verdicts(Channel::Consensus, &for_value), PASS, "{typ:?} for a value, consensus channel");
            // Votes have two lengths: a vote for nil lacks the 32 bytes of the value id.
            assert_eq!(for_nil.len() + 32, for_value.len(), "{typ:?}, consensus channel");

            let for_nil = lm(&LM::Vote(vote(typ, nil())));
            let for_value = lm(&LM::Vote(vote(typ, val())));
            assert_eq!(verdicts(Channel::Liveness, &for_nil), PASS, "{typ:?} for nil, liveness channel");
            assert_eq!(verdicts(Channel::Liveness, &for_value), PASS, "{typ:?} for a value, liveness channel");
            assert_eq!(for_nil.len() + 32, for_value.len(), "{typ:?}, liveness channel");
        }
    }

    #[test]
    fn a_proposal_passes_with_and_without_a_pol_round() {
        for pol_round in [Round::Nil, Round::new(0), Round::new(1)] {
            let frame = scm(&proposal(pol_round, Bytes::from_static(b"txs")));
            assert_eq!(verdicts(Channel::Consensus, &frame), PASS, "pol_round {pol_round:?}");
        }
    }

    #[test]
    fn a_signature_of_another_length_or_a_round_nil_does_not_pass() {
        let other_lens = [0, 10, CONSENSUS_SIG_LEN - 1, CONSENSUS_SIG_LEN + 1];
        for typ in [VoteType::Prevote, VoteType::Precommit] {
            for value in [nil(), val()] {
                for len in other_lens {
                    let v = vote_with(typ, value, Round::new(2), len);
                    assert_eq!(verdicts(Channel::Consensus, &scm(&SCM::Vote(v))), NO_PASS, "vote, {len} bytes");
                    let v = vote_with(typ, value, Round::new(2), len);
                    assert_eq!(verdicts(Channel::Liveness, &lm(&LM::Vote(v))), NO_PASS, "liveness vote, {len} bytes");
                }
                let v = vote_with(typ, value, Round::Nil, CONSENSUS_SIG_LEN);
                assert_eq!(verdicts(Channel::Consensus, &scm(&SCM::Vote(v))), NO_PASS, "vote, round Nil");
                let v = vote_with(typ, value, Round::Nil, CONSENSUS_SIG_LEN);
                assert_eq!(verdicts(Channel::Liveness, &lm(&LM::Vote(v))), NO_PASS, "liveness vote, round Nil");
            }
        }
        for len in other_lens {
            let p = proposal_with(Round::new(2), Round::Nil, Bytes::from_static(b"txs"), len);
            assert_eq!(verdicts(Channel::Consensus, &scm(&p)), NO_PASS, "proposal, {len} bytes");
        }
        let p = proposal_with(Round::Nil, Round::Nil, Bytes::from_static(b"txs"), CONSENSUS_SIG_LEN);
        assert_eq!(verdicts(Channel::Consensus, &scm(&p)), NO_PASS, "proposal, round Nil");
    }

    #[test]
    fn a_frame_gets_one_verdict_on_every_channel() {
        for f in all_frames() {
            for channel in CHANNELS {
                let v = verdicts(channel, &f.bytes);
                assert!(v == PASS || v == NO_PASS, "{} read on {channel:?}: {v:?}", f.what);
            }
        }
    }

    /// The decode reads the front of its input (`bincode::deserialize`), so bytes behind a
    /// message change neither the engine's decode nor the relay check: both accept the frame
    /// and decode the same message.
    #[test]
    fn bytes_behind_a_message_change_neither_the_engine_decode_nor_the_relay_check() {
        for f in all_frames() {
            for extra in [1usize, 32, 4096] {
                let mut longer = f.bytes.clone();
                longer.extend(std::iter::repeat(0x5Au8).take(extra));
                assert_eq!(verdicts(f.channel, &longer), PASS, "{} with {extra} bytes behind it", f.what);
                assert_eq!(
                    decoded_and_encoded(f.channel, &longer).as_deref(),
                    Some(&f.bytes[..]),
                    "{} with {extra} bytes behind it decodes to the same message",
                    f.what
                );
            }
        }
    }

    #[test]
    fn the_relay_check_and_the_engine_decode_agree_on_every_changed_consensus_frame() {
        one_verdict_on_every_cut_and_every_changed_byte(consensus_frames().into_iter().take(4).collect());
    }

    #[test]
    fn the_relay_check_and_the_engine_decode_agree_on_every_changed_liveness_frame() {
        one_verdict_on_every_cut_and_every_changed_byte(liveness_frames().into_iter().take(3).collect());
    }

    #[test]
    fn the_relay_check_and_the_engine_decode_agree_on_every_changed_part_and_status_frame() {
        one_verdict_on_every_cut_and_every_changed_byte(part_and_status_frames());
    }

    /// A sync response of `values` values, each certified by `signatures` signatures. The
    /// values' sizes, the certificates' rounds and the signatures' lengths differ from one to
    /// the next, so a length that is counted for the wrong part shows.
    fn response(values: usize, signatures: usize, value_len: usize) -> Response<HkContext> {
        let values: Vec<RawDecidedValue<HkContext>> = (0..values)
            .map(|i| RawDecidedValue {
                value_bytes: Bytes::from(vec![0x42u8; value_len + i]),
                certificate: CommitCertificate {
                    height: HkHeight::new(100 + i as u64),
                    round: if i % 2 == 0 { Round::new(i as u32) } else { Round::Nil },
                    value_id: value_id(),
                    commit_signatures: (0..signatures)
                        .map(|s| CommitSignature {
                            address: addr(s as u8),
                            signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN - s % 3]),
                        })
                        .collect(),
                },
            })
            .collect();
        Response::ValueResponse(ValueResponse { start_height: HkHeight::new(100), values })
    }

    #[test]
    fn the_encoded_length_of_a_sync_response_is_the_length_of_its_encoding() {
        let shapes = [
            (0, 0, 0),
            (1, 0, 0),
            (1, 1, 0),
            (1, 1, 1),
            (2, 7, 1_000),
            (3, 4, 70_000),
            (20, 100, 1_000),
            (1, 7, 3 * 1024 * 1024),
        ];
        for (values, signatures, value_len) in shapes {
            let r = response(values, signatures, value_len);
            let encoded = <HkCodec as Codec<Response<HkContext>>>::encode(&HkCodec, &r).expect("a response encodes");
            let len = <HkCodec as HasEncodedLen<Response<HkContext>>>::encoded_len(&HkCodec, &r)
                .expect("the length of a response is counted");
            assert_eq!(
                len,
                encoded.len(),
                "{values} values from {value_len} bytes, {signatures} signatures each"
            );
        }
        // A response without values is its start height and an empty list.
        let empty = response(0, 0, 0);
        let len = <HkCodec as HasEncodedLen<Response<HkContext>>>::encoded_len(&HkCodec, &empty).expect("counted");
        assert_eq!(len, 16);
    }
}
