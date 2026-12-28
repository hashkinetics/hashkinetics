//! HK-R8 "abstain-while-behind" evidence — regression tests for VZ-2 (v0.19.10).
//!
//! Until v0.19.10 a future-height VOTE or PROPOSAL recorded an R8 height claim from the frame's
//! address field before any signature check, so two keyless frames naming two public member
//! addresses silenced every seat they reached. The fix (`ops/ROLL-v0.19.10-VZ2-2026-11-03.md` §1):
//! a claim is recorded only after the vote's signature VERIFIES under the named member's current
//! operational key; the trigger is power-weighted (claimants above one third of the set's power);
//! proposals no longer count; failed verifications are budgeted per address per window; claims are
//! pruned as our height advances; and the future-height input buffer is bounded (§1.4, v2): every
//! buffered input is confined to the window `h ..= h + BUFFER_HEIGHT_WINDOW`; a vote must name a
//! current-set member and is buffered only after its signature verifies, with dedup and the
//! per-address round cap applied to verified entries only; a proposal must come from the scheduled
//! proposer, first for its round, within the per-height round cap, and is buffered only after its
//! signature verifies; the host's proposed value follows the proposal rules without verification;
//! non-members, out-of-window frames and taken slots are dropped BEFORE any verification. In the
//! same release a vote or proposal whose round is `Round::Nil` is refused at the top of `on_vote` /
//! `on_proposal`, before any height branch, verification or buffering (found while writing these
//! tests: on the current-height path such a proposal reached `select_proposer`, which asserts a
//! defined round — a panic on the consensus actor from a frame nobody signed).
//!
//! The tests at the end pin the vote keeper's rule: one vote per validator per round and type,
//! the first copy whose signature verified; a vote for another value is kept as evidence.
//!
//! Every input enters through the real core-consensus entry point, the `process!` macro, which runs
//! `handle()` as a coroutine and hands every yielded `Effect` to the recorder below — the same path
//! the engine feeds network votes and proposals into (engine/src/consensus.rs `process_input`). A
//! signature can only be checked through `Effect::VerifySignature`, so the effect log is the proof
//! of whether (and how often) a check was requested.
//!
//! The recorder answers `VerifySignature` by signature MARKER (no LMS runs here):
//!   - all-zero bytes (a frame no key ever signed)              → false, as the real verifier does
//!     (hk-crypto hashsig.rs: `!verify(msg, &vec![0u8; CONSENSUS_SIG_LEN], &pk)`);
//!   - 0xA5-filled (a vote this harness itself "signed": honest) → true, also when its last eight
//!     bytes carry a sequence number (`signed_sig`);
//!   - 0x5A-filled (a key we do not hold, e.g. rotated after our height) → false;
//! and resumes every `SignVote` / `SignProposal` with a NEW honest signature, the 0xA5 marker with
//! the signer's sequence number in its last eight bytes (v0.19.12): a stateful hash-based signer
//! spends another one-time leaf on every signature, so the same vote signed twice has two valid
//! signatures with different bytes. It answers the commit, polka and round certificate checks as
//! the engine's verifier does (signing `ext.rs`). Every signature has the wire length the codec
//! admits (RZ-1: exactly `CONSENSUS_SIG_LEN` = 9,140 bytes).
//!
//! Thread safety: the captured log is process-wide, so every test that builds a `Node` holds the
//! `SERIAL` guard for its whole body (the guard lives in the `Node`); the file is safe under the
//! default thread count. A test never holds two `Node`s at once (that would deadlock on `SERIAL`).
//!
//! Run from WSL, in `chain/`:
//!   CARGO_TARGET_DIR=$HOME/hk-target-chain cargo test --offline -p hk-consensus --test r8_claims -- --nocapture --test-threads=1
//! The opt-out test is `#[ignore]`d and needs its own process with the env set:
//!   HK_ABSTAIN_GAP=0 CARGO_TARGET_DIR=$HOME/hk-target-chain cargo test --offline -p hk-consensus --test r8_claims -- --ignored --nocapture --test-threads=1

use std::sync::{Mutex, MutexGuard, Once};

use bytes::Bytes;
use hk_consensus::{
    HkAddress, HkContext, HkHeight, HkProposal, HkPub, HkSig, HkValidator, HkValidatorSet,
    HkValue, HkVote,
};
use malachitebft_core_consensus::{
    BufferAdmission, ConsensusMsg, Effect, Error, Input, LivenessMsg, Params, ProposedValue, Resumable,
    Resume, Role, SignedConsensusMsg, State, ThresholdParams, WalEntry, BUFFER_HEIGHT_WINDOW,
    BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT, BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS,
    CLAIM_FAILURE_WARNS_PER_WINDOW,
};
use malachitebft_core_types::{
    CertificateError, CommitCertificate, CommitSignature, Context as _, NilOrVal, PolkaCertificate, Round,
    RoundCertificate, RoundCertificateType, SignedMessage, SignedProposal, SignedVote, Threshold,
    ThresholdParam, Timeout, Validity, ValueOrigin, ValuePayload, VoteType, VotingPower,
};
use malachitebft_metrics::Metrics;

/// The consensus signature length the codec admits (hk-node codec.rs `sig`, RZ-1).
const SIG_LEN: usize = hk_crypto::hashsig::CONSENSUS_SIG_LEN;
/// The node under test sits at height 40; the far-future claim is 96 (as in the report).
const H: u64 = 40;
const CLAIM: u64 = 96;
/// The shipped default gap (`HkContext::abstain_threshold`, `HK_ABSTAIN_GAP` unset).
const GAP: u64 = 20;
/// app/src/spawn.rs `queue_capacity` = sync.parallel_requests (5) × sync.batch_size (20).
const QUEUE_CAPACITY: usize = 100;

// The warn-throttle and buffer constants (`CLAIM_FAILURE_WARNS_PER_WINDOW`,
// `BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS`, `BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT`,
// `BUFFER_HEIGHT_WINDOW`) are imported from core-consensus, which re-exports them for these tests;
// `preconditions_…` pins them to the design's numbers (ROLL §1.4), so a change on either
// side comes back through this file.

/// Signature markers (the whole 9,140-byte signature is filled with one byte).
const ZERO: u8 = 0x00; // no key ever signed this
const HONEST: u8 = 0xA5; // this harness's own signer: verifies
const ROTATED: u8 = 0x5A; // a key we do not hold (rotated after our height): refused

/// The warn the vote handler logs once per address per warn window (vote.rs).
const FAILED_VERIFY_WARN: &str = "failed signature verification";
/// The once-per-height R8 line (driver.rs).
const R8_LINE: &str = "R8: behind the network";

fn sig(marker: u8) -> HkSig {
    HkSig(vec![marker; SIG_LEN])
}

/// The `n`-th signature of the recorder's signer: the honest marker with `n` in its last eight
/// bytes. It verifies as `sig(HONEST)` does, and signatures with different `n` differ.
fn signed_sig(n: u64) -> HkSig {
    let mut s = vec![HONEST; SIG_LEN];
    s[SIG_LEN - 8..].copy_from_slice(&n.to_be_bytes());
    HkSig(s)
}

fn sig_marker(s: &[u8]) -> &'static str {
    if s.len() != SIG_LEN {
        "bad-length"
    } else if s.iter().all(|b| *b == ZERO) {
        "zero"
    } else if s[..SIG_LEN - 8].iter().all(|b| *b == HONEST) {
        "honest"
    } else if s.iter().all(|b| *b == ROTATED) {
        "rotated"
    } else {
        "other"
    }
}

/// What the recorder answers to `Effect::VerifySignature`: only the harness's own marker verifies.
fn harness_verifies(s: &[u8]) -> bool {
    sig_marker(s) == "honest"
}

// ---------------------------------------------------------------------------------------------
// Serialisation and logging: core-consensus's own lines, captured and echoed.
// ---------------------------------------------------------------------------------------------

/// Held by every `Node` for the test's lifetime: the captured log below is process-wide.
static SERIAL: Mutex<()> = Mutex::new(());

static LOG_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct TeeWriter;

impl std::io::Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG_BUF.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(buf);
        print!("{}", String::from_utf8_lossy(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_tracing() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_env("HK_TEST_LOG").unwrap_or_else(
            |_| tracing_subscriber::EnvFilter::new("informalsystems_malachitebft_core_consensus=info"),
        );
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(|| TeeWriter)
            .without_time()
            .with_ansi(false)
            .try_init();
    });
}

/// Clear the captured log. Call it only while holding `SERIAL` (i.e. after the `Node` is built).
fn clear_captured_log() {
    LOG_BUF.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn captured_log() -> String {
    String::from_utf8_lossy(&LOG_BUF.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
}

// ---------------------------------------------------------------------------------------------
// Effect recorder.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Rec {
    kind: &'static str,
    detail: String,
}

#[derive(Default)]
struct Harness {
    log: Vec<Rec>,
    /// How many signatures the recorder's signer has made. `clear` keeps the count, so every
    /// signature the signer returns differs from every earlier one (`signed_sig`).
    signed: u64,
    /// The commit certificate handed over with each `Effect::Decide`, in order.
    decided: Vec<CommitCertificate<HkContext>>,
    /// v0.19.14: every entry handed to `Effect::WalAppend`, in order: what a restart reads
    /// back. `clear` keeps it.
    wal: Vec<WalEntry<HkContext>>,
    /// v0.19.14: when set, the recorder's signer refuses every request, as a signing provider
    /// does that may not sign (a used-up tree, a place the sign record does not allow).
    refuse_signing: bool,
    /// When set, the recorder's signer refuses every prevote and signs everything else, as a
    /// signing provider does whose sign record does not allow the prevote of a round and
    /// allows the precommit above it.
    refuse_prevotes: bool,
}

impl Harness {
    fn count(&self, kind: &str) -> usize {
        self.log.iter().filter(|r| r.kind == kind).count()
    }
    fn kinds(&self) -> Vec<&'static str> {
        self.log.iter().map(|r| r.kind).collect()
    }
    fn first(&self, kind: &str) -> Option<&Rec> {
        self.log.iter().find(|r| r.kind == kind)
    }
    fn details(&self, kind: &str) -> Vec<String> {
        self.log.iter().filter(|r| r.kind == kind).map(|r| r.detail.clone()).collect()
    }
    fn clear(&mut self) {
        self.log.clear();
        self.decided.clear();
    }
}

fn rec(log: &mut Vec<Rec>, kind: &'static str, detail: String) {
    log.push(Rec { kind, detail });
}

fn on_effect(h: &mut Harness, effect: Effect<HkContext>) -> Result<Resume<HkContext>, String> {
    let log = &mut h.log;
    Ok(match effect {
        Effect::ResetTimeouts(r) => {
            rec(log, "ResetTimeouts", String::new());
            r.resume_with(())
        }
        Effect::CancelAllTimeouts(r) => {
            rec(log, "CancelAllTimeouts", String::new());
            r.resume_with(())
        }
        Effect::CancelTimeout(t, r) => {
            rec(log, "CancelTimeout", format!("{t}"));
            r.resume_with(())
        }
        Effect::ScheduleTimeout(t, r) => {
            rec(log, "ScheduleTimeout", format!("{t}"));
            r.resume_with(())
        }
        Effect::StartRound(h, round, proposer, role, r) => {
            rec(log, "StartRound", format!("h={h} r={round} proposer={proposer} role={role:?}"));
            r.resume_with(())
        }
        Effect::PublishConsensusMsg(msg, r) => {
            let d = match &msg {
                SignedConsensusMsg::Vote(v) => format!(
                    "vote {:?} h={} r={} value={:?} addr={}",
                    v.message.typ, v.message.height, v.message.round, v.message.value,
                    v.message.validator_address
                ),
                SignedConsensusMsg::Proposal(p) => {
                    format!("proposal h={} r={}", p.message.height, p.message.round)
                }
            };
            rec(log, "PublishConsensusMsg", d);
            r.resume_with(())
        }
        Effect::PublishLivenessMsg(msg, r) => {
            // v0.19.14: what was published: a polka certificate by its round and value.
            let d = match &msg {
                LivenessMsg::PolkaCertificate(c) => {
                    format!("polka h={} r={} value={}", c.height, c.round, c.value_id)
                }
                LivenessMsg::SkipRoundCertificate(c) => format!("skip h={} r={}", c.height, c.round),
                LivenessMsg::Vote(v) => format!("vote h={} r={}", v.message.height, v.message.round),
            };
            rec(log, "PublishLivenessMsg", d);
            r.resume_with(())
        }
        Effect::RepublishVote(_, r) => {
            rec(log, "RepublishVote", String::new());
            r.resume_with(())
        }
        Effect::RepublishRoundCertificate(_, r) => {
            rec(log, "RepublishRoundCertificate", String::new());
            r.resume_with(())
        }
        Effect::GetValue(h, round, _t, r) => {
            rec(log, "GetValue", format!("h={h} r={round}"));
            r.resume_with(())
        }
        Effect::RestreamProposal(h, round, _vr, _a, _id, r) => {
            rec(log, "RestreamProposal", format!("h={h} r={round}"));
            r.resume_with(())
        }
        // v0.19.12: the value of a signature-verified proposal, on its way to the host.
        Effect::VerifiedProposal(p, r) => {
            rec(
                log,
                "VerifiedProposal",
                format!(
                    "h={} r={} pol={} addr={} value={} sig={}",
                    p.message.height,
                    p.message.round,
                    p.message.pol_round,
                    p.message.validator_address,
                    p.message.value.id(),
                    sig_marker(&p.signature.0)
                ),
            );
            r.resume_with(())
        }
        Effect::ValidSyncValue(_, _, r) => {
            rec(log, "ValidSyncValue", String::new());
            r.resume_with(())
        }
        Effect::InvalidSyncValue(_, _, _, r) => {
            rec(log, "InvalidSyncValue", String::new());
            r.resume_with(())
        }
        Effect::Decide(c, _, r) => {
            rec(
                log,
                "Decide",
                format!("h={} r={} signatures={}", c.height, c.round, c.commit_signatures.len()),
            );
            h.decided.push(c);
            r.resume_with(())
        }
        Effect::SignVote(vote, r) => {
            if h.refuse_signing || (h.refuse_prevotes && vote.typ == VoteType::Prevote) {
                rec(log, "SignRefused", format!("vote {:?} h={} r={}", vote.typ, vote.height, vote.round));
                return Err("the signer refuses".to_string());
            }
            rec(
                log,
                "SignVote",
                format!(
                    "{:?} h={} r={} value={:?} addr={}",
                    vote.typ, vote.height, vote.round, vote.value, vote.validator_address
                ),
            );
            // v0.19.12: every call returns a new valid signature, as a stateful hash-based
            // signer does.
            h.signed += 1;
            r.resume_with(SignedMessage::new(vote, signed_sig(h.signed)))
        }
        Effect::SignProposal(p, r) => {
            if h.refuse_signing {
                rec(log, "SignRefused", format!("proposal h={} r={}", p.height, p.round));
                return Err("the signer refuses".to_string());
            }
            rec(
                log,
                "SignProposal",
                format!("h={} r={} pol={} value={}", p.height, p.round, p.pol_round, p.value.id()),
            );
            h.signed += 1;
            r.resume_with(SignedMessage::new(p, signed_sig(h.signed)))
        }
        Effect::VerifySignature(msg, _pk, r) => {
            let marker = sig_marker(&msg.signature.0);
            // v0.19.12: the real provider also refuses a proposal whose value id is not
            // the hash of the bytes it carries (hk-consensus provider.rs, tested there against
            // a real key). The recorder answers as the provider does and marks the reason.
            let (what, id_ok) = match &msg.message {
                ConsensusMsg::Vote(v) => {
                    (format!("vote h={} addr={}", v.height, v.validator_address), true)
                }
                ConsensusMsg::Proposal(p) => (
                    format!("proposal h={} addr={}", p.height, p.validator_address),
                    HkValue::new(p.value.txs.clone()).id() == p.value.id(),
                ),
            };
            let reason = if id_ok { "" } else { " id-mismatch" };
            rec(log, "VerifySignature", format!("{what} sig={marker}{reason}"));
            r.resume_with(harness_verifies(&msg.signature.0) && id_ok)
        }
        // v0.19.12: the certificate checks answer as the engine's verifier does
        // (`certificate_verdict`).
        Effect::VerifyCommitCertificate(c, set, t, r) => {
            let signers: Vec<(HkAddress, bool)> = c
                .commit_signatures
                .iter()
                .map(|s| (s.address, harness_verifies(&s.signature.0)))
                .collect();
            let verdict = certificate_verdict(&signers, &set, t.quorum);
            rec(log, "VerifyCommitCertificate", verdict_detail(&verdict));
            r.resume_with(verdict)
        }
        Effect::VerifyPolkaCertificate(c, set, t, r) => {
            let signers: Vec<(HkAddress, bool)> = c
                .polka_signatures
                .iter()
                .map(|s| (s.address, harness_verifies(&s.signature.0)))
                .collect();
            let verdict = certificate_verdict(&signers, &set, t.quorum);
            rec(log, "VerifyPolkaCertificate", verdict_detail(&verdict));
            r.resume_with(verdict)
        }
        Effect::VerifyRoundCertificate(c, set, t, r) => {
            let prevote_in_precommit_cert = c.round_signatures.iter().find(|s| {
                c.cert_type == RoundCertificateType::Precommit && s.vote_type == VoteType::Prevote
            });
            let verdict = match prevote_in_precommit_cert {
                Some(s) => Err(CertificateError::InvalidVoteType(s.address)),
                None => {
                    let signers: Vec<(HkAddress, bool)> = c
                        .round_signatures
                        .iter()
                        .map(|s| (s.address, harness_verifies(&s.signature.0)))
                        .collect();
                    let threshold = match c.cert_type {
                        RoundCertificateType::Precommit => t.quorum,
                        RoundCertificateType::Skip => t.honest,
                    };
                    certificate_verdict(&signers, &set, threshold)
                }
            };
            rec(log, "VerifyRoundCertificate", verdict_detail(&verdict));
            r.resume_with(verdict)
        }
        Effect::WalAppend(height, e, r) => {
            let kind = match &e {
                WalEntry::ConsensusMsg(SignedConsensusMsg::Vote(_)) => "vote",
                WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(_)) => "proposal",
                WalEntry::Timeout(_) => "timeout",
                WalEntry::ProposedValue(_) => "value",
            };
            rec(log, "WalAppend", format!("h={height} {kind}"));
            // v0.19.14: the entry itself is kept too, in order (`Harness::wal`).
            h.wal.push(e);
            r.resume_with(())
        }
        Effect::ExtendVote(_, _, _, r) => {
            rec(log, "ExtendVote", String::new());
            r.resume_with(None)
        }
        Effect::VerifyVoteExtension(_, _, _, _, _, r) => {
            rec(log, "VerifyVoteExtension", String::new());
            r.resume_with(Ok(()))
        }
    })
}

/// What the recorder answers to a certificate check, as the engine's verifier does (signing
/// `ext.rs`): a validator named twice or a non-member refuses the certificate, and the power of
/// the signatures that verify must reach the threshold. `signers` holds, in the certificate's
/// order, each signature's address and whether it verifies (by marker).
fn certificate_verdict(
    signers: &[(HkAddress, bool)],
    set: &HkValidatorSet,
    threshold: ThresholdParam,
) -> Result<(), CertificateError<HkContext>> {
    let mut seen: Vec<HkAddress> = Vec::new();
    let mut signed: VotingPower = 0;
    for (address, verifies) in signers {
        if seen.contains(address) {
            return Err(CertificateError::DuplicateVote(*address));
        }
        seen.push(*address);
        let Some(validator) = set.get_by_address(address) else {
            return Err(CertificateError::UnknownValidator(*address));
        };
        if *verifies {
            signed += validator.voting_power;
        }
    }
    let total = set.total_voting_power();
    if threshold.is_met(signed, total) {
        Ok(())
    } else {
        Err(CertificateError::NotEnoughVotingPower {
            signed,
            total,
            expected: threshold.min_expected(total),
        })
    }
}

fn verdict_detail(verdict: &Result<(), CertificateError<HkContext>>) -> String {
    match verdict {
        Ok(()) => "ok".to_string(),
        Err(e) => e.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Validator sets and one node = one core-consensus State<HkContext> + its effect log.
// ---------------------------------------------------------------------------------------------

/// Validators built the way hk-consensus's own unit tests build them (context.rs tests): fake
/// 48-byte roots, fake 60-byte operational keys, no LMS key generation. `HkValidatorSet::new`
/// sorts by power descending, then address ascending; the node under test is always index 0.
fn validator(i: u8, power: VotingPower) -> HkValidator {
    HkValidator::new(vec![10 + i; 48], HkPub(vec![1 + i; 60]), power)
}

/// Four equal seats (a 4×1 devnet; total 4, more than one third = 2 seats).
fn equal_set() -> HkValidatorSet {
    HkValidatorSet::new((0..4u8).map(|i| validator(i, 1)))
}

/// The testnet-1 shape: four founders at power 4 and seven externals at power 1 (total 23;
/// more than one third = power 8). After sorting, indices 0..4 are founders, 4..11 externals.
fn testnet_set() -> HkValidatorSet {
    let powers: [VotingPower; 11] = [4, 4, 4, 4, 1, 1, 1, 1, 1, 1, 1];
    HkValidatorSet::new(powers.iter().enumerate().map(|(i, p)| validator(i as u8, *p)))
}

struct Node {
    st: State<HkContext>,
    m: Metrics,
    h: Harness,
    set: HkValidatorSet,
    /// In set order (power desc, address asc). `addrs[0]` is this node unless built otherwise.
    addrs: Vec<HkAddress>,
    /// Serialises the tests (the captured log is process-wide). Declared last: released last.
    _serial: MutexGuard<'static, ()>,
}

impl Node {
    fn build(set: HkValidatorSet, address: HkAddress, height: u64, enabled: bool) -> Self {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        init_tracing();
        let addrs: Vec<HkAddress> = set.iter().map(|v| v.address).collect();
        let params = Params {
            initial_height: HkHeight::new(height),
            initial_validator_set: set.clone(),
            address,
            threshold_params: ThresholdParams::default(), // app/src/spawn.rs: 2f+1 / f+1
            value_payload: ValuePayload::ProposalAndParts, // hk-node main.rs
            enabled,
        };
        let st = State::new(HkContext::new(), params, QUEUE_CAPACITY);
        Self { st, m: Metrics::new(), h: Harness::default(), set, addrs, _serial: serial }
    }

    /// Four equal seats, this node = index 0, consensus enabled.
    fn at(height: u64) -> Self {
        let set = equal_set();
        let me = set.iter().next().unwrap().address;
        Self::build(set, me, height, true)
    }

    /// The testnet shape, this node = index 0 (a founder), consensus enabled.
    fn testnet_at(height: u64) -> Self {
        let set = testnet_set();
        let me = set.iter().next().unwrap().address;
        Self::build(set, me, height, true)
    }

    /// Feed one input through the real entry point, recording every effect.
    fn feed(&mut self, input: Input<HkContext>) {
        self.try_feed(input).expect("core-consensus returned an error");
    }

    /// The same, returning what core-consensus returned instead of requiring Ok.
    fn try_feed(&mut self, input: Input<HkContext>) -> Result<(), Error<HkContext>> {
        malachitebft_core_consensus::process!(
            input: input,
            state: &mut self.st,
            metrics: &self.m,
            with: effect => on_effect(&mut self.h, effect)
        )
    }

    fn start_height(&mut self, height: u64) {
        let set = self.set.clone();
        self.start_height_with(height, set);
    }

    fn start_height_with(&mut self, height: u64, set: HkValidatorSet) {
        self.feed(Input::StartHeight(HkHeight::new(height), set, false));
    }

    /// The round-0 propose timeout: the driver emits our prevote nil (or, under R8, nothing).
    fn propose_timeout(&mut self) {
        self.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(0))));
    }

    fn tip(&self) -> Option<u64> {
        self.st.corroborated_peer_tip().map(|h| h.as_u64())
    }

    fn claims(&self) -> Vec<(HkAddress, u64)> {
        self.st.peer_height_claims.iter().map(|(a, h)| (*a, h.as_u64())).collect()
    }

    /// Failed claim verifications per address in the current warn window (they throttle the
    /// warning).
    fn failures(&self) -> Vec<(HkAddress, u32)> {
        self.st.claim_failures_in_warn_window.clone()
    }

    fn evidence(&self) -> (Vec<(HkAddress, u64, VotingPower)>, VotingPower, VotingPower) {
        let (c, w, t) = self.st.abstain_evidence();
        (c.into_iter().map(|(a, h, p)| (a, h.as_u64(), p)).collect(), w, t)
    }

    fn verifies(&self) -> usize {
        self.h.count("VerifySignature")
    }

    /// Inputs held in the future-height buffer (all heights).
    fn queued(&self) -> usize {
        self.st.input_queue.size()
    }

    /// Inputs the buffer refused since the node was built.
    fn dropped(&self) -> u64 {
        self.st.buffer_dropped_total
    }

    fn proposer(&self, height: u64, round: u32) -> HkAddress {
        *self.st.get_proposer(HkHeight::new(height), Round::new(round))
    }

    /// A member of the set other than `exclude` and other than this node.
    fn other_member(&self, exclude: HkAddress) -> HkAddress {
        *self.addrs.iter().find(|x| **x != exclude && **x != self.addrs[0]).unwrap()
    }
}

// ---------------------------------------------------------------------------------------------
// Frames.
// ---------------------------------------------------------------------------------------------

fn vote(height: u64, round: u32, typ: VoteType, addr: HkAddress, marker: u8) -> SignedVote<HkContext> {
    let v = match typ {
        VoteType::Prevote => {
            HkVote::new_prevote(HkHeight::new(height), Round::new(round), NilOrVal::Nil, addr)
        }
        VoteType::Precommit => {
            HkVote::new_precommit(HkHeight::new(height), Round::new(round), NilOrVal::Nil, addr)
        }
    };
    SignedMessage::new(v, sig(marker))
}

/// A vote no key ever signed: prevote nil at `height`, round 0, a public address, 9,140 zeros.
fn zero_vote(height: u64, addr: HkAddress) -> SignedVote<HkContext> {
    vote(height, 0, VoteType::Prevote, addr, ZERO)
}

/// An honest vote (the harness's own marker verifies).
fn honest_vote(height: u64, addr: HkAddress) -> SignedVote<HkContext> {
    vote(height, 0, VoteType::Prevote, addr, HONEST)
}

/// A vote signed with a key we do not hold (rotated after our height): refused.
fn rotated_vote(height: u64, addr: HkAddress) -> SignedVote<HkContext> {
    vote(height, 0, VoteType::Prevote, addr, ROTATED)
}

/// A vote whose round is Nil (−1): no honest validator ever emits one, but the wire admits it.
fn nil_round_vote(height: u64, typ: VoteType, addr: HkAddress, marker: u8) -> SignedVote<HkContext> {
    let v = match typ {
        VoteType::Prevote => HkVote::new_prevote(HkHeight::new(height), Round::Nil, NilOrVal::Nil, addr),
        VoteType::Precommit => {
            HkVote::new_precommit(HkHeight::new(height), Round::Nil, NilOrVal::Nil, addr)
        }
    };
    SignedMessage::new(v, sig(marker))
}

/// A proposal with its own tx payload (so two frames can differ) and the given signature marker.
fn proposal(height: u64, round: Round, addr: HkAddress, txs: &[u8], marker: u8) -> SignedProposal<HkContext> {
    SignedMessage::new(
        HkProposal::new(
            HkHeight::new(height),
            round,
            HkValue::new(Bytes::copy_from_slice(txs)),
            Round::Nil,
            addr,
        ),
        sig(marker),
    )
}

/// A proposal no key ever signed.
fn zero_proposal(height: u64, round: Round, addr: HkAddress, txs: &[u8]) -> SignedProposal<HkContext> {
    proposal(height, round, addr, txs, ZERO)
}

/// An honestly signed proposal.
fn honest_proposal(height: u64, round: Round, addr: HkAddress, txs: &[u8]) -> SignedProposal<HkContext> {
    proposal(height, round, addr, txs, HONEST)
}

/// The host's reassembled value for (height, round) attributed to `proposer` — no signature of
/// its own (the parts carried theirs).
fn proposed_value(height: u64, round: Round, proposer: HkAddress, txs: &[u8]) -> Input<HkContext> {
    Input::ProposedValue(
        ProposedValue {
            height: HkHeight::new(height),
            round,
            valid_round: Round::Nil,
            proposer,
            value: HkValue::new(Bytes::copy_from_slice(txs)),
            validity: Validity::Valid,
        },
        ValueOrigin::Consensus,
    )
}

// ---------------------------------------------------------------------------------------------
// Harness self-test and preconditions.
// ---------------------------------------------------------------------------------------------

/// The recorder answers VerifySignature by marker (zero → false, 0xA5 → true, 0x5A → false) and
/// resumes SignVote / SignProposal with 0xA5 signatures of the wire length. Since v0.19.12 every
/// signature it returns is new (the same vote signed twice: two signatures that differ and both
/// verify), and its certificate checks answer as `certificate_verdict` does.
#[test]
fn harness_answers_verify_by_signature_marker_and_signs_with_a5() {
    let set = equal_set();
    let a = set.iter().next().unwrap().address;
    let pk = HkPub(vec![1u8; 60]);
    let mut h = Harness::default();

    let verdict = |s: HkSig, h: &mut Harness| {
        let v = HkVote::new_prevote(HkHeight::new(CLAIM), Round::new(0), NilOrVal::Nil, a);
        let msg = SignedMessage::new(ConsensusMsg::Vote(v), s);
        let eff: Effect<HkContext> = Effect::VerifySignature(msg, pk.clone(), Default::default());
        match on_effect(h, eff) {
            Ok(Resume::SignatureValidity(b)) => b,
            other => panic!("unexpected resume {other:?}"),
        }
    };
    assert!(!verdict(sig(ZERO), &mut h), "an all-zero signature is refused");
    assert!(verdict(sig(HONEST), &mut h), "the harness's own 0xA5 signature verifies");
    assert!(!verdict(sig(ROTATED), &mut h), "a 0x5A signature (a key we do not hold) is refused");
    assert_eq!(h.count("VerifySignature"), 3);
    assert!(h.log[0].detail.ends_with("sig=zero"));
    assert!(h.log[1].detail.ends_with("sig=honest"));
    assert!(h.log[2].detail.ends_with("sig=rotated"));

    let sign_vote = |h: &mut Harness| {
        let v = HkVote::new_prevote(HkHeight::new(H), Round::new(0), NilOrVal::Nil, a);
        let eff: Effect<HkContext> = Effect::SignVote(v, Default::default());
        match on_effect(h, eff) {
            Ok(Resume::SignedVote(sv)) => sv.signature,
            other => panic!("unexpected resume {other:?}"),
        }
    };
    let (s1, s2) = (sign_vote(&mut h), sign_vote(&mut h));
    for s in [&s1, &s2] {
        assert_eq!(s.0.len(), SIG_LEN);
        assert_eq!(sig_marker(&s.0), "honest");
    }
    // A stateful hash-based signer spends another one-time leaf on every signature, so the same
    // vote signed twice has two valid signatures with different bytes.
    assert!(s1 != s2, "the same vote signed twice: two different signatures");
    assert!(s1 != sig(HONEST) && s2 != sig(HONEST), "and neither is the bare marker the tests use");
    assert!(verdict(s1, &mut h) && verdict(s2, &mut h), "both verify");

    let p = HkProposal::new(HkHeight::new(H), Round::new(0), HkValue::new(Bytes::new()), Round::Nil, a);
    let eff: Effect<HkContext> = Effect::SignProposal(p, Default::default());
    match on_effect(&mut h, eff) {
        Ok(Resume::SignedProposal(sp)) => assert_eq!(sig_marker(&sp.signature.0), "honest"),
        other => panic!("unexpected resume {other:?}"),
    }

    // v0.19.12: the certificate checks answer as the engine's verifier does.
    let addrs: Vec<HkAddress> = set.iter().map(|v| v.address).collect();
    let commit = |names: &[HkAddress], h: &mut Harness| {
        let c: CommitCertificate<HkContext> = CommitCertificate {
            height: HkHeight::new(H),
            round: Round::new(0),
            value_id: HkValue::new(Bytes::new()).id(),
            commit_signatures: names.iter().map(|x| CommitSignature::new(*x, sig(HONEST))).collect(),
        };
        let eff: Effect<HkContext> =
            Effect::VerifyCommitCertificate(c, set.clone(), ThresholdParams::default(), Default::default());
        match on_effect(h, eff) {
            Ok(Resume::CertificateValidity(v)) => v,
            other => panic!("unexpected resume {other:?}"),
        }
    };
    assert_eq!(commit(&addrs[..3], &mut h), Ok(()), "three of four, each named once");
    assert_eq!(
        commit(&[addrs[0], addrs[1], addrs[1], addrs[2]], &mut h),
        Err(CertificateError::DuplicateVote(addrs[1])),
        "a validator named twice refuses the certificate"
    );
    assert!(
        matches!(commit(&addrs[..2], &mut h), Err(CertificateError::NotEnoughVotingPower { .. })),
        "two of four is not a quorum"
    );
}

/// R8 is on with the shipped default gap 20, the env override is unset, the signature length is
/// the one the wire codec admits, and the shipped constants are the design's frozen numbers.
#[test]
fn preconditions_gap_on_by_default_and_design_constants() {
    assert!(std::env::var_os("HK_ABSTAIN_GAP").is_none(), "HK_ABSTAIN_GAP must be unset for this run");
    assert_eq!(HkContext::new().abstain_threshold(), Some(GAP));
    assert_eq!(GAP, 20);
    assert_eq!(SIG_LEN, 9_140);
    assert_eq!(
        CLAIM_FAILURE_WARNS_PER_WINDOW, 1,
        "one failed-verification warn per address per window"
    );
    assert_eq!(BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS, 8, "ROLL §1.4: 8 vote rounds per address per height");
    assert_eq!(BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT, 2, "ROLL §1.4: 2 proposal rounds per height");
    assert_eq!(BUFFER_HEIGHT_WINDOW, 4, "ROLL §1.4: buffered inputs within h ..= h + 4 only");
    assert!(
        H + BUFFER_HEIGHT_WINDOW < H + GAP,
        "the buffer window and the R8 claim path (≥ h + gap) are disjoint: a claim is never buffered"
    );
    assert!(ThresholdParams::default().honest.is_met(2, 4), "two of four equal seats are above one third");
    assert!(!ThresholdParams::default().honest.is_met(1, 4));
    assert!(ThresholdParams::default().honest.is_met(8, 23), "power 8 is above one third of 23");
    assert!(!ThresholdParams::default().honest.is_met(7, 23), "the seven externals are not");
    {
        let n = Node::at(H);
        assert_eq!(n.set.total_voting_power(), 4);
    }
    {
        let t = Node::testnet_at(H);
        assert_eq!(t.set.total_voting_power(), 23);
        assert_eq!(t.set.iter().filter(|v| v.voting_power == 4).count(), 4);
        assert_eq!(t.set.iter().next().unwrap().voting_power, 4, "the node under test is a founder");
    }
}

// ---------------------------------------------------------------------------------------------
// Forged (keyless) frames: verified, refused, inert.
// ---------------------------------------------------------------------------------------------

/// Two zero-signature future-height votes naming two other members: each costs exactly one
/// VerifySignature (the claim path), both are refused, no claim is recorded, no tip, no abstain,
/// the failure counter reads 2 — and nothing is buffered: 96 is outside the buffer window, so the
/// buffer drops them before any second verification.
#[test]
fn forged_future_votes_cost_one_verify_each_record_no_claim_and_are_not_buffered() {
    let mut n = Node::at(H);
    n.start_height(H);
    assert_eq!(n.st.height(), HkHeight::new(H));
    assert_eq!(n.st.round(), Round::new(0));
    assert!(n.st.is_active_validator());
    n.h.clear();

    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(zero_vote(CLAIM, a)));
    n.feed(Input::Vote(zero_vote(CLAIM, b)));

    println!("effects: {:?}", n.h.kinds());
    assert_eq!(n.verifies(), 2, "one signature check per frame, before any claim");
    assert_eq!(
        n.h.details("VerifySignature"),
        vec![format!("vote h={CLAIM} addr={a} sig=zero"), format!("vote h={CLAIM} addr={b} sig=zero")]
    );
    assert!(n.claims().is_empty(), "a refused signature records no claim");
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0, "96 > 40 + 4: outside the buffer window, nothing kept");
    assert_eq!(n.dropped(), 2, "both counted as buffer drops");
    assert_eq!(n.st.claim_verify_failures_total, 2);
    assert_eq!(n.failures(), vec![(a, 1), (b, 1)]);
}

/// After the two forged votes the propose timeout still yields our prevote: one SignVote and one
/// PublishConsensusMsg — the node keeps voting (the attack is inert).
#[test]
fn node_keeps_voting_after_forged_future_votes() {
    let mut n = Node::at(H);
    n.start_height(H);
    let sr = n.h.first("StartRound").expect("StartRound").detail.clone();
    assert!(sr.ends_with(&format!("role={:?}", Role::Validator)), "not the proposer at (40, 0): {sr}");
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(zero_vote(CLAIM, a)));
    n.feed(Input::Vote(zero_vote(CLAIM, b)));
    n.h.clear();

    n.propose_timeout();
    println!("effects after the propose timeout: {:?}", n.h.kinds());
    assert!(n.st.driver.step_is_prevote());
    assert_eq!(n.h.count("SignVote"), 1, "the node signs its prevote");
    assert!(n.h.first("SignVote").unwrap().detail.starts_with("Prevote h=40 r=0 value=Nil"));
    assert_eq!(n.h.count("PublishConsensusMsg"), 1, "and publishes it");
    assert_eq!(n.st.last_abstain_logged, None, "the R8 branch never ran");
    // Our own vote re-enters at the current height and is verified there (0xA5 → accepted).
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={H} addr={} sig=honest", n.addrs[0])]);
}

/// Control (unchanged path): the same zero-signature frame at the CURRENT height is verified once
/// and refused — no claim, not counted.
#[test]
fn forged_vote_at_current_height_is_verified_once_and_refused() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(zero_vote(H, a)));
    assert_eq!(n.verifies(), 1);
    assert!(n.claims().is_empty());
    assert!(!n.st.driver.votes().has_vote(&zero_vote(H, a)), "refused, not counted");
    assert_eq!(n.st.claim_verify_failures_total, 0, "the current-height path is not a claim path");
}

// ---------------------------------------------------------------------------------------------
// Honest claims: verified, weighted, they fire R8 and silence signing.
// ---------------------------------------------------------------------------------------------

/// Honest (0xA5) votes at 96 from two of four equal seats: two verifies, two claims, tip 96,
/// `should_abstain`, evidence = two claimants with weight 2 of 4; the propose timeout then yields
/// NO SignVote and the R8 notice is logged for height 40.
#[test]
fn honest_votes_from_two_of_four_fire_abstain_with_weighted_evidence() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));

    assert_eq!(n.verifies(), 2);
    assert!(n.h.details("VerifySignature").iter().all(|d| d.ends_with("sig=honest")));
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)]);
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain(), "96 >= 40 + 20 with 2 of 4 vouching");
    let (claimants, weight, total) = n.evidence();
    assert_eq!(claimants, vec![(a, CLAIM, 1), (b, CLAIM, 1)]);
    assert_eq!((weight, total), (2, 4));
    assert_eq!(n.st.claim_verify_failures_total, 0);
    assert_eq!(n.queued(), 0, "a claim is evidence, never a buffered input (outside the window)");
    assert_eq!(n.dropped(), 2);

    n.h.clear();
    n.propose_timeout();
    println!("effects after the propose timeout: {:?}", n.h.kinds());
    assert!(n.st.driver.step_is_prevote(), "the driver did reach the prevote step");
    assert_eq!(n.h.count("SignVote"), 0, "R8: no SignVote requested");
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "R8: nothing published");
    assert_eq!(n.st.last_abstain_logged, Some(HkHeight::new(H)), "the R8 branch ran once for 40");
}

/// One honest seat of four is not above one third: claim recorded, tip None, the node votes.
#[test]
fn honest_vote_from_one_of_four_does_not_fire() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.claims(), vec![(a, CLAIM)]);
    assert_eq!(n.tip(), None, "1 of 4 is not more than one third");
    assert!(!n.st.should_abstain());
    n.h.clear();
    n.propose_timeout();
    assert_eq!(n.h.count("SignVote"), 1, "the node keeps voting");
    assert_eq!(n.st.last_abstain_logged, None);
}

/// The proposer path is silenced too: at height 41 this node is round 0's proposer
/// ((41 − 1 + 0) mod 4 = index 0). Without claims it asks the app for a value; with honest claims
/// at 96 it requests nothing and signs nothing.
#[test]
fn honest_claims_silence_the_proposer_path_too() {
    {
        let mut c = Node::at(H);
        c.start_height(H);
        c.h.clear();
        c.start_height(H + 1);
        assert!(c.h.first("StartRound").unwrap().detail.ends_with(&format!("role={:?}", Role::Proposer)));
        assert_eq!(c.h.count("GetValue"), 1, "control: the proposer asks the app for a value");
    }

    let mut v = Node::at(H);
    v.start_height(H);
    let (a, b) = (v.addrs[1], v.addrs[2]);
    v.feed(Input::Vote(honest_vote(CLAIM, a)));
    v.feed(Input::Vote(honest_vote(CLAIM, b)));
    v.h.clear();
    v.start_height(H + 1);
    assert_eq!(v.claims().len(), 2, "claims above 41 survive the height change");
    assert!(v.st.should_abstain(), "96 >= 41 + 20");
    assert_eq!(v.h.count("GetValue"), 0, "R8: no value requested, so no proposal");
    assert_eq!(v.h.count("SignProposal"), 0);
    v.h.clear();
    v.propose_timeout();
    assert_eq!(v.h.count("SignVote"), 0);
    assert_eq!(v.st.last_abstain_logged, Some(HkHeight::new(H + 1)));
}

/// The gap boundary: at height 40 with gap 20, honest claims at 59 are filtered BEFORE any
/// verification (zero VerifySignature, no claim) and cannot fire; at 60 they are verified and fire.
/// Neither height is inside the buffer window, so none of the frames is kept.
#[test]
fn gap_boundary_claims_at_59_are_filtered_claims_at_60_fire() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);

    n.feed(Input::Vote(honest_vote(H + GAP - 1, a)));
    n.feed(Input::Vote(honest_vote(H + GAP - 1, b)));
    assert_eq!(n.verifies(), 0, "59 < 40 + 20: no verification spent on a claim that cannot fire");
    assert!(n.claims().is_empty());
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0, "59 > 40 + 4: outside the buffer window");
    assert_eq!(n.dropped(), 2);

    n.feed(Input::Vote(honest_vote(H + GAP, a)));
    n.feed(Input::Vote(honest_vote(H + GAP, b)));
    assert_eq!(n.verifies(), 2, "60 >= 40 + 20: verified");
    assert_eq!(n.claims(), vec![(a, H + GAP), (b, H + GAP)]);
    assert_eq!(n.tip(), Some(H + GAP));
    assert!(n.st.should_abstain(), "60 >= 40 + 20");
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 4);
}

// ---------------------------------------------------------------------------------------------
// The testnet shape (4×4 + 7×1 = 23): power-weighted, more than one third = power 8.
// ---------------------------------------------------------------------------------------------

/// Honest claims at 96 from the given set indices on a testnet-shaped node at 40; returns
/// (verifies, claims recorded, tip, should_abstain).
fn testnet_claims(indices: &[usize]) -> (usize, usize, Option<u64>, bool) {
    let mut n = Node::testnet_at(H);
    n.start_height(H);
    n.h.clear();
    for &i in indices {
        let addr = n.addrs[i];
        n.feed(Input::Vote(honest_vote(CLAIM, addr)));
    }
    println!(
        "testnet claimants {:?}: verifies={} claims={} tip={:?} abstain={}",
        indices,
        n.verifies(),
        n.claims().len(),
        n.tip(),
        n.st.should_abstain()
    );
    (n.verifies(), n.claims().len(), n.tip(), n.st.should_abstain())
}

/// Two externals (power 2 of 23): verified, recorded, but no tip and no abstain. The old rule
/// ("two distinct addresses") would have fired here.
#[test]
fn testnet_two_externals_do_not_fire() {
    assert_eq!(testnet_claims(&[4, 5]), (2, 2, None, false));
}

/// All seven externals (power 7 of 23, exactly f): no tip, no abstain.
#[test]
fn testnet_seven_externals_do_not_fire() {
    assert_eq!(testnet_claims(&[4, 5, 6, 7, 8, 9, 10]), (7, 7, None, false));
}

/// Two other founders (power 8 of 23): tip 96, abstain.
#[test]
fn testnet_two_founders_fire() {
    assert_eq!(testnet_claims(&[1, 2]), (2, 2, Some(CLAIM), true));
}

/// One founder plus four externals (power 8 of 23): tip 96, abstain.
#[test]
fn testnet_one_founder_plus_four_externals_fire() {
    assert_eq!(testnet_claims(&[1, 4, 5, 6, 7]), (5, 5, Some(CLAIM), true));
}

/// One founder plus three externals (power 7 of 23): no tip, no abstain.
#[test]
fn testnet_one_founder_plus_three_externals_do_not_fire() {
    assert_eq!(testnet_claims(&[1, 4, 5, 6]), (4, 4, None, false));
}

/// A key-holding minority's u64::MAX claims (two externals, honest signatures) are recorded but
/// cannot raise the tip: None alone, still None with one founder at 96 (power 6 of 23), and
/// Some(96) — the honest height, not u64::MAX — once a second founder vouches for 96.
#[test]
fn testnet_u64_max_claims_from_key_holding_minority_do_not_raise_tip() {
    let mut n = Node::testnet_at(H);
    n.start_height(H);
    n.h.clear();
    let (x, y, f1, f2) = (n.addrs[4], n.addrs[5], n.addrs[1], n.addrs[2]);

    n.feed(Input::Vote(honest_vote(u64::MAX, x)));
    n.feed(Input::Vote(honest_vote(u64::MAX, y)));
    assert_eq!(n.verifies(), 2);
    assert_eq!(n.claims(), vec![(x, u64::MAX), (y, u64::MAX)], "recorded: the keys are real");
    assert_eq!(n.tip(), None, "power 2 of 23 vouches for nothing");
    assert!(!n.st.should_abstain());

    n.feed(Input::Vote(honest_vote(CLAIM, f1)));
    assert_eq!(n.tip(), None, "power 6 of 23 is still not above one third");
    assert_eq!(n.evidence().1, 6);
    assert!(!n.st.should_abstain());

    n.feed(Input::Vote(honest_vote(CLAIM, f2)));
    assert_eq!(n.tip(), Some(CLAIM), "power 10 of 23 at height 96: the honest height wins");
    assert_eq!(n.evidence().1, 10);
    assert!(n.st.should_abstain());
    assert_eq!(n.queued(), 0, "every frame is outside the window: none buffered, u64::MAX included");
    assert_eq!(n.dropped(), 4);
}

// ---------------------------------------------------------------------------------------------
// Failed claim verifications: counted, and warned about once per address per window.
// ---------------------------------------------------------------------------------------------

/// Six zero-signature votes at increasing heights (all above the buffer window) from one address
/// cost six verifications and record no claim; a second address likewise. The total counts every
/// failure; the warn is logged once per address per window.
#[test]
fn forged_future_votes_are_each_verified_and_warned_once_per_address_per_window() {
    let mut n = Node::at(H);
    n.start_height(H);
    clear_captured_log();
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    let frames: u64 = 6;

    for i in 0..frames {
        n.feed(Input::Vote(zero_vote(CLAIM + i, a)));
    }
    assert_eq!(n.verifies(), frames as usize, "every frame is verified");
    assert!(n.h.details("VerifySignature").iter().all(|d| d.ends_with("sig=zero")));
    assert_eq!(n.failures(), vec![(a, frames as u32)]);
    assert_eq!(n.st.claim_verify_failures_total, frames);
    assert_eq!(n.queued(), 0, "96.. is outside the window: nothing buffered, no buffer verify");
    assert_eq!(n.dropped(), frames);
    assert!(n.claims().is_empty());

    for i in 0..frames {
        n.feed(Input::Vote(zero_vote(CLAIM + i, b)));
    }
    assert_eq!(n.verifies(), 2 * frames as usize, "a second address: every frame verified too");
    assert_eq!(n.failures(), vec![(a, frames as u32), (b, frames as u32)]);
    assert_eq!(n.st.claim_verify_failures_total, 2 * frames);
    assert!(n.claims().is_empty());
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.dropped(), 2 * frames);

    let log = captured_log();
    assert_eq!(log.matches(FAILED_VERIFY_WARN).count(), 2, "one warn per address per window");
    assert!(log.contains(&format!("validator={a}")) && log.contains(&format!("validator={b}")));
}

/// The warn window restarts only when OUR height has advanced by `gap` since it last restarted:
/// StartHeight at 41 and at 59 keep the window (the address does not warn again), StartHeight at
/// 60 restarts it (the address warns once more). Every frame before and after the restart is
/// verified, and the total counts each failure.
#[test]
fn failure_warn_window_restarts_only_after_gap_heights_of_progress() {
    let mut n = Node::at(H);
    n.start_height(H);
    clear_captured_log();
    let a = n.addrs[1];
    assert_eq!(n.st.claim_warn_window_from, HkHeight::new(H));

    for i in 0..3u64 {
        n.feed(Input::Vote(zero_vote(CLAIM + i, a)));
    }
    n.h.clear();
    n.feed(Input::Vote(zero_vote(CLAIM + 10, a)));
    assert_eq!(n.verifies(), 1, "the next frame in the window is verified");
    assert_eq!(n.failures(), vec![(a, 4)]);
    assert_eq!(captured_log().matches(FAILED_VERIFY_WARN).count(), 1, "warned once in the window");

    n.start_height(H + 1);
    assert_eq!(n.st.claim_warn_window_from, HkHeight::new(H), "41 < 40 + 20: the same window");
    n.h.clear();
    n.feed(Input::Vote(zero_vote(CLAIM + 20, a)));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.failures(), vec![(a, 5)]);

    n.start_height(H + GAP - 1);
    assert_eq!(n.st.claim_warn_window_from, HkHeight::new(H), "59 < 40 + 20: the same window");
    n.h.clear();
    n.feed(Input::Vote(zero_vote(CLAIM + 21, a)));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.failures(), vec![(a, 6)]);
    assert_eq!(captured_log().matches(FAILED_VERIFY_WARN).count(), 1, "still one warn: the same window");

    n.start_height(H + GAP);
    assert_eq!(n.st.claim_warn_window_from, HkHeight::new(H + GAP), "60 >= 40 + 20: restarted");
    assert!(n.failures().is_empty());
    n.h.clear();
    for i in 0..4u64 {
        n.feed(Input::Vote(zero_vote(CLAIM + 30 + i, a)));
    }
    assert_eq!(n.verifies(), 4, "every frame verified in the new window too");
    assert_eq!(n.failures(), vec![(a, 4)]);
    assert_eq!(captured_log().matches(FAILED_VERIFY_WARN).count(), 2, "one warn per window");
    assert_eq!(n.st.claim_verify_failures_total, 10, "the total counts every failure");
    assert!(n.claims().is_empty());
    assert_eq!(n.queued(), 0, "every frame was above the buffer window");
}

/// Recorded honest claims persist through a flood of zero-signature frames for a third member
/// (every frame verified and refused) and through frames re-using the recorded claimants at or
/// below their recorded height (filtered without a verify); forged frames above the recorded
/// height are verified, fail and change nothing.
#[test]
fn recorded_honest_claims_persist_through_forged_floods() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)]);
    assert!(n.st.should_abstain());
    n.h.clear();

    // A flood for the third member: every frame verified and refused; the honest claims are
    // untouched.
    for i in 0..30u64 {
        n.feed(Input::Vote(zero_vote(CLAIM + i, c)));
    }
    assert_eq!(n.verifies(), 30);
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)]);
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain());
    n.h.clear();

    // Re-using a recorded claimant at or below its recorded height: no information gain, no verify
    // (and all three heights are above the buffer window, so no buffer verify either).
    n.feed(Input::Vote(vote(CLAIM, 1, VoteType::Prevote, a, ZERO)));
    n.feed(Input::Vote(zero_vote(CLAIM - 6, a)));
    n.feed(Input::Vote(zero_vote(H + GAP, b)));
    assert_eq!(n.verifies(), 0, "filtered before any verification");
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)]);
    n.h.clear();

    // Above the recorded height: verified, refused, the claim stays where it was.
    for i in 1..=5u64 {
        n.feed(Input::Vote(zero_vote(CLAIM + i, a)));
    }
    assert_eq!(n.verifies(), 5);
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)], "a refused forgery never moves a claim");
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain());
    assert_eq!(n.st.claim_verify_failures_total, 30 + 5, "the total counts every failure");
    assert_eq!(n.queued(), 0);
}

/// Two founders (power 8 of 23) each send three zero-signature far-future votes, then their
/// honest votes: all eight are verified, the six forged ones are refused and record no claim,
/// the two honest ones are recorded, the tip is their height and the node abstains (the propose
/// timeout yields no SignVote).
#[test]
fn honest_votes_after_failed_verifications_arm_the_abstain() {
    let mut n = Node::testnet_at(H);
    n.start_height(H);
    n.h.clear();
    let (f1, f2) = (n.addrs[1], n.addrs[2]);

    for i in 0..3u64 {
        n.feed(Input::Vote(zero_vote(CLAIM + i, f1)));
        n.feed(Input::Vote(zero_vote(CLAIM + i, f2)));
    }
    assert_eq!(n.verifies(), 6, "every forged frame is verified");
    assert!(n.h.details("VerifySignature").iter().all(|d| d.ends_with("sig=zero")));
    assert!(n.claims().is_empty(), "a refused signature records no claim");
    assert_eq!(n.failures(), vec![(f1, 3), (f2, 3)]);
    assert!(!n.st.should_abstain());

    n.feed(Input::Vote(honest_vote(CLAIM, f1)));
    n.feed(Input::Vote(honest_vote(CLAIM, f2)));
    assert_eq!(n.verifies(), 6 + 2, "both honest votes are verified");
    assert_eq!(
        n.h.details("VerifySignature")[6..].to_vec(),
        vec![
            format!("vote h={CLAIM} addr={f1} sig=honest"),
            format!("vote h={CLAIM} addr={f2} sig=honest"),
        ]
    );
    assert_eq!(n.claims(), vec![(f1, CLAIM), (f2, CLAIM)]);
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain(), "power 8 of 23 vouches for 96 >= 40 + 20");
    let (claimants, weight, total) = n.evidence();
    assert_eq!(claimants, vec![(f1, CLAIM, 4), (f2, CLAIM, 4)]);
    assert_eq!((weight, total), (8, 23));
    assert_eq!(n.st.claim_verify_failures_total, 6);
    assert_eq!(n.queued(), 0, "every frame is outside the buffer window");

    n.h.clear();
    n.propose_timeout();
    assert_eq!(n.h.count("SignVote"), 0, "R8: no SignVote requested");
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "R8: nothing published");
    assert_eq!(n.st.last_abstain_logged, Some(HkHeight::new(H)), "the R8 branch ran for 40");
}

/// A seat on the tip (no claims, so it votes) verifies every far-future frame and records no
/// claim from a refused one: zero-signature frames for every other member, three each, claiming
/// heights near u64::MAX, are verified and refused (no claim, no abstain). Five heights later,
/// two founders' honest far-future votes are verified and recorded, and the node abstains.
#[test]
fn a_seat_on_the_tip_verifies_every_frame_and_records_later_honest_claims() {
    let mut n = Node::testnet_at(H);
    n.start_height(H);
    n.h.clear();
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    assert_eq!(others.len(), 10);

    for i in 0..3u64 {
        for &x in &others {
            n.feed(Input::Vote(zero_vote(u64::MAX - i, x)));
        }
    }
    assert_eq!(n.verifies(), 30, "every forged frame is verified");
    assert!(n.claims().is_empty(), "no claim, however high the forged height");
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain(), "on the tip: the node votes");
    assert_eq!(n.st.claim_verify_failures_total, 30);
    assert_eq!(n.queued(), 0, "every frame is outside the buffer window");

    n.start_height(H + 5);
    assert_eq!(n.st.claim_warn_window_from, HkHeight::new(H), "45 < 40 + 20");
    assert_eq!(n.failures().len(), 10, "every other member's failures are still counted");
    n.h.clear();
    let (f1, f2) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, f1)));
    n.feed(Input::Vote(honest_vote(CLAIM, f2)));
    assert_eq!(
        n.h.details("VerifySignature"),
        vec![
            format!("vote h={CLAIM} addr={f1} sig=honest"),
            format!("vote h={CLAIM} addr={f2} sig=honest"),
        ]
    );
    assert_eq!(n.claims(), vec![(f1, CLAIM), (f2, CLAIM)]);
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain(), "power 8 of 23 vouches for 96 >= 45 + 20");
}

// ---------------------------------------------------------------------------------------------
// Who never verifies a CLAIM: observers and frames naming ourselves.
// ---------------------------------------------------------------------------------------------

/// A node with consensus disabled never abstains, so it spends no verification on future claims.
/// (The frames sit above the buffer window too, so the buffer never sees them either.)
#[test]
fn observer_with_consensus_disabled_never_verifies() {
    let set = equal_set();
    let me = set.iter().next().unwrap().address;
    let mut n = Node::build(set, me, H, false);
    n.start_height(H);
    assert!(!n.st.is_active_validator());
    assert!(n.h.first("StartRound").unwrap().detail.ends_with(&format!("role={:?}", Role::None)));
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert_eq!(n.verifies(), 0);
    assert!(n.claims().is_empty());
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0, "outside the window: not buffered");
    assert_eq!(n.dropped(), 2);
}

/// A node whose address is not in the set (a full node) never verifies a future claim either.
#[test]
fn observer_outside_the_set_never_verifies() {
    let set = equal_set();
    let stranger = HkAddress::new([0xEE; 20]);
    assert!(set.get_by_address(&stranger).is_none());
    let mut n = Node::build(set, stranger, H, true);
    n.start_height(H);
    assert!(!n.st.is_active_validator());
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert_eq!(n.verifies(), 0);
    assert!(n.claims().is_empty());
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 2);
}

/// A future-height frame naming OUR OWN address can only be a forgery: no claim verify, no claim.
/// (Above the window, so the buffer drops it before any verify as well.)
#[test]
fn frame_naming_our_own_address_never_verifies() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let me = n.addrs[0];
    assert_eq!(n.st.address(), &me);
    n.feed(Input::Vote(honest_vote(CLAIM, me)));
    n.feed(Input::Vote(zero_vote(CLAIM + 1, me)));
    assert_eq!(n.verifies(), 0);
    assert!(n.claims().is_empty());
    assert_eq!(n.st.claim_verify_failures_total, 0);
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 2);
}

/// A future vote signed with a key we do not hold (0x5A: rotated after our height): one verify,
/// refused, no claim, charged to the address, no panic. Above the window it is not buffered (a
/// near-window one would be refused at admission instead — the §1.4 residual).
#[test]
fn rotated_key_future_vote_is_refused_without_claim_or_panic() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(rotated_vote(CLAIM, a)));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={CLAIM} addr={a} sig=rotated")]);
    assert!(n.claims().is_empty());
    assert_eq!(n.failures(), vec![(a, 1)]);
    assert_eq!(n.st.claim_verify_failures_total, 1);
    assert_eq!(n.queued(), 0, "outside the window: not buffered");
    assert_eq!(n.dropped(), 1);
    assert!(!n.st.should_abstain());

    // The same rotated key one height above us: verified once at admission, refused, not kept.
    n.h.clear();
    n.feed(Input::Vote(rotated_vote(H + 1, a)));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={} addr={a} sig=rotated", H + 1)]);
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 2);
    assert_eq!(n.st.claim_verify_failures_total, 1, "the buffer path is not the claim path");
}

/// Opt-out (SEPARATE RUN ONLY): with `HK_ABSTAIN_GAP=0` the whole claim path is skipped — no
/// verify, no claim, no evidence — and the node still signs. Run it on its own:
///   HK_ABSTAIN_GAP=0 CARGO_TARGET_DIR=$HOME/hk-target-chain cargo test --offline -p hk-consensus --test r8_claims -- --ignored --nocapture --test-threads=1
/// (`abstain_threshold` caches its answer per process, so the env must be set before the first call.)
#[test]
#[ignore]
fn opt_out_gap_zero_skips_the_claim_path() {
    assert_eq!(std::env::var("HK_ABSTAIN_GAP").as_deref(), Ok("0"), "run with HK_ABSTAIN_GAP=0");
    assert_eq!(HkContext::new().abstain_threshold(), None);
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert_eq!(n.verifies(), 0, "opt-out: zero work on future claims");
    assert!(n.claims().is_empty(), "opt-out: no claims recorded");
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.evidence(), (Vec::new(), 0, 4));
    assert_eq!(n.queued(), 0, "outside the window: not buffered");
    assert_eq!(n.dropped(), 2);
    n.h.clear();
    n.propose_timeout();
    assert_eq!(n.h.count("SignVote"), 1, "the node still votes");
    assert_eq!(n.h.count("PublishConsensusMsg"), 1);
}

// ---------------------------------------------------------------------------------------------
// The vote buffer, v2: members only, verified first, dedup and caps on verified entries.
// ---------------------------------------------------------------------------------------------

/// `buffer_admission` verdicts by input kind: a member's vote in the window → Verify under that
/// member's key; a non-member's or an out-of-window vote → Drop; a proposal from the scheduled
/// proposer → Verify, from anyone else → Drop; a proposed value from the scheduled proposer →
/// Admit (no signature of its own), from anyone else → Drop; other kinds → Admit.
#[test]
fn buffer_admission_verdicts_by_input_kind() {
    let mut n = Node::at(H);
    n.start_height(H);
    let (a, stranger) = (n.addrs[1], HkAddress::new([0xEE; 20]));
    let h1 = HkHeight::new(H + 1);
    let far = HkHeight::new(H + BUFFER_HEIGHT_WINDOW + 1);
    let r1 = Round::new(1);
    let p = n.proposer(H + 1, 1);
    let q = n.other_member(p);

    assert!(matches!(
        n.st.buffer_admission(&h1, &Input::Vote(honest_vote(H + 1, a))),
        BufferAdmission::Verify(v) if v.address == a
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &Input::Vote(honest_vote(H + 1, stranger))),
        BufferAdmission::Drop
    ));
    assert!(matches!(
        n.st.buffer_admission(&far, &Input::Vote(honest_vote(far.as_u64(), a))),
        BufferAdmission::Drop
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &Input::Proposal(honest_proposal(H + 1, r1, p, b""))),
        BufferAdmission::Verify(v) if v.address == p
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &Input::Proposal(honest_proposal(H + 1, r1, q, b""))),
        BufferAdmission::Drop
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &proposed_value(H + 1, r1, p, b"")),
        BufferAdmission::Admit
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &proposed_value(H + 1, r1, q, b"")),
        BufferAdmission::Drop
    ));
    assert!(matches!(
        n.st.buffer_admission(&h1, &Input::TimeoutElapsed(Timeout::propose(Round::new(0)))),
        BufferAdmission::Admit
    ));
}

/// A 0xA5 vote at h+1 from a member is buffered after exactly one VerifySignature; when the node
/// reaches h+1 it is replayed and verified again at its own height, then counted.
#[test]
fn buffer_admits_honest_member_vote_in_window_after_one_verify() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    let v = honest_vote(H + 1, a);
    n.feed(Input::Vote(v.clone()));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={} addr={a} sig=honest", H + 1)]);
    assert_eq!(n.queued(), 1, "buffered after the signature verified");
    assert_eq!(n.dropped(), 0);
    assert!(n.claims().is_empty(), "41 < 40 + 20: not a claim");
    assert_eq!(n.st.claim_verify_failures_total, 0);

    n.h.clear();
    n.start_height(H + 1);
    assert_eq!(n.queued(), 0, "taken for height 41");
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={} addr={a} sig=honest", H + 1)]);
    assert!(n.st.driver.votes().has_vote(&v), "replayed, verified at its height, counted");
}

/// A zero-signature vote at h+1 from a member is verified once and NOT buffered; it is not a
/// claim-path failure either.
#[test]
fn buffer_drops_zero_signature_member_vote_in_window_after_one_verify() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(zero_vote(H + 1, a)));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("vote h={} addr={a} sig=zero", H + 1)]);
    assert_eq!(n.queued(), 0, "refused: not buffered");
    assert_eq!(n.dropped(), 1);
    assert!(n.claims().is_empty());
    assert!(n.failures().is_empty(), "the buffer path is not the claim path");
    assert_eq!(n.st.claim_verify_failures_total, 0);
}

/// A vote at h+1 from a non-member costs no verify and is not buffered, whatever its signature.
#[test]
fn buffer_drops_non_member_vote_in_window_without_verify() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let stranger = HkAddress::new([0xEE; 20]);
    assert!(n.set.get_by_address(&stranger).is_none());
    n.feed(Input::Vote(honest_vote(H + 1, stranger)));
    n.feed(Input::Vote(zero_vote(H + 1, stranger)));
    assert_eq!(n.verifies(), 0, "dropped before any verification");
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 2);
}

/// A member's vote at h+5 (outside the window) is dropped without a verify; at h+4 (the edge) it
/// is verified and kept.
#[test]
fn buffer_drops_member_vote_outside_window_without_verify() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(honest_vote(H + BUFFER_HEIGHT_WINDOW + 1, a)));
    assert_eq!(n.verifies(), 0, "45 > 40 + 4: dropped before any verification");
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 1);

    n.feed(Input::Vote(honest_vote(H + BUFFER_HEIGHT_WINDOW, a)));
    assert_eq!(n.verifies(), 1, "44 = 40 + 4: inside the window, verified");
    assert_eq!(n.queued(), 1);
    assert_eq!(n.dropped(), 1);
    assert!(n.claims().is_empty());
}

/// Forgeries evict nothing: after a zero-signature frame for (h+1, A, prevote, 0) the honest 0xA5
/// vote for the same slot IS buffered; a second 0xA5 vote for that slot is dropped as a duplicate
/// before any verification.
#[test]
fn buffer_slot_survives_forgery_then_admits_honest_vote_and_dedups() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];

    n.feed(Input::Vote(zero_vote(H + 1, a)));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.queued(), 0, "the forgery took no slot");
    assert_eq!(n.dropped(), 1);

    n.feed(Input::Vote(honest_vote(H + 1, a)));
    assert_eq!(n.verifies(), 2);
    assert_eq!(n.queued(), 1, "the honest vote for the same slot is buffered");
    assert_eq!(n.dropped(), 1);

    n.feed(Input::Vote(honest_vote(H + 1, a)));
    assert_eq!(n.verifies(), 2, "a taken slot is refused before any verification");
    assert_eq!(n.queued(), 1, "one verified vote per (height, address, type, round)");
    assert_eq!(n.dropped(), 2);
}

/// Ten identical honest votes for one slot: one verify, one entry.
#[test]
fn vote_buffer_keeps_one_entry_per_address_type_round() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    for _ in 0..10 {
        n.feed(Input::Vote(honest_vote(H + 1, a)));
    }
    assert_eq!(n.verifies(), 1, "only the first reaches verification");
    assert_eq!(n.queued(), 1, "identical frames share one entry");
    assert_eq!(n.dropped(), 9);
}

/// Honest prevotes at rounds 0..20 from one member at h+1: BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS
/// verified and kept, the rest dropped before verification.
#[test]
fn vote_buffer_caps_distinct_rounds_per_address() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    for r in 0..20u32 {
        n.feed(Input::Vote(vote(H + 1, r, VoteType::Prevote, a, HONEST)));
    }
    assert_eq!(n.verifies(), BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS, "the cap is checked before the verify");
    assert_eq!(n.queued(), BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS);
    assert_eq!(n.dropped() as usize, 20 - BUFFER_MAX_VOTE_ROUNDS_PER_ADDRESS);
}

/// An honest prevote and an honest precommit at the same round are two entries (two verifies).
#[test]
fn vote_buffer_keeps_prevote_and_precommit_separately() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let a = n.addrs[1];
    n.feed(Input::Vote(vote(H + 1, 0, VoteType::Prevote, a, HONEST)));
    n.feed(Input::Vote(vote(H + 1, 0, VoteType::Precommit, a, HONEST)));
    assert_eq!(n.verifies(), 2);
    assert_eq!(n.queued(), 2);
    assert_eq!(n.dropped(), 0);
}

// ---------------------------------------------------------------------------------------------
// Proposals and proposed values: never a claim, buffered only when they could matter.
// ---------------------------------------------------------------------------------------------

/// A zero-signature future-height proposal from the SCHEDULED proposer at 96 records no claim,
/// costs no verify and is not buffered (outside the window: dropped before any verify). At the
/// window edge, 44 (= 40 + 4): a zero-signature one is verified once and dropped, an honest one is
/// verified once and kept; at 45 an honest one is dropped without a verify.
#[test]
fn forged_future_proposal_records_no_claim_costs_no_verify_and_is_not_buffered() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p96 = n.proposer(CLAIM, 0);
    assert_ne!(p96, n.addrs[0]);
    n.feed(Input::Proposal(zero_proposal(CLAIM, Round::new(0), p96, b"forged")));
    assert_eq!(n.verifies(), 0, "outside the window: never verified");
    assert!(n.claims().is_empty(), "proposals are no longer height evidence");
    assert_eq!(n.tip(), None);
    assert_eq!(n.queued(), 0, "96 > 40 + 4: not buffered");
    assert_eq!(n.dropped(), 1);

    let edge = H + BUFFER_HEIGHT_WINDOW;
    let p_edge = n.proposer(edge, 0);
    n.feed(Input::Proposal(zero_proposal(edge, Round::new(0), p_edge, b"edge-forged")));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("proposal h={edge} addr={p_edge} sig=zero")]);
    assert_eq!(n.queued(), 0, "verified and refused");
    assert_eq!(n.dropped(), 2);

    n.feed(Input::Proposal(honest_proposal(edge, Round::new(0), p_edge, b"edge-honest")));
    assert_eq!(n.verifies(), 2);
    assert_eq!(n.queued(), 1, "44 = 40 + 4 is inside the window: verified and kept");
    assert_eq!(n.dropped(), 2);

    let p_out = n.proposer(edge + 1, 0);
    n.feed(Input::Proposal(honest_proposal(edge + 1, Round::new(0), p_out, b"out")));
    assert_eq!(n.verifies(), 2, "45 is outside the window: no verify");
    assert_eq!(n.queued(), 1);
    assert_eq!(n.dropped(), 3);
    assert!(n.claims().is_empty());
}

/// A proposal at h+1 from the scheduled proposer: with a 0xA5 signature it is buffered after one
/// verify; with a zero signature it is verified once and dropped. (Round 1, because round 0's
/// scheduled proposer at 41 is this node itself.)
#[test]
fn proposal_in_window_from_scheduled_proposer_buffered_after_one_verify_zero_signature_dropped() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p1 = n.proposer(H + 1, 1);
    let p2 = n.proposer(H + 1, 2);
    assert_ne!(p1, n.addrs[0]);
    assert_ne!(p2, n.addrs[0]);

    n.feed(Input::Proposal(honest_proposal(H + 1, Round::new(1), p1, b"honest")));
    assert_eq!(n.h.details("VerifySignature"), vec![format!("proposal h={} addr={p1} sig=honest", H + 1)]);
    assert_eq!(n.queued(), 1, "buffered after the signature verified");
    assert_eq!(n.dropped(), 0);

    n.feed(Input::Proposal(zero_proposal(H + 1, Round::new(2), p2, b"forged")));
    assert_eq!(n.verifies(), 2);
    assert!(n.h.details("VerifySignature")[1].ends_with(&format!("addr={p2} sig=zero")));
    assert_eq!(n.queued(), 1, "verified and refused");
    assert_eq!(n.dropped(), 1);
    assert!(n.claims().is_empty());
}

/// A proposal at 42 round 0 from the scheduled proposer IS buffered (queue size 1) after one
/// verify, without a claim.
#[test]
fn proposal_within_window_from_scheduled_proposer_is_buffered() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H + 2, 0);
    n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(0), p, b"v")));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.queued(), 1);
    assert_eq!(n.dropped(), 0);
    assert!(n.claims().is_empty());
}

/// A proposal at 42 round 0 from a member who is NOT the scheduled proposer — or from an address
/// outside the set — is dropped before any verification, whatever its signature.
#[test]
fn proposal_from_non_scheduled_proposer_is_dropped() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H + 2, 0);
    let q = n.other_member(p);
    n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(0), q, b"member")));
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 1);
    n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(0), HkAddress::new([0xAA; 20]), b"nobody")));
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 2);
    assert_eq!(n.verifies(), 0, "dropped before any verification");
    assert!(n.claims().is_empty());
}

/// A future-height proposal with `Round::Nil` is dropped at the top of `on_proposal` — before the
/// buffer (whose own Nil check in `proposal_slot_admits` is now a second line) and long before
/// `select_proposer`, which asserts on a Nil round: no panic, no effect, nothing queued.
#[test]
fn proposal_with_round_nil_is_dropped_without_panic() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H + 2, 0);
    n.feed(Input::Proposal(zero_proposal(H + 2, Round::Nil, p, b"nil")));
    assert!(n.h.log.is_empty(), "no effect at all: {:?}", n.h.kinds());
    assert_eq!(n.queued(), 0);
    assert_eq!(n.dropped(), 0, "refused before it reached the buffer");
    assert_eq!(n.verifies(), 0);
    assert!(n.claims().is_empty());
}

/// A second proposal for the same (height, round) — even with a different value — is dropped
/// before any verification.
#[test]
fn proposal_duplicate_height_round_is_dropped() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H + 2, 0);
    n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(0), p, b"one")));
    assert_eq!(n.verifies(), 1);
    n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(0), p, b"two")));
    assert_eq!(n.verifies(), 1, "the taken slot is refused before any verification");
    assert_eq!(n.queued(), 1, "one proposal per (height, round)");
    assert_eq!(n.dropped(), 1);
}

/// At most BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT proposal rounds are kept per height, each from
/// its own scheduled proposer; the rest are dropped before verification.
#[test]
fn proposal_rounds_per_height_are_capped() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let rounds = 5u32;
    for r in 0..rounds {
        let p = n.proposer(H + 2, r);
        n.feed(Input::Proposal(honest_proposal(H + 2, Round::new(r), p, &r.to_le_bytes())));
    }
    assert_eq!(n.verifies(), BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT);
    assert_eq!(n.queued(), BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT);
    assert_eq!(n.dropped() as usize, rounds as usize - BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT);
    assert!(n.claims().is_empty());
}

/// The host's proposed value at h+1 follows the proposal rules without any verification: from the
/// scheduled proposer it is buffered; from another address, with round Nil, or as a second one for
/// the same round it is dropped; at most BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT rounds per height.
/// (Round 1 first, because round 0's scheduled proposer at 41 is this node itself.)
#[test]
fn proposed_value_follows_the_proposal_rules_without_verification() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p1 = n.proposer(H + 1, 1);
    let p2 = n.proposer(H + 1, 2);
    let p3 = n.proposer(H + 1, 3);
    let other = n.other_member(p1);

    n.feed(proposed_value(H + 1, Round::new(1), p1, b"v1"));
    assert_eq!(n.queued(), 1, "from the scheduled proposer: buffered");
    assert_eq!(n.dropped(), 0);

    n.feed(proposed_value(H + 1, Round::new(1), other, b"v1-other"));
    assert_eq!(n.queued(), 1, "from another address: dropped");
    assert_eq!(n.dropped(), 1);

    n.feed(proposed_value(H + 1, Round::Nil, p1, b"nil"));
    assert_eq!(n.queued(), 1, "round Nil: dropped, no panic");
    assert_eq!(n.dropped(), 2);

    n.feed(proposed_value(H + 1, Round::new(1), p1, b"v1-again"));
    assert_eq!(n.queued(), 1, "a second one for the same round: dropped");
    assert_eq!(n.dropped(), 3);

    n.feed(proposed_value(H + 1, Round::new(2), p2, b"v2"));
    assert_eq!(n.queued(), 2, "a second round: buffered");
    n.feed(proposed_value(H + 1, Round::new(3), p3, b"v3"));
    assert_eq!(n.queued(), BUFFER_MAX_PROPOSAL_ROUNDS_PER_HEIGHT, "a third round: capped");
    assert_eq!(n.dropped(), 4);

    assert_eq!(n.verifies(), 0, "a proposed value carries no signature of its own: never verified");
    assert!(n.h.log.is_empty(), "no effect at all: {:?}", n.h.kinds());
    assert!(n.claims().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Round Nil: refused at the top of on_vote / on_proposal, before any height branch.
// ---------------------------------------------------------------------------------------------

/// A CURRENT-height proposal with `Round::Nil` from a current-set member (zero signature, the node
/// live at round 0) is dropped at the door: no panic, no VerifySignature, nothing buffered, nothing
/// stored, no effect at all — from the scheduled proposer of (40, 0) and from another member alike.
/// Until this guard such a frame reached `verify_signed_proposal` → `get_proposer` →
/// `select_proposer`, which asserts a defined round: a consensus-actor panic from a frame nobody
/// signed (the proposer check runs before the signature check).
#[test]
fn current_height_proposal_with_round_nil_is_dropped_without_panic() {
    let mut n = Node::at(H);
    n.start_height(H);
    clear_captured_log();
    assert_eq!(n.st.round(), Round::new(0), "live at round 0");
    n.h.clear();
    let scheduled = n.proposer(H, 0);
    let other = n.other_member(scheduled);
    n.feed(Input::Proposal(zero_proposal(H, Round::Nil, scheduled, b"nil-from-proposer")));
    n.feed(Input::Proposal(zero_proposal(H, Round::Nil, other, b"nil-from-member")));
    assert!(n.h.log.is_empty(), "no effect at all: {:?}", n.h.kinds());
    assert_eq!(n.verifies(), 0);
    assert_eq!(n.queued(), 0, "nothing buffered");
    assert_eq!(n.dropped(), 0, "never reached the buffer");
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::Nil, &scheduled).is_none(),
        "nothing stored"
    );
    assert!(n.st.full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::Nil, &other).is_none());
    assert!(n.st.full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::new(0), &scheduled).is_none());
    assert_eq!(captured_log().matches("Received proposal with round Nil, dropping").count(), 2);
}

/// A CURRENT-height vote with `Round::Nil` from a member is dropped at the door: no panic, no
/// VerifySignature (even with a signature that would verify), not counted, nothing buffered.
#[test]
fn current_height_vote_with_round_nil_is_dropped_without_panic() {
    let mut n = Node::at(H);
    n.start_height(H);
    clear_captured_log();
    n.h.clear();
    let a = n.addrs[1];
    let honest_nil = nil_round_vote(H, VoteType::Prevote, a, HONEST);
    let zero_nil = nil_round_vote(H, VoteType::Precommit, a, ZERO);
    n.feed(Input::Vote(honest_nil.clone()));
    n.feed(Input::Vote(zero_nil.clone()));
    assert!(n.h.log.is_empty(), "no effect at all: {:?}", n.h.kinds());
    assert!(!n.st.driver.votes().has_vote(&honest_nil), "not counted");
    assert!(!n.st.driver.votes().has_vote(&zero_nil), "not counted");
    assert_eq!(n.queued(), 0, "nothing buffered");
    assert_eq!(n.st.claim_verify_failures_total, 0);
    assert_eq!(captured_log().matches("Received vote with round Nil, dropping").count(), 2);
}

/// A FUTURE-height vote with `Round::Nil` from a member (height 96) never reaches the claim path:
/// no VerifySignature (even honestly signed by two members), no claim, nothing buffered, nothing
/// charged — the guard runs before the height branch.
#[test]
fn future_height_vote_with_round_nil_never_reaches_the_claim_path() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(nil_round_vote(CLAIM, VoteType::Prevote, a, HONEST)));
    n.feed(Input::Vote(nil_round_vote(CLAIM, VoteType::Prevote, b, HONEST)));
    n.feed(Input::Vote(nil_round_vote(CLAIM, VoteType::Precommit, a, ZERO)));
    n.feed(Input::Vote(nil_round_vote(H + 1, VoteType::Prevote, a, HONEST)));
    assert!(n.h.log.is_empty(), "no effect at all: {:?}", n.h.kinds());
    assert!(n.claims().is_empty(), "no claim");
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0, "nothing buffered, inside or outside the window");
    assert_eq!(n.dropped(), 0, "never reached the buffer");
    assert_eq!(n.st.claim_verify_failures_total, 0);
    assert!(n.failures().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Pruning at StartHeight.
// ---------------------------------------------------------------------------------------------

/// Honest claims at 96 survive StartHeight(41) and StartHeight(77) — R8 lapses at 77 because
/// 96 < 77 + 20, the claims remain — and are gone after StartHeight(96). The votes themselves were
/// never buffered (96 is outside the window), so nothing replays at 96.
#[test]
fn claims_survive_height_changes_until_our_height_reaches_them() {
    let mut n = Node::at(H);
    n.start_height(H);
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert_eq!(n.queued(), 0, "claims are evidence, not buffered inputs");

    n.start_height(H + 1);
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)]);
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(n.st.should_abstain(), "96 >= 41 + 20");

    n.start_height(CLAIM - GAP + 1);
    assert_eq!(n.claims(), vec![(a, CLAIM), (b, CLAIM)], "claims above 77 remain");
    assert_eq!(n.tip(), Some(CLAIM));
    assert!(!n.st.should_abstain(), "96 < 77 + 20: R8 lapses by our own progress");

    n.h.clear();
    n.start_height(CLAIM);
    assert!(n.claims().is_empty(), "a claim at or below our height is stale and pruned");
    assert_eq!(n.tip(), None);
    assert!(!n.st.should_abstain());
    assert_eq!(n.queued(), 0);
    assert_eq!(n.verifies(), 0, "nothing was buffered for 96, so nothing replays");
    assert!(!n.st.driver.votes().has_vote(&honest_vote(CLAIM, a)));
}

/// A claimant absent from the validator set passed to StartHeight is pruned; the remaining claim
/// is weighed against the NEW set (1 of 3 is not above one third).
#[test]
fn claimant_absent_from_the_new_set_is_pruned() {
    let mut n = Node::at(H);
    n.start_height(H);
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert!(n.st.should_abstain());

    let without_a = HkValidatorSet::new(n.set.iter().filter(|v| v.address != a).cloned());
    assert_eq!(without_a.len(), 3);
    n.start_height_with(H + 1, without_a);
    assert_eq!(n.claims(), vec![(b, CLAIM)], "the departed seat's claim is gone");
    assert_eq!(n.tip(), None, "1 of 3 is not more than one third");
    assert!(!n.st.should_abstain());
}

// ---------------------------------------------------------------------------------------------
// Observability: the R8 line names its evidence.
// ---------------------------------------------------------------------------------------------

/// The once-per-height R8 line names the claimants (address@height×power), the accumulated weight,
/// the total, the corroborated tip and the failed-verification total.
#[test]
fn abstain_log_line_names_the_evidence() {
    let mut n = Node::at(H);
    n.start_height(H);
    clear_captured_log();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    n.feed(Input::Vote(zero_vote(CLAIM, n.addrs[3])));
    n.propose_timeout();
    assert_eq!(n.st.last_abstain_logged, Some(HkHeight::new(H)));

    let log = captured_log();
    let line = log
        .lines()
        .find(|l| l.contains(R8_LINE))
        .unwrap_or_else(|| panic!("no R8 line in:\n{log}"));
    println!("R8 line: {line}");
    assert!(line.contains(&format!("{a}@{CLAIM}×1")), "names claimant {a}");
    assert!(line.contains(&format!("{b}@{CLAIM}×1")), "names claimant {b}");
    assert!(line.contains("weight=2"), "the accumulated power");
    assert!(line.contains("total=4"), "the set's total power");
    assert!(line.contains(&format!("peer_tip=Some({CLAIM})")));
    assert!(line.contains("failed_claim_verifications_total=1"), "the forgery signal");
    assert_eq!(log.matches(R8_LINE).count(), 1, "once per height");

    // The same height again: no second line (once per height, not once per futile round).
    n.propose_timeout();
    assert_eq!(captured_log().matches(R8_LINE).count(), 1);
}

// ---------------------------------------------------------------------------------------------
// v0.19.12: the value of a signature-verified proposal is handed to the host.
// ---------------------------------------------------------------------------------------------
//
// In `proposal-and-parts` mode a proposal's value is taken from the signed proposal, which
// carries the bytes under a signature the engine checks: `on_proposal` emits
// `Effect::VerifiedProposal` for a current-height proposal that verified and has no value yet;
// the engine hands the proposal's own value to the host, and the host's answer arrives as a
// proposed value. These tests pin when the effect is emitted and when it is not. The host's
// side (the id is recomputed from the bytes) is in hk-node (`state.rs` `admit_signed_value`
// and its tests, `app.rs`).

/// The whole path: an honest proposal for the round in progress
/// verifies, is handed to the host exactly once, and no vote is cast before the value is held;
/// the host's answer (the value built from the proposal's own bytes) completes the proposal and
/// the node prevotes the value. Kill: remove the `perform!` in `on_proposal` and the first
/// count is 0.
#[test]
fn verified_proposal_without_a_value_is_handed_to_the_host_and_then_voted() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);
    assert_ne!(p, n.addrs[0], "round 0 at height 40 belongs to another seat");
    let signed = honest_proposal(H, Round::new(0), p, b"batch");
    let id = signed.message.value.id();

    n.feed(Input::Proposal(signed));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.h.count("VerifiedProposal"), 1, "{:?}", n.h.kinds());
    let d = n.h.first("VerifiedProposal").unwrap().detail.clone();
    assert!(d.contains(&format!("h={H} r=0 ")), "{d}");
    assert!(d.contains(&format!("addr={p}")), "{d}");
    assert!(d.contains(&format!("value={id}")), "{d}");
    assert!(d.contains("sig=honest"), "{d}");
    assert_eq!(n.h.count("SignVote"), 0, "no vote before the value is held");
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::new(0), &p).is_none(),
        "the proposal is stored without a value"
    );

    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::new(0), &p).is_some(),
        "the host's answer completes the proposal"
    );
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 1, "{votes:?}");
    assert!(votes[0].contains("Prevote") && votes[0].contains("Val("), "a prevote for the value: {}", votes[0]);
    assert_eq!(n.h.count("VerifiedProposal"), 1, "the answer does not ask the host again");
}

/// A proposal no key signed is verified once, refused, and never handed to the host (nor
/// written to the WAL); a proposal from a member the schedule does not name is refused before
/// any verification, whatever its signature.
#[test]
fn forged_or_unscheduled_proposal_is_never_handed_to_the_host() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);
    let other = n.other_member(p);

    n.feed(Input::Proposal(zero_proposal(H, Round::new(0), p, b"forged")));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("WalAppend"), 0);

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), other, b"not scheduled")));
    assert_eq!(n.verifies(), 1, "the proposer check runs before the signature check");
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("SignVote"), 0);
}

/// When the value is already held (the host returned it at round start, or the node built it
/// itself), the proposal completes at once and the host is not asked.
#[test]
fn proposal_whose_value_is_already_held_is_not_handed_to_the_host() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);

    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    assert_eq!(n.h.count("SignVote"), 0, "a value without its proposal is not voted");

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"batch")));
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("SignVote"), 1, "the proposal completed with the held value");
}

/// A proposer who signs two values for one round: both are handed to the host (it keeps both,
/// up to its bound), so the node can follow whichever value the network locks on. The same
/// proposal again, while it still has no value, is handed again: the host answers from its store.
#[test]
fn both_values_of_an_equivocating_proposer_are_handed_to_the_host() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"one")));
    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"two")));
    let d = n.h.details("VerifiedProposal");
    assert_eq!(d.len(), 2, "{d:?}");
    assert_ne!(d[0], d[1], "two different values");

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"one")));
    assert_eq!(n.h.count("VerifiedProposal"), 3, "a republished proposal without a value asks again");
    assert_eq!(n.h.count("SignVote"), 0);
}

/// A proposal that arrives ahead of its height is buffered (after one verification, as since
/// v0.19.10) and handed to the host only when that height is the current one.
#[test]
fn buffered_proposal_is_handed_to_the_host_when_its_height_starts() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    // Round 0 at height 41 is this node's own; round 1 belongs to another seat.
    let p = n.proposer(H + 1, 1);
    assert_ne!(p, n.addrs[0]);

    n.feed(Input::Proposal(honest_proposal(H + 1, Round::new(1), p, b"early")));
    assert_eq!(n.queued(), 1, "buffered for its height");
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.h.count("VerifiedProposal"), 0, "not while its height is ahead of ours");

    n.start_height(H + 1);
    let d = n.h.details("VerifiedProposal");
    assert_eq!(d.len(), 1, "{:?}", n.h.kinds());
    assert!(d[0].contains(&format!("h={} r=1 ", H + 1)), "{}", d[0]);
    assert!(d[0].contains(&format!("addr={p}")), "{}", d[0]);
}

/// The effect belongs to `proposal-and-parts` mode only. In `proposal-only` mode the engine
/// keeps the proposal's value itself; in `parts-only` mode proposals are synthesized from the
/// parts.
#[test]
fn other_payload_modes_never_hand_a_proposal_to_the_host() {
    for payload in [ValuePayload::ProposalOnly, ValuePayload::PartsOnly] {
        let mut n = Node::at(H);
        n.st.params.value_payload = payload;
        n.start_height(H);
        n.h.clear();
        let p = n.proposer(H, 0);
        n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"batch")));
        assert_eq!(n.h.count("VerifiedProposal"), 0, "{payload:?}: {:?}", n.h.kinds());
    }
}

// ---------------------------------------------------------------------------------------------
// v0.19.12: the value id, re-proposals, a round already left, and the WAL order.
// ---------------------------------------------------------------------------------------------
//
// (1) A proposal whose value id is not the hash of the bytes it carries is refused where the
// signature is checked; the round's proposal is the copy whose bytes hash to its id.
// (2) Re-proposals: the host is asked only when the value of the earlier round is not held.
// (3) A proposal for a round the node has left is still handed over.
// (4) The value is written to the WAL at the moment it completes its proposal, once; a synced
// value stays out of the WAL. (5) Fed in that order (proposal, value, votes, timeout), which is
// the order a replay reads, the node rebuilds its lock.

/// A proposal with a proof-of-lock round: a re-proposal.
fn proposal_with_pol(
    height: u64,
    round: Round,
    pol_round: Round,
    addr: HkAddress,
    txs: &[u8],
) -> SignedProposal<HkContext> {
    SignedMessage::new(
        HkProposal::new(
            HkHeight::new(height),
            round,
            HkValue::new(Bytes::copy_from_slice(txs)),
            pol_round,
            addr,
        ),
        sig(HONEST),
    )
}

/// A proposal that carries the id of `id_of` over the bytes `txs`. Its signature marker is the
/// honest one, so only the id check can refuse it.
fn mismatched_proposal(
    height: u64,
    round: Round,
    addr: HkAddress,
    id_of: &[u8],
    txs: &[u8],
) -> SignedProposal<HkContext> {
    let mut value = HkValue::new(Bytes::copy_from_slice(txs));
    value.id = HkValue::new(Bytes::copy_from_slice(id_of)).id();
    SignedMessage::new(
        HkProposal::new(HkHeight::new(height), round, value, Round::Nil, addr),
        sig(HONEST),
    )
}

/// A proposed value with a proof-of-lock round and an origin.
fn proposed_value_at(
    height: u64,
    round: Round,
    valid_round: Round,
    proposer: HkAddress,
    txs: &[u8],
    origin: ValueOrigin,
) -> Input<HkContext> {
    Input::ProposedValue(
        ProposedValue {
            height: HkHeight::new(height),
            round,
            valid_round,
            proposer,
            value: HkValue::new(Bytes::copy_from_slice(txs)),
            validity: Validity::Valid,
        },
        origin,
    )
}

/// An honest prevote for the value with these bytes.
fn prevote_for(height: u64, round: u32, txs: &[u8], addr: HkAddress) -> SignedVote<HkContext> {
    let id = HkValue::new(Bytes::copy_from_slice(txs)).id();
    SignedMessage::new(
        HkVote::new_prevote(HkHeight::new(height), Round::new(round), NilOrVal::Val(id), addr),
        sig(HONEST),
    )
}

/// How many VALUE entries the node has written to the WAL.
fn wal_values(n: &Node) -> usize {
    n.h.details("WalAppend").iter().filter(|d| d.ends_with(" value")).count()
}

/// A copy whose id is not the hash of its bytes arrives first and is refused at verification:
/// nothing is written to the WAL, nothing is stored, the host is not asked. The matching copy
/// that follows is then the proposal of its round: it is handed to the host, and the proposal
/// the driver ends up with carries bytes that hash to its id. Kill: drop the id check from the
/// verification and the first copy is not refused.
#[test]
fn proposal_value_id_must_match_its_bytes_and_the_matching_copy_is_kept() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);

    n.feed(Input::Proposal(mismatched_proposal(H, Round::new(0), p, b"batch", b"other bytes")));
    assert_eq!(n.verifies(), 1);
    let d = n.h.details("VerifySignature");
    assert!(d[0].ends_with("sig=honest id-mismatch"), "{d:?}");
    assert_eq!(n.h.count("WalAppend"), 0, "not written to the WAL");
    assert_eq!(n.h.count("VerifiedProposal"), 0, "not handed to the host");

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"batch")));
    assert_eq!(n.h.count("VerifiedProposal"), 1, "the matching copy is stored and handed over");
    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    assert_eq!(n.h.count("SignVote"), 1, "and voted");
    let full = n
        .st
        .full_proposal_at_round_and_proposer(&HkHeight::new(H), Round::new(0), &p)
        .expect("a full proposal");
    let v = &full.proposal.message.value;
    assert_eq!(v.txs.as_ref(), b"batch");
    assert_eq!(HkValue::new(v.txs.clone()).id(), v.id(), "the driver's proposal carries bytes that hash to its id");
}

/// The same across a height start: a copy for a later height whose id is not the hash of its
/// bytes is verified once, refused and not buffered; the matching copy is the one buffered.
#[test]
fn proposal_value_id_must_match_its_bytes_before_it_is_buffered() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H + 1, 1);

    n.feed(Input::Proposal(mismatched_proposal(H + 1, Round::new(1), p, b"early", b"other bytes")));
    assert_eq!(n.verifies(), 1);
    assert_eq!(n.queued(), 0, "refused at verification: not buffered");
    assert_eq!(n.dropped(), 1);

    n.feed(Input::Proposal(honest_proposal(H + 1, Round::new(1), p, b"early")));
    assert_eq!(n.verifies(), 2);
    assert_eq!(n.queued(), 1, "the matching copy takes the place");
    assert_eq!(n.dropped(), 1);
}

/// A re-proposal (round 1, proof-of-lock round 0) whose value this node never held: the host is
/// asked once, and its answer completes the proposal of round 1.
#[test]
fn re_proposal_without_the_earlier_value_is_handed_to_the_host_and_completes() {
    const HH: u64 = 42; // rounds 0 and 1 of 42 both belong to other seats
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1");
    n.h.clear();
    let p1 = n.proposer(HH, 1);
    assert_ne!(p1, n.addrs[0]);

    n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"locked")));
    let d = n.h.details("VerifiedProposal");
    assert_eq!(d.len(), 1, "{:?}", n.h.kinds());
    assert!(d[0].contains(&format!("h={HH} r=1 pol=0 ")), "{}", d[0]);

    n.feed(proposed_value_at(HH, Round::new(1), Round::new(0), p1, b"locked", ValueOrigin::Consensus));
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(HH), Round::new(1), &p1).is_some(),
        "the answer completes the re-proposal"
    );
}

/// A re-proposal of a value this node holds from the earlier round completes inside the engine:
/// the host is not asked. (So the host holds that value under the earlier round only, which is
/// why the node's restream looks a value up under every round of the height.)
#[test]
fn re_proposal_of_a_value_held_from_the_earlier_round_is_not_handed_to_the_host() {
    const HH: u64 = 42;
    let mut n = Node::at(HH);
    n.start_height(HH);
    let p0 = n.proposer(HH, 0);
    let p1 = n.proposer(HH, 1);
    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"locked")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"locked"));
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1));
    n.h.clear();

    n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"locked")));
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(HH), Round::new(1), &p1).is_some(),
        "completed from the value of round 0"
    );
}

/// A proposal for a round the node has already left is still handed to the host: a decision can
/// still come for that round (a commit quorum for it), and the commit needs the value. Kill:
/// restrict the effect to the round in progress or later and this count is 0.
#[test]
fn proposal_for_a_round_already_left_is_still_handed_to_the_host() {
    const HH: u64 = 42;
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1));
    n.h.clear();
    let p0 = n.proposer(HH, 0);

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"late")));
    assert_eq!(n.h.count("VerifiedProposal"), 1, "{:?}", n.h.kinds());
}

/// The value is written to the WAL at the moment it completes its proposal, right after the
/// proposal's own entry, and only once: a second copy of the answer is neither written nor
/// voted again. Kill: write no WAL entry for a value from consensus and the WAL never holds
/// the value.
#[test]
fn the_value_is_written_to_the_wal_when_it_completes_its_proposal_and_only_once() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);

    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"batch")));
    assert_eq!(n.h.details("WalAppend"), vec![format!("h={H} proposal")]);

    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    let wal = n.h.details("WalAppend");
    assert!(wal.len() >= 2, "{wal:?}");
    assert_eq!(wal[1], format!("h={H} value"), "the value follows its proposal: {wal:?}");
    assert_eq!(wal_values(&n), 1);
    assert_eq!(n.h.count("SignVote"), 1);

    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    assert_eq!(wal_values(&n), 1, "a second copy of the answer is not written again");
    assert_eq!(n.h.count("SignVote"), 1, "and casts no second vote");
}

/// A value that arrives by sync stays out of the WAL, as before: the change of the WAL rule is
/// confined to values from consensus.
#[test]
fn a_synced_value_stays_out_of_the_wal() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);

    n.feed(proposed_value_at(H, Round::new(0), Round::Nil, p, b"synced", ValueOrigin::Sync));
    assert_eq!(wal_values(&n), 0, "{:?}", n.h.details("WalAppend"));
}

/// The order a replay reads (proposal, its value, the votes, the timeout) rebuilds the lock:
/// the node prevotes and precommits V in round 0, moves to round 1 on the precommit timeout, and
/// prevotes NIL on a different value W there.
#[test]
fn proposal_then_value_in_wal_order_rebuilds_the_lock() {
    const HH: u64 = 42;
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.h.clear();
    let p0 = n.proposer(HH, 0);
    let p1 = n.proposer(HH, 1);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    for a in others {
        n.feed(Input::Vote(prevote_for(HH, 0, b"V", a)));
    }
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 2, "{votes:?}");
    assert!(votes[0].contains("Prevote") && votes[0].contains("Val("), "{}", votes[0]);
    assert!(votes[1].contains("Precommit") && votes[1].contains("Val("), "locked on V: {}", votes[1]);

    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1));
    n.feed(Input::Proposal(honest_proposal(HH, Round::new(1), p1, b"W")));
    n.feed(proposed_value(HH, Round::new(1), p1, b"W"));
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 3, "{votes:?}");
    assert!(
        votes[2].contains("Prevote") && votes[2].contains("r=1") && votes[2].contains("Nil"),
        "a node locked on V prevotes nil on W: {}",
        votes[2]
    );
}

// ---------------------------------------------------------------------------------------------
// The vote keeper: one vote per validator per round and type, the first copy whose signature
// verified. The recorder's signer returns a new signature on every call, and its certificate
// checks answer as the engine's verifier does.
// ---------------------------------------------------------------------------------------------

/// An honest precommit for the value with these bytes.
fn precommit_for(height: u64, round: u32, txs: &[u8], addr: HkAddress) -> SignedVote<HkContext> {
    let id = HkValue::new(Bytes::copy_from_slice(txs)).id();
    SignedMessage::new(
        HkVote::new_precommit(HkHeight::new(height), Round::new(round), NilOrVal::Val(id), addr),
        sig(HONEST),
    )
}

/// The same vote under another valid signature (another one-time leaf); `k` picks which one. It
/// differs from `sig(HONEST)` and from every signature the recorder's signer returns in a test.
fn resigned(v: &SignedVote<HkContext>, k: u64) -> SignedVote<HkContext> {
    SignedMessage::new(v.message.clone(), signed_sig(u64::MAX - k))
}

/// The same vote with a signature that does not verify.
fn failing_copy(v: &SignedVote<HkContext>) -> SignedVote<HkContext> {
    SignedMessage::new(v.message.clone(), sig(ZERO))
}

/// The votes of type `typ` from `addr` that the vote keeper holds for `round`, in stored order.
fn held(n: &Node, round: u32, typ: VoteType, addr: HkAddress) -> Vec<SignedVote<HkContext>> {
    n.st.driver
        .votes()
        .per_round(Round::new(round))
        .map(|r| {
            r.received_votes()
                .iter()
                .filter(|v| v.message.typ == typ && v.message.validator_address == addr)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// A round certificate of `cert_type` for (height, round), built from these votes in this order.
fn round_cert(
    height: u64,
    round: u32,
    cert_type: RoundCertificateType,
    votes: &[SignedVote<HkContext>],
) -> Input<HkContext> {
    Input::RoundCertificate(RoundCertificate::new_from_votes(
        HkHeight::new(height),
        Round::new(round),
        cert_type,
        votes.to_vec(),
    ))
}

/// The addresses a commit certificate names, in order.
fn named(c: &CommitCertificate<HkContext>) -> Vec<HkAddress> {
    c.commit_signatures.iter().map(|s| s.address).collect()
}

/// True when no address appears twice.
fn each_once(addrs: &[HkAddress]) -> bool {
    let mut sorted = addrs.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted.len() == addrs.len()
}

/// How many VOTE entries the node has written to the WAL.
fn wal_votes(n: &Node) -> usize {
    n.h.details("WalAppend").iter().filter(|d| d.ends_with(" vote")).count()
}

/// B1 — a WAL replay inside a height: the WAL for (40, 0), which holds our prevote and precommit
/// for V, is read back in the order it was written, our votes where they were cast (so our
/// precommit, cast at the polka, comes before the others' precommits), and the driver derives
/// and signs both votes again. Two WAL orders: the value before its proposal and the proposal
/// before its value. Each own vote is held once, the copy that reached the keeper first; there
/// is exactly one Decide; the commit and polka certificates name each validator once.
#[test]
fn wal_replay_inside_a_height_decides_once() {
    for value_first in [true, false] {
        let order = if value_first { "value first" } else { "proposal first" };
        let mut n = Node::at(H);
        n.start_height(H);
        n.h.clear();
        let me = n.addrs[0];
        let p = n.proposer(H, 0);
        assert_ne!(p, me, "round 0 at height 40 belongs to another seat");
        let others: Vec<HkAddress> = n.addrs[1..].to_vec();
        // Our two votes as the WAL holds them.
        let own_prevote = prevote_for(H, 0, b"V", me);
        let own_precommit = precommit_for(H, 0, b"V", me);

        let mut wal: Vec<Input<HkContext>> = Vec::new();
        if value_first {
            wal.push(proposed_value(H, Round::new(0), p, b"V"));
            wal.push(Input::Vote(own_prevote.clone()));
            wal.push(Input::Proposal(honest_proposal(H, Round::new(0), p, b"V")));
        } else {
            wal.push(Input::Proposal(honest_proposal(H, Round::new(0), p, b"V")));
            wal.push(proposed_value(H, Round::new(0), p, b"V"));
            wal.push(Input::Vote(own_prevote.clone()));
        }
        wal.extend(others.iter().map(|x| Input::Vote(prevote_for(H, 0, b"V", *x))));
        wal.push(Input::Vote(own_precommit.clone()));
        wal.extend(others.iter().map(|x| Input::Vote(precommit_for(H, 0, b"V", *x))));

        let errors: Vec<String> = wal
            .into_iter()
            .filter_map(|input| n.try_feed(input).err())
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "{order}: {errors:?}");

        let signed = n.h.details("SignVote");
        assert_eq!(signed.len(), 2, "{order}: our prevote and our precommit signed again: {signed:?}");
        assert!(signed[0].starts_with("Prevote") && signed[1].starts_with("Precommit"), "{order}: {signed:?}");

        let prevotes = held(&n, 0, VoteType::Prevote, me);
        let precommits = held(&n, 0, VoteType::Precommit, me);
        assert_eq!(prevotes.len(), 1, "{order}: our prevote is held once");
        assert_eq!(precommits.len(), 1, "{order}: our precommit is held once");
        // The copy kept is the one that reached the keeper first.
        assert_eq!(
            prevotes[0].signature == own_prevote.signature,
            value_first,
            "{order}: the WAL's prevote is first only when it comes before the proposal"
        );
        assert!(
            precommits[0].signature != own_precommit.signature,
            "{order}: our precommit signed again at the polka comes before the WAL's copy and stays"
        );

        assert_eq!(n.h.count("Decide"), 1, "{order}: {:?}", n.h.kinds());
        let c = &n.h.decided[0];
        let names = named(c);
        assert!(each_once(&names), "{order}: the commit certificate names each validator once: {names:?}");
        let mine = c.commit_signatures.iter().find(|s| s.address == me).expect("our precommit in the certificate");
        assert!(mine.signature == precommits[0].signature, "{order}: with the copy held");

        let polka = n
            .st
            .polka_certificate_at_round(Round::new(0), &HkValue::new(Bytes::copy_from_slice(b"V")).id())
            .expect("the polka certificate of round 0 for V");
        let polka_names: Vec<HkAddress> = polka.polka_signatures.iter().map(|s| s.address).collect();
        assert!(each_once(&polka_names), "{order}: the polka certificate names each validator once: {polka_names:?}");
    }
}

/// B2 — two valid signatures of one precommit (other bytes) arrive before the quorum is
/// complete. Both are verified first; the second is neither written to the WAL nor stored nor
/// counted; the next precommit completes the quorum, there is exactly one Decide, and its
/// certificate names each validator once with the first copy.
#[test]
fn a_precommit_signed_twice_is_held_once() {
    let mut n = Node::at(H);
    n.start_height(H);
    let p = n.proposer(H, 0);
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"V")));
    n.feed(proposed_value(H, Round::new(0), p, b"V"));
    for x in [a, b, c] {
        n.feed(Input::Vote(prevote_for(H, 0, b"V", x)));
    }
    assert_eq!(held(&n, 0, VoteType::Precommit, n.addrs[0]).len(), 1, "the polka: our precommit for V");
    n.h.clear();

    let first = precommit_for(H, 0, b"V", a);
    let again = resigned(&first, 1);
    assert!(first.signature != again.signature);
    n.feed(Input::Vote(first.clone()));
    n.feed(Input::Vote(again));
    assert_eq!(n.verifies(), 2, "both copies are verified before anything else is asked of them");
    assert_eq!(wal_votes(&n), 1, "the second copy is not written to the WAL");
    let kept = held(&n, 0, VoteType::Precommit, a);
    assert_eq!(kept.len(), 1, "one copy held");
    assert!(kept[0].signature == first.signature, "the first");
    assert!(n.st.driver.votes().evidence().is_empty(), "the same value twice is not equivocation");
    assert_eq!(n.h.count("Decide"), 0, "two of four precommits: no quorum yet");

    n.try_feed(Input::Vote(precommit_for(H, 0, b"V", b)))
        .unwrap_or_else(|e| panic!("the vote is processed without error: {e}"));
    assert_eq!(n.h.count("Decide"), 1, "{:?}", n.h.kinds());
    let cert = &n.h.decided[0];
    let names = named(cert);
    assert!(each_once(&names), "{names:?}");
    assert_eq!(names.len(), 3);
    let from_a = cert.commit_signatures.iter().find(|s| s.address == a).expect("a's precommit");
    assert!(from_a.signature == first.signature, "the certificate carries the copy held");
}

/// B3 — each vote of a round certificate is verified on its own before it is counted. Seven
/// equal seats (quorum 5), a precommit round certificate after the polka: a vote in it that
/// does not verify is not stored or counted; the validator's valid precommit that follows is
/// stored and counted, and the one Decide names each validator once, valid signatures only.
#[test]
fn each_vote_of_a_precommit_certificate_is_verified_before_it_is_counted() {
    let set = HkValidatorSet::new((0..7u8).map(|i| validator(i, 1)));
    let me = set.iter().next().unwrap().address;
    let mut n = Node::build(set, me, H, true);
    n.start_height(H);
    let p = n.proposer(H, 0);
    assert_ne!(p, me);
    let a: Vec<HkAddress> = n.addrs.clone(); // a[0] is this node
    n.feed(Input::Proposal(honest_proposal(H, Round::new(0), p, b"V")));
    n.feed(proposed_value(H, Round::new(0), p, b"V"));
    for x in &a[1..5] {
        n.feed(Input::Vote(prevote_for(H, 0, b"V", *x)));
    }
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "the polka (5 of 7): our precommit for V");
    n.h.clear();

    let honest = precommit_for(H, 0, b"V", a[1]);
    let nil = |x: HkAddress| vote(H, 0, VoteType::Precommit, x, HONEST);
    let cert = round_cert(
        H,
        0,
        RoundCertificateType::Precommit,
        &[
            failing_copy(&honest),
            precommit_for(H, 0, b"V", a[2]),
            precommit_for(H, 0, b"V", a[3]),
            precommit_for(H, 0, b"V", a[4]),
            nil(a[5]),
            nil(a[6]),
        ],
    );
    n.try_feed(cert).unwrap_or_else(|e| panic!("the certificate is processed without error: {e}"));
    assert_eq!(n.h.details("VerifyRoundCertificate"), vec!["ok".to_string()]);
    assert_eq!(n.verifies(), 6, "each vote of the certificate is verified on its own");
    assert_eq!(n.h.details("VerifySignature")[0], format!("vote h={H} addr={} sig=zero", a[1]));
    assert!(held(&n, 0, VoteType::Precommit, a[1]).is_empty(), "the failing copy is not stored");
    let id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    assert!(
        !n.st.driver.votes().is_threshold_met(&Round::new(0), VoteType::Precommit, Threshold::Value(id)),
        "nor counted: V has 4 of 7"
    );
    assert_eq!(n.h.count("Decide"), 0);

    n.try_feed(Input::Vote(honest.clone()))
        .unwrap_or_else(|e| panic!("the vote is processed without error: {e}"));
    let kept = held(&n, 0, VoteType::Precommit, a[1]);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].signature == honest.signature, "the honest precommit is stored");
    assert_eq!(n.h.count("Decide"), 1, "and counted: it completes V's quorum");
    let cert = &n.h.decided[0];
    let names = named(cert);
    assert!(each_once(&names), "{names:?}");
    assert_eq!(names.len(), 5);
    assert!(
        cert.commit_signatures.iter().all(|s| harness_verifies(&s.signature.0)),
        "valid signatures only"
    );
}

/// B4 — a skip round certificate for round 2 with a vote that does not verify: that vote does
/// not enter the keeper and is not counted, the node moves to round 2, and the validator's valid
/// vote that follows is stored and counted.
#[test]
fn each_vote_of_a_skip_certificate_is_verified_before_it_is_counted() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let honest = vote(H, 2, VoteType::Prevote, a, HONEST);
    let nil_quorum = |n: &Node| {
        n.st.driver.votes().is_threshold_met(&Round::new(2), VoteType::Prevote, Threshold::Nil)
    };

    let cert = round_cert(
        H,
        2,
        RoundCertificateType::Skip,
        &[
            failing_copy(&honest),
            vote(H, 2, VoteType::Prevote, b, HONEST),
            vote(H, 2, VoteType::Prevote, c, HONEST),
        ],
    );
    n.try_feed(cert).unwrap_or_else(|e| panic!("the certificate is processed without error: {e}"));
    assert_eq!(n.h.details("VerifyRoundCertificate"), vec!["ok".to_string()]);
    assert_eq!(n.verifies(), 3, "each vote of the certificate is verified on its own");
    assert_eq!(n.st.round(), Round::new(2), "the node moves to round 2");
    assert!(held(&n, 2, VoteType::Prevote, a).is_empty(), "the failing copy is not stored");
    assert!(!nil_quorum(&n), "nor counted: two of four prevotes for nil");

    n.feed(Input::Vote(honest.clone()));
    let kept = held(&n, 2, VoteType::Prevote, a);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].signature == honest.signature, "the honest vote is stored");
    assert!(nil_quorum(&n), "and counted: three of four");
}

/// A — the vote keeper's rule: the same precommit with three valid signatures, two received on
/// their own and the third inside a round certificate. One copy is stored, the first; no
/// evidence; the certificate's other votes complete the precommit quorum (any value), whose
/// output fires once, and the round certificate the node builds names each validator once. A
/// precommit for another value from the same validator is still evidence and is not counted.
#[test]
fn one_vote_signed_three_times_is_held_once_and_another_value_is_evidence() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let first = vote(H, 0, VoteType::Precommit, a, HONEST);
    let (second, third) = (resigned(&first, 1), resigned(&first, 2));
    let precommit_timeouts =
        |n: &Node| n.h.details("ScheduleTimeout").iter().filter(|d| d.as_str() == "PrecommitTimeout(0)").count();

    n.feed(Input::Vote(first.clone()));
    n.feed(Input::Vote(second));
    assert_eq!(n.verifies(), 2);
    assert_eq!(wal_votes(&n), 1, "the second copy is not written to the WAL");
    assert_eq!(held(&n, 0, VoteType::Precommit, a).len(), 1);

    let cert = round_cert(
        H,
        0,
        RoundCertificateType::Precommit,
        &[third, vote(H, 0, VoteType::Precommit, b, HONEST), vote(H, 0, VoteType::Precommit, c, HONEST)],
    );
    n.try_feed(cert).unwrap_or_else(|e| panic!("the certificate is processed without error: {e}"));
    let kept = held(&n, 0, VoteType::Precommit, a);
    assert_eq!(kept.len(), 1, "one copy held");
    assert!(kept[0].signature == first.signature, "the first");
    assert!(n.st.driver.votes().evidence().is_empty(), "the same vote again is not equivocation");
    assert_eq!(precommit_timeouts(&n), 1, "the precommit quorum (any value) fired once");
    let built = n.st.driver.round_certificate().expect("the round certificate the node built");
    let names: Vec<HkAddress> = built.certificate.round_signatures.iter().map(|s| s.address).collect();
    assert!(each_once(&names), "{names:?}");
    assert_eq!(names.len(), 3);

    // Another value from the same validator: equivocation, kept as evidence, not counted.
    let id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    let other = SignedMessage::new(
        HkVote::new_precommit(HkHeight::new(H), Round::new(0), NilOrVal::Val(id), a),
        sig(HONEST),
    );
    n.feed(Input::Vote(other.clone()));
    let evidence = n.st.driver.votes().evidence().get(&a).cloned().unwrap_or_default();
    assert_eq!(evidence.len(), 1, "a different value still gives evidence");
    assert_eq!(evidence[0].0.message, first.message);
    assert_eq!(evidence[0].1.message, other.message);
    let kept = held(&n, 0, VoteType::Precommit, a);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].signature == first.signature, "and does not take the place of the first");
    assert_eq!(precommit_timeouts(&n), 1, "nor does it fire anything again");
}

// ---------------------------------------------------------------------------------------------
// v0.19.14: a polka certificate stands for one value. It is a proposal's proof of lock, and it
// lets a proposal of the round in progress be precommitted, only when it is for that proposal's
// value.
// ---------------------------------------------------------------------------------------------

/// The node locks on V in round 0 (the proposal, a polka, its precommit) and moves to round 1.
/// A re-proposal there that names round 0 as its proof of lock is prevoted when it is V, the
/// value round 0 holds a polka for. When it is another value W, the node casts no prevote for
/// it, and the propose timeout of round 1 gives its prevote for nil.
/// Caught mutant: drop the value from the certificate match (`core-driver` `mux.rs`) and the W case fails.
#[test]
fn a_re_proposal_is_prevoted_on_a_polka_for_its_own_value() {
    const HH: u64 = 42; // rounds 0 and 1 of 42 both belong to other seats
    for (txs, held_by_round_0) in [(&b"V"[..], true), (&b"W"[..], false)] {
        let case = if held_by_round_0 { "the value of the polka" } else { "another value" };
        let mut n = Node::at(HH);
        n.start_height(HH);
        n.h.clear();
        let p0 = n.proposer(HH, 0);
        let p1 = n.proposer(HH, 1);
        let others: Vec<HkAddress> = n.addrs[1..].to_vec();

        n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
        n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
        for a in others {
            n.feed(Input::Vote(prevote_for(HH, 0, b"V", a)));
        }
        let votes = n.h.details("SignVote");
        assert_eq!(votes.len(), 2, "{case}: {votes:?}");
        assert!(votes[1].contains("Precommit") && votes[1].contains("Val("), "{case}: locked on V: {}", votes[1]);
        let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
        let w_id = HkValue::new(Bytes::copy_from_slice(b"W")).id();
        assert!(n.st.polka_certificate_at_round(Round::new(0), &v_id).is_some(), "{case}: round 0 holds a polka for V");
        assert!(n.st.polka_certificate_at_round(Round::new(0), &w_id).is_none(), "{case}: and none for W");

        n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
        assert_eq!(n.st.round(), Round::new(1), "{case}");

        n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, txs)));
        n.feed(proposed_value_at(HH, Round::new(1), Round::new(0), p1, txs, ValueOrigin::Consensus));
        let votes = n.h.details("SignVote");
        if held_by_round_0 {
            assert_eq!(votes.len(), 3, "{case}: {votes:?}");
            assert!(
                votes[2].contains("Prevote") && votes[2].contains("r=1") && votes[2].contains("Val("),
                "{case}: the re-proposal of V is prevoted: {}",
                votes[2]
            );
        } else {
            assert_eq!(votes.len(), 2, "{case}: no vote on a proof of lock that is for another value: {votes:?}");
            n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(1))));
            let votes = n.h.details("SignVote");
            assert_eq!(votes.len(), 3, "{case}: {votes:?}");
            assert!(
                votes[2].contains("Prevote") && votes[2].contains("r=1") && votes[2].contains("Nil"),
                "{case}: the propose timeout gives a prevote for nil: {}",
                votes[2]
            );
            assert!(held(&n, 1, VoteType::Precommit, n.addrs[0]).is_empty(), "{case}: and no precommit in round 1");
        }
    }
}

/// The round in progress: the node gets no proposal in time and prevotes nil; the other seats'
/// prevotes give a polka for V, whose proposal it does not hold. A proposal for another value W
/// in that round is not precommitted. When the proposal for V itself arrives, it is.
/// Caught mutant: drop the value from the certificate match of the round in progress and the W step fails.
#[test]
fn a_polka_of_the_round_in_progress_counts_for_its_own_value() {
    const HH: u64 = 42;
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.h.clear();
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    n.propose_timeout();
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 1, "{votes:?}");
    assert!(votes[0].contains("Prevote") && votes[0].contains("Nil"), "{}", votes[0]);
    for a in others {
        n.feed(Input::Vote(prevote_for(HH, 0, b"V", a)));
    }
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    assert!(n.st.polka_certificate_at_round(Round::new(0), &v_id).is_some(), "round 0 holds a polka for V");

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"W")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"W"));
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 1, "no precommit for W on a polka that is for V: {votes:?}");
    assert!(held(&n, 0, VoteType::Precommit, me).is_empty());

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 2, "{votes:?}");
    assert!(votes[1].contains("Precommit") && votes[1].contains("Val("), "the polka's own value is precommitted: {}", votes[1]);
    let mine = held(&n, 0, VoteType::Precommit, me);
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].message.value, NilOrVal::Val(v_id), "and it is V");
}

/// A polka certificate as another seat sends it: the prevotes of `addrs` for the value with
/// these bytes at (height, round).
fn polka_cert(height: u64, round: u32, txs: &[u8], addrs: &[HkAddress]) -> Input<HkContext> {
    let id = HkValue::new(Bytes::copy_from_slice(txs)).id();
    Input::PolkaCertificate(PolkaCertificate::new(
        HkHeight::new(height),
        Round::new(round),
        id,
        addrs.iter().map(|a| prevote_for(height, round, txs, *a)).collect(),
    ))
}

/// The node passes `rounds` rounds of `height` without a proposal: in each it prevotes nil at
/// the propose timeout, precommits nil at the prevote timeout and leaves at the precommit
/// timeout. It holds no lock and no valid value afterwards.
fn pass_rounds_without_a_proposal(n: &mut Node, rounds: u32) {
    for r in 0..rounds {
        n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(r))));
        n.feed(Input::TimeoutElapsed(Timeout::prevote(Round::new(r))));
        n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(r))));
    }
    assert_eq!(n.st.round(), Round::new(rounds), "the node is in round {rounds}");
}

/// A seat that saw none of the prevotes of the earlier round holds that round's polka only as
/// a certificate another seat sent it. The certificate is a re-proposal's proof of lock when
/// it is for the re-proposal's value and round, whichever of the two arrives first. A
/// certificate for another value of that round, and a certificate for the same value of
/// another round, are not: the node casts no prevote for the re-proposal and prevotes nil when
/// its propose timeout ends.
/// Caught mutant: drop the value from the certificate match (`core-driver` `mux.rs`) and the "another
/// value" case fails.
#[test]
fn a_received_polka_certificate_is_a_proof_of_lock_for_its_own_value_and_round() {
    const HH: u64 = 42; // rounds 0, 1 and 2 of 42 belong to other seats

    // The certificate of round 0 for V, and the re-proposal of V in round 1, in both orders.
    for certificate_first in [true, false] {
        let order = if certificate_first { "certificate first" } else { "proposal first" };
        let mut n = Node::at(HH);
        n.start_height(HH);
        let others: Vec<HkAddress> = n.addrs[1..].to_vec();
        let p1 = n.proposer(HH, 1);
        assert_ne!(p1, n.addrs[0]);
        pass_rounds_without_a_proposal(&mut n, 1);
        n.h.clear();

        if certificate_first {
            n.feed(polka_cert(HH, 0, b"V", &others));
            assert_eq!(n.h.count("SignVote"), 0, "{order}: the certificate alone moves no vote");
        }
        n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"V")));
        n.feed(proposed_value_at(HH, Round::new(1), Round::new(0), p1, b"V", ValueOrigin::Consensus));
        if !certificate_first {
            assert_eq!(n.h.count("SignVote"), 0, "{order}: no proof of lock yet, no vote");
            n.feed(polka_cert(HH, 0, b"V", &others));
        }
        assert_eq!(n.h.details("VerifyPolkaCertificate"), vec!["ok".to_string()], "{order}");
        let votes = n.h.details("SignVote");
        assert_eq!(votes.len(), 1, "{order}: {votes:?}");
        assert!(
            votes[0].contains("Prevote") && votes[0].contains("r=1") && votes[0].contains("Val("),
            "{order}: the re-proposal of V is prevoted on the certificate: {}",
            votes[0]
        );
    }

    // A certificate of round 0 for ANOTHER VALUE is no proof of lock for V.
    {
        let mut n = Node::at(HH);
        n.start_height(HH);
        let others: Vec<HkAddress> = n.addrs[1..].to_vec();
        let p1 = n.proposer(HH, 1);
        pass_rounds_without_a_proposal(&mut n, 1);
        n.h.clear();
        n.feed(polka_cert(HH, 0, b"W", &others));
        n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"V")));
        n.feed(proposed_value_at(HH, Round::new(1), Round::new(0), p1, b"V", ValueOrigin::Consensus));
        assert_eq!(n.h.count("SignVote"), 0, "another value: no vote: {:?}", n.h.details("SignVote"));
        n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(1))));
        let votes = n.h.details("SignVote");
        assert_eq!(votes.len(), 1, "another value: {votes:?}");
        assert!(
            votes[0].contains("Prevote") && votes[0].contains("r=1") && votes[0].contains("Nil"),
            "another value: the propose timeout gives a prevote for nil: {}",
            votes[0]
        );
    }

    // A certificate for V of ANOTHER ROUND (round 0) is no proof of lock for a re-proposal
    // that names round 1.
    {
        let mut n = Node::at(HH);
        n.start_height(HH);
        let others: Vec<HkAddress> = n.addrs[1..].to_vec();
        let p2 = n.proposer(HH, 2);
        assert_ne!(p2, n.addrs[0]);
        pass_rounds_without_a_proposal(&mut n, 2);
        n.h.clear();
        n.feed(polka_cert(HH, 0, b"V", &others));
        n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(2), Round::new(1), p2, b"V")));
        n.feed(proposed_value_at(HH, Round::new(2), Round::new(1), p2, b"V", ValueOrigin::Consensus));
        assert_eq!(n.h.count("SignVote"), 0, "another round: no vote: {:?}", n.h.details("SignVote"));
        n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(2))));
        let votes = n.h.details("SignVote");
        assert_eq!(votes.len(), 1, "another round: {votes:?}");
        assert!(
            votes[0].contains("Prevote") && votes[0].contains("r=2") && votes[0].contains("Nil"),
            "another round: the propose timeout gives a prevote for nil: {}",
            votes[0]
        );
    }
}

/// This node as the proposer of the next round. It precommits V in round 0. A second proposal
/// for round 0, for another value W, then leaves its valid value as it is: in round 1, its own
/// round, it proposes V again and names round 0 as the proof of lock, publishes the polka
/// certificate of round 0 for V (and no other), and prevotes V.
/// Caught mutant: drop the value from the certificate match of the round in progress (`core-driver`
/// `mux.rs`) and the `SignProposal` assertion fails.
#[test]
fn the_proposer_of_the_next_round_re_proposes_the_value_it_holds_a_polka_for() {
    const HH: u64 = 44; // round 0 of 44 belongs to another seat, round 1 to this node
    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    assert_eq!(n.proposer(HH, 1), me, "round 1 of this height is this node's");
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    let w_id = HkValue::new(Bytes::copy_from_slice(b"W")).id();

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    for a in &others {
        n.feed(Input::Vote(prevote_for(HH, 0, b"V", *a)));
    }
    let mine = held(&n, 0, VoteType::Precommit, me);
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].message.value, NilOrVal::Val(v_id), "precommitted V in round 0");

    // A second proposal of round 0, for W: its value is handed over, nothing is voted.
    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"W")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"W"));
    assert_eq!(n.h.count("SignVote"), 2, "{:?}", n.h.details("SignVote"));

    n.h.clear();
    clear_captured_log();
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1));

    assert_eq!(n.h.count("GetValue"), 0, "the node holds a valid value: the host is not asked for one");
    assert_eq!(
        n.h.details("SignProposal"),
        vec![format!("h={HH} r=1 pol=0 value={v_id}")],
        "the node proposes V again and names round 0"
    );
    let published = n.h.details("PublishLivenessMsg");
    assert_eq!(
        published,
        vec![format!("polka h={HH} r=0 value={v_id}")],
        "exactly the certificate of round 0 for V is published"
    );
    assert!(!published.iter().any(|d| d.contains(&w_id.to_string())));
    assert!(
        !captured_log().contains("No polka certificate held"),
        "the certificate was held: nothing to report"
    );
    let votes = n.h.details("SignVote");
    assert_eq!(votes.len(), 1, "{votes:?}");
    assert!(
        votes[0].contains("Prevote") && votes[0].contains("r=1") && votes[0].contains(&format!("{v_id:?}")),
        "the node prevotes its own re-proposal of V: {}",
        votes[0]
    );
}

/// From round 10 on a seat that precommits a value also publishes that value's proposal and
/// its polka certificate, so every seat can see what it locked on. The certificate it
/// publishes is the one for the value it precommitted, also when the round holds a
/// certificate for another value.
/// Caught mutant: look the certificate up by its round alone (`core-consensus` `state.rs`
/// `polka_certificate_at_round`) and the last assertion fails.
#[test]
fn a_precommit_from_round_ten_on_publishes_the_polka_of_its_own_value() {
    const HH: u64 = 42;
    const R: u32 = 10;
    assert_eq!(malachitebft_core_consensus::HIDDEN_LOCK_ROUND, Round::new(R));
    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let p = n.proposer(HH, R);
    assert_ne!(p, me, "round 10 of this height belongs to another seat");
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    let w_id = HkValue::new(Bytes::copy_from_slice(b"W")).id();

    // Two seats' precommits of round 10 take the node there.
    let skip = round_cert(
        HH,
        R,
        RoundCertificateType::Skip,
        &[vote(HH, R, VoteType::Precommit, a, HONEST), vote(HH, R, VoteType::Precommit, b, HONEST)],
    );
    n.feed(skip);
    assert_eq!(n.st.round(), Round::new(R), "the node is in round 10");

    // The round holds a certificate for W before anything of V arrives.
    n.feed(polka_cert(HH, R, b"W", &[a, b, c]));
    assert!(n.st.polka_certificate_at_round(Round::new(R), &w_id).is_some());

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(R), p, b"V")));
    n.feed(proposed_value(HH, Round::new(R), p, b"V"));
    n.h.clear();
    // The three seats' prevotes for W are the ones the vote keeper holds for this round (the
    // certificate above), so the polka for V comes as a certificate too.
    n.feed(polka_cert(HH, R, b"V", &[a, b, c]));
    let mine = held(&n, R, VoteType::Precommit, me);
    assert_eq!(mine.len(), 1, "the polka for V: our precommit");
    assert_eq!(mine[0].message.value, NilOrVal::Val(v_id));

    assert_eq!(n.h.details("RestreamProposal"), vec![format!("h={HH} r={R}")]);
    let polkas: Vec<String> =
        n.h.details("PublishLivenessMsg").into_iter().filter(|d| d.starts_with("polka")).collect();
    assert_eq!(
        polkas,
        vec![format!("polka h={HH} r={R} value={v_id}")],
        "the certificate published is the one for the value precommitted"
    );
}

// ---------------------------------------------------------------------------------------------
// v0.19.14: every vote the vote keeper is given is in the WAL, also a vote that a certificate
// carries. The votes of a round certificate and the prevotes of a polka certificate take the
// path of a vote that arrived alone: verified, written, counted. A node that reads its WAL back
// counts the same votes in the same order.
// ---------------------------------------------------------------------------------------------

/// The inputs a restart feeds for these WAL entries, in order (engine `consensus.rs`,
/// `wal_replay`).
fn replay_inputs(wal: &[WalEntry<HkContext>]) -> Vec<Input<HkContext>> {
    wal.iter()
        .cloned()
        .map(|entry| match entry {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Vote(v)) => Input::Vote(v),
            WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(p)) => Input::Proposal(p),
            WalEntry::Timeout(t) => Input::TimeoutElapsed(t),
            WalEntry::ProposedValue(v) => Input::ProposedValue(v, ValueOrigin::Consensus),
        })
        .collect()
}

/// A new node at `height` that has read `wal` back. The node that wrote it must be dropped
/// first (one `Node` at a time).
fn replayed(height: u64, wal: &[WalEntry<HkContext>]) -> Node {
    let mut n = Node::at(height);
    n.start_height(height);
    for input in replay_inputs(wal) {
        n.try_feed(input).unwrap_or_else(|e| panic!("the WAL is read back without error: {e}"));
    }
    n
}

/// The VOTE entries the node has written to the WAL since it was built, in order.
fn wal_vote_entries(n: &Node) -> Vec<SignedVote<HkContext>> {
    n.h.wal
        .iter()
        .filter_map(|e| match e {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Vote(v)) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

/// Who signed these votes, in order.
fn signed_by(votes: &[SignedVote<HkContext>]) -> Vec<HkAddress> {
    votes.iter().map(|v| v.message.validator_address).collect()
}

/// What the driver holds: its round and step, the locked and the valid value with their
/// rounds, and the value and round of every polka certificate.
fn driver_state(n: &Node) -> String {
    let rs = n.st.driver.round_state();
    let locked = rs.locked.as_ref().map(|l| format!("{}@{}", l.value.id(), l.round));
    let valid = rs.valid.as_ref().map(|v| format!("{}@{}", v.value.id(), v.round));
    let mut polkas: Vec<String> =
        n.st.driver.polka_certificates().iter().map(|c| format!("{}@{}", c.value_id, c.round)).collect();
    polkas.sort();
    polkas.dedup();
    format!("round={} step={:?} locked={locked:?} valid={valid:?} polkas={polkas:?}", rs.round, rs.step)
}

/// A seat prevotes a re-proposal and then precommits its value because of polka certificates
/// other seats sent it. The prevotes of each certificate are in the WAL before the vote of
/// this seat that follows from them. A node that starts again and reads the WAL back in order
/// signs the same votes and holds the same lock, valid value and polka.
/// Caught mutant: apply a polka certificate without the loop over its prevotes (`core-consensus`
/// `handle/liveness.rs`, `on_polka_certificate`) and the first certificate writes no entry;
/// apply the certificate ahead of its prevotes and our precommit is written before them.
#[test]
fn a_lock_taken_on_received_polka_certificates_is_rebuilt_from_the_wal() {
    const HH: u64 = 42; // rounds 0, 1 and 2 of 42 belong to other seats
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();

    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let p1 = n.proposer(HH, 1);
    assert_ne!(p1, me);
    pass_rounds_without_a_proposal(&mut n, 1);

    // Round 1: the polka of round 0 for V arrives as a certificate.
    let before = wal_vote_entries(&n).len();
    n.feed(polka_cert(HH, 0, b"V", &[a, b, c]));
    let written = wal_vote_entries(&n)[before..].to_vec();
    assert_eq!(signed_by(&written), vec![a, b, c], "its three prevotes are in the WAL");
    assert_eq!(n.h.count("SignVote"), 2, "the two nil votes of round 0 only");

    // The re-proposal of V that names round 0 is prevoted.
    n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"V")));
    n.feed(proposed_value_at(HH, Round::new(1), Round::new(0), p1, b"V", ValueOrigin::Consensus));
    assert_eq!(n.h.count("SignVote"), 3, "{:?}", n.h.details("SignVote"));

    // The polka of round 1 for V arrives as a certificate: the precommit for V.
    let before = wal_vote_entries(&n).len();
    n.feed(polka_cert(HH, 1, b"V", &[a, b, c]));
    let written = wal_vote_entries(&n)[before..].to_vec();
    assert_eq!(
        signed_by(&written),
        vec![a, b, me, c],
        "the prevotes that complete the polka, then our precommit, then the last prevote"
    );
    assert!(
        written[2].message.typ == VoteType::Precommit && written[2].message.value == NilOrVal::Val(v_id),
        "our precommit for V"
    );
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 4, "{signed:?}");
    assert!(
        signed[3].starts_with("Precommit") && signed[3].contains(" r=1 ") && signed[3].contains(&format!("{v_id:?}")),
        "{}",
        signed[3]
    );
    let first_run = driver_state(&n);
    assert!(first_run.contains(&format!("locked=Some(\"{v_id}@1\")")), "{first_run}");
    let wal = n.h.wal.clone();
    drop(n);

    let n = replayed(HH, &wal);
    assert_eq!(n.h.details("SignVote"), signed, "the same four votes in the same order");
    assert_eq!(driver_state(&n), first_run, "the same round, step, lock, valid value and polka");
    assert_eq!(n.h.count("VerifyPolkaCertificate"), 0, "from the vote entries alone");
    let mine = held(&n, 1, VoteType::Precommit, me);
    assert_eq!(mine.len(), 1, "our precommit of round 1 is held once");
    assert_eq!(mine[0].message.value, NilOrVal::Val(v_id));
}

/// The votes of a round certificate take the path of a vote that arrived alone: each one that
/// verifies and is not held yet is written to the WAL once and then counted. The same
/// certificate again, under other valid signatures, writes nothing. A vote that does not
/// verify is not written. A node that reads the WAL back enters the same round.
/// Caught mutant: apply the certificate's votes without the write (`handle/liveness.rs`,
/// `on_round_certificate`) and the WAL holds none of them; drop the held-vote check
/// (`handle/vote.rs`, `journal_and_apply_vote`) and the second arrival writes them again.
#[test]
fn the_votes_of_a_round_certificate_are_written_to_the_wal_once() {
    let mut n = Node::at(H);
    n.start_height(H);
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let precommits = [
        vote(H, 0, VoteType::Precommit, a, HONEST),
        vote(H, 0, VoteType::Precommit, b, HONEST),
        vote(H, 0, VoteType::Precommit, c, HONEST),
    ];

    n.feed(round_cert(H, 0, RoundCertificateType::Precommit, &precommits));
    assert_eq!(signed_by(&wal_vote_entries(&n)), vec![a, b, c], "one entry per vote, in the certificate's order");

    // The same certificate again, under other valid signatures.
    let again: Vec<SignedVote<HkContext>> =
        precommits.iter().enumerate().map(|(k, v)| resigned(v, k as u64 + 1)).collect();
    n.feed(round_cert(H, 0, RoundCertificateType::Precommit, &again));
    assert_eq!(n.h.details("VerifyRoundCertificate"), vec!["ok".to_string(), "ok".to_string()]);
    assert_eq!(wal_votes(&n), 3, "votes the node holds are not written twice");
    for x in [a, b, c] {
        assert_eq!(held(&n, 0, VoteType::Precommit, x).len(), 1);
    }
    assert!(n.st.driver.votes().evidence().is_empty());

    // A skip certificate for round 2 with one vote that does not verify.
    let skip = [
        failing_copy(&vote(H, 2, VoteType::Prevote, a, HONEST)),
        vote(H, 2, VoteType::Prevote, b, HONEST),
        vote(H, 2, VoteType::Prevote, c, HONEST),
    ];
    n.feed(round_cert(H, 2, RoundCertificateType::Skip, &skip));
    assert_eq!(n.st.round(), Round::new(2), "the node moves to round 2");
    assert_eq!(
        signed_by(&wal_vote_entries(&n)),
        vec![a, b, c, b, c],
        "the two votes that verify are written; the one that does not is not"
    );
    let first_run = driver_state(&n);
    let wal = n.h.wal.clone();
    drop(n);

    let n = replayed(H, &wal);
    assert_eq!(n.st.round(), Round::new(2), "the WAL takes the node to round 2 again");
    assert_eq!(driver_state(&n), first_run);
    assert_eq!(n.h.count("VerifyRoundCertificate"), 0, "from the vote entries alone");
}

/// A vote the node holds is not written again when a certificate carries it, also under
/// another valid signature, and a prevote it holds is not verified again when a polka
/// certificate carries it. A polka certificate whose prevotes are all held writes nothing
/// and verifies no vote. A validator whose other prevote of that round is held gets no entry
/// and no evidence from the certificate, and the certificate is held as a whole.
/// Caught mutant: drop the held-vote check (`handle/vote.rs`, `journal_and_apply_vote`) and the round
/// certificate writes the held precommit again; drop the recorded-prevote check
/// (`handle/liveness.rs`, `on_polka_certificate`) and the held prevote is verified again, and
/// the other prevote of a validator is written and kept as evidence; leave out the
/// certificate after its prevotes and it is not held.
#[test]
fn a_vote_the_node_holds_is_not_written_again_from_a_certificate() {
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    {
        let mut n = Node::at(H);
        n.start_height(H);
        let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);

        // A precommit that arrived alone, then a round certificate that carries it again.
        let first = vote(H, 0, VoteType::Precommit, a, HONEST);
        n.feed(Input::Vote(first.clone()));
        assert_eq!(wal_votes(&n), 1);
        n.feed(round_cert(
            H,
            0,
            RoundCertificateType::Precommit,
            &[resigned(&first, 1), vote(H, 0, VoteType::Precommit, b, HONEST), vote(H, 0, VoteType::Precommit, c, HONEST)],
        ));
        assert_eq!(wal_votes(&n), 3, "the two new votes only: {:?}", n.h.details("WalAppend"));
        let kept = held(&n, 0, VoteType::Precommit, a);
        assert_eq!(kept.len(), 1);
        assert!(kept[0].signature == first.signature, "the first copy is the one held");

        // A prevote that arrived alone, then a polka certificate that carries it again.
        n.feed(Input::Vote(prevote_for(H, 0, b"V", a)));
        assert_eq!(wal_votes(&n), 4);
        let verified = n.verifies();
        n.feed(polka_cert(H, 0, b"V", &[a, b, c]));
        assert_eq!(n.h.details("VerifyPolkaCertificate"), vec!["ok".to_string()]);
        assert_eq!(wal_votes(&n), 6, "the two new prevotes only");
        assert_eq!(n.verifies() - verified, 2, "the prevote held is not verified again");

        // The same certificate again: no vote of it is verified or written.
        let verified = n.verifies();
        n.feed(polka_cert(H, 0, b"V", &[a, b, c]));
        assert_eq!(wal_votes(&n), 6);
        assert_eq!(n.verifies(), verified);
        assert!(n.st.driver.votes().evidence().is_empty());
    }

    // A validator whose other prevote of the round is held.
    let mut n = Node::at(H);
    n.start_height(H);
    let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
    let nil_from_a = vote(H, 0, VoteType::Prevote, a, HONEST);
    n.feed(Input::Vote(nil_from_a.clone()));
    n.feed(polka_cert(H, 0, b"V", &[a, b, c]));
    assert_eq!(n.h.details("VerifyPolkaCertificate"), vec!["ok".to_string()]);
    let written = wal_vote_entries(&n);
    assert_eq!(signed_by(&written), vec![a, b, c], "one entry per validator");
    assert_eq!(written[0].message, nil_from_a.message, "a's only entry is the prevote that arrived alone");
    assert!(n.st.driver.votes().evidence().is_empty(), "the certificate adds no evidence");
    let kept = held(&n, 0, VoteType::Prevote, a);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].message.value, NilOrVal::Nil, "and a's prevote held is still the first");
    assert!(
        n.st.polka_certificate_at_round(Round::new(0), &v_id).is_some(),
        "the certificate is held as a whole"
    );
}

/// The prevotes of a polka certificate are counted by the vote keeper, as prevotes that
/// arrive alone are. A certificate of the round in progress that arrives before the proposal
/// moves no vote. When the proposal for its value arrives the node prevotes it and, on the
/// polka it holds, precommits it at once. A node that reads the WAL back signs the same two
/// votes and holds the same lock.
/// Caught mutant: write the certificate's prevotes without giving them to the vote keeper
/// (`handle/liveness.rs`, `on_polka_certificate`) and the node signs the prevote only.
#[test]
fn a_polka_certificate_ahead_of_its_proposal_counts_when_the_proposal_arrives() {
    const HH: u64 = 42;
    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    n.feed(polka_cert(HH, 0, b"V", &others));
    assert_eq!(wal_votes(&n), 3);
    assert_eq!(n.h.count("SignVote"), 0, "no proposal yet: no vote");

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 2, "{signed:?}");
    assert!(signed[0].starts_with("Prevote") && signed[0].contains("Val("), "{}", signed[0]);
    assert!(signed[1].starts_with("Precommit") && signed[1].contains("Val("), "the polka is counted: {}", signed[1]);
    let first_run = driver_state(&n);
    let wal = n.h.wal.clone();
    drop(n);

    let n = replayed(HH, &wal);
    assert_eq!(n.h.details("SignVote"), signed);
    assert_eq!(driver_state(&n), first_run);
}

/// A polka certificate of a later round: its prevotes are votes of that round from more than
/// one third of the voting power, so the node moves to that round, as it does on votes that
/// arrive alone. A node that reads the WAL back is in the same round and holds the same polka.
/// Caught mutant: write the certificate's prevotes without giving them to the vote keeper
/// (`handle/liveness.rs`, `on_polka_certificate`) and the node stays in round 0.
#[test]
fn a_polka_certificate_of_a_later_round_takes_the_node_to_that_round() {
    const HH: u64 = 42;
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    let mut n = Node::at(HH);
    n.start_height(HH);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    assert_ne!(n.proposer(HH, 2), n.addrs[0], "round 2 of 42 belongs to another seat");

    n.feed(polka_cert(HH, 2, b"V", &others));
    assert_eq!(wal_votes(&n), 3);
    assert_eq!(n.st.round(), Round::new(2), "more than one third of the power voted in round 2");
    assert_eq!(n.h.count("SignVote"), 0);
    assert!(n.st.polka_certificate_at_round(Round::new(2), &v_id).is_some());
    let first_run = driver_state(&n);
    let wal = n.h.wal.clone();
    drop(n);

    let n = replayed(HH, &wal);
    assert_eq!(n.st.round(), Round::new(2));
    assert_eq!(driver_state(&n), first_run);
}

/// Nothing is written and no vote is counted for a polka certificate that does not pass its
/// check, or for a certificate of another height. Of a certificate that passes, a prevote
/// whose own signature does not verify is neither written nor counted.
/// Caught mutant: run the loop over the prevotes ahead of the certificate check (`handle/liveness.rs`,
/// `on_polka_certificate`) and the certificate that fails leaves two entries; drop the check
/// of each prevote and the last case writes and counts six.
#[test]
fn a_certificate_that_fails_or_is_for_another_height_writes_nothing() {
    const HH: u64 = 42;
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    {
        let mut n = Node::at(HH);
        n.start_height(HH);
        n.h.clear();
        let (a, b, c) = (n.addrs[1], n.addrs[2], n.addrs[3]);
        n.feed(Input::PolkaCertificate(PolkaCertificate::new(
            HkHeight::new(HH),
            Round::new(0),
            v_id,
            vec![failing_copy(&prevote_for(HH, 0, b"V", a)), prevote_for(HH, 0, b"V", b), prevote_for(HH, 0, b"V", c)],
        )));
        let verdicts = n.h.details("VerifyPolkaCertificate");
        assert_eq!(verdicts.len(), 1);
        assert!(verdicts[0].starts_with("Not enough voting power"), "{}", verdicts[0]);
        assert_eq!(n.h.count("WalAppend"), 0, "a certificate that fails writes nothing");
        assert_eq!(n.verifies(), 0, "and none of its prevotes is verified on its own");
        assert!(n.st.driver.votes().per_round(Round::new(0)).is_none(), "or counted");

        n.feed(polka_cert(HH + 1, 0, b"V", &[a, b, c]));
        n.feed(polka_cert(HH - 1, 0, b"V", &[a, b, c]));
        n.feed(round_cert(
            HH + 1,
            0,
            RoundCertificateType::Precommit,
            &[
                vote(HH + 1, 0, VoteType::Precommit, a, HONEST),
                vote(HH + 1, 0, VoteType::Precommit, b, HONEST),
                vote(HH + 1, 0, VoteType::Precommit, c, HONEST),
            ],
        ));
        assert_eq!(n.h.count("VerifyPolkaCertificate"), 1, "another height: not checked");
        assert_eq!(n.h.count("VerifyRoundCertificate"), 0, "another height: not checked");
        assert_eq!(n.h.count("WalAppend"), 0, "another height: nothing written");
        assert!(n.h.wal.is_empty());
    }

    let set = HkValidatorSet::new((0..7u8).map(|i| validator(i, 1)));
    let me = set.iter().next().unwrap().address;
    let mut n = Node::build(set, me, HH, true);
    n.start_height(HH);
    n.h.clear();
    let a: Vec<HkAddress> = n.addrs.clone(); // a[0] is this node
    let mut votes = vec![failing_copy(&prevote_for(HH, 0, b"V", a[1]))];
    votes.extend(a[2..7].iter().map(|x| prevote_for(HH, 0, b"V", *x)));
    n.feed(Input::PolkaCertificate(PolkaCertificate::new(HkHeight::new(HH), Round::new(0), v_id, votes)));
    assert_eq!(n.h.details("VerifyPolkaCertificate"), vec!["ok".to_string()], "five of seven verify");
    assert_eq!(n.verifies(), 6, "each prevote is verified on its own");
    assert_eq!(n.h.details("VerifySignature")[0], format!("vote h={HH} addr={} sig=zero", a[1]));
    assert_eq!(signed_by(&wal_vote_entries(&n)), a[2..7].to_vec(), "the prevote that does not verify is not written");
    assert!(held(&n, 0, VoteType::Prevote, a[1]).is_empty(), "nor counted");
    assert!(
        n.st.driver.votes().is_threshold_met(&Round::new(0), VoteType::Prevote, Threshold::Value(v_id)),
        "the five that verify are counted"
    );
}

/// A signature the signer refuses ends only the vote it was asked for: the input ends without
/// an error, and nothing is published for that vote. The node stays usable: it takes the other
/// seats' votes, decides the value they decide, and the certificate names those seats alone.
/// Caught mutant: let the recorder sign although `refuse_signing` is set and the `SignRefused`
/// assertion fails; answer a signature that is not given with an error (`try_sign_vote`) and
/// the first `is_ok` assertion fails.
#[test]
fn a_seat_whose_signature_is_refused_stays_up_and_decides_with_the_others() {
    const HH: u64 = 42; // round 0 of 42 belongs to another seat
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.h.clear();
    n.h.refuse_signing = true;
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    // The proposal of round 0 asks for our prevote: refused.
    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    let refused = n.try_feed(proposed_value(HH, Round::new(0), p0, b"V"));
    assert!(refused.is_ok(), "the refused signature ends its vote and the input ends without an error: {refused:?}");
    assert_eq!(n.h.details("SignRefused"), vec![format!("vote Prevote h={HH} r=0")]);
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "nothing is published for it");
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "and no vote of ours is held");

    // The other seats vote. The polka asks for our precommit: refused as well. Nothing panics.
    for a in &others {
        let _ = n.try_feed(Input::Vote(prevote_for(HH, 0, b"V", *a)));
    }
    assert_eq!(n.h.count("SignRefused"), 2, "{:?}", n.h.details("SignRefused"));
    for a in &others {
        let _ = n.try_feed(Input::Vote(precommit_for(HH, 0, b"V", *a)));
    }
    assert_eq!(n.h.count("Decide"), 1, "the node decides with the three other seats: {:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "it published no vote of its own");
    let names = named(&n.h.decided[0]);
    assert_eq!(names.len(), 3);
    assert!(!names.contains(&me), "the certificate names the seats that signed");
}

// ---------------------------------------------------------------------------------------------
// A proposer that starts again inside its own round. The value of this node's own signed
// proposal goes to the host when that proposal reaches consensus as an input (read back from
// the WAL, or returned by a peer): once per round and value, per height and run, and before the
// driver is given the proposal. A proposal signed in the run is not handed back. The host's
// answer changes nothing. The record of what was handed over is per height.
// ---------------------------------------------------------------------------------------------

/// A height whose round 0 is this node's own (four equal seats, this node at index 0); its
/// round 1 belongs to another seat.
const OWN: u64 = H + 1;

/// The value with these bytes as this node's host gives it for round 0 of height `OWN`.
fn own_value(txs: &[u8]) -> Input<HkContext> {
    Input::Propose(malachitebft_core_consensus::LocallyProposedValue::new(
        HkHeight::new(OWN),
        Round::new(0),
        HkValue::new(Bytes::copy_from_slice(txs)),
    ))
}

/// This node as the proposer of round 0 of height `OWN`, given the value with these bytes by
/// its host: the engine writes the value to the WAL, signs the proposal, writes it, and
/// prevotes it.
fn proposer_with_value(txs: &[u8]) -> Node {
    let mut n = Node::at(OWN);
    n.start_height(OWN);
    assert_eq!(n.proposer(OWN, 0), n.addrs[0], "round 0 of this height is this node's own");
    n.feed(own_value(txs));
    n
}

/// What each of these WAL entries is, in order.
fn entry_kinds(wal: &[WalEntry<HkContext>]) -> Vec<&'static str> {
    wal.iter()
        .map(|entry| match entry {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Vote(_)) => "vote",
            WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(_)) => "proposal",
            WalEntry::Timeout(_) => "timeout",
            WalEntry::ProposedValue(_) => "value",
        })
        .collect()
}

/// The first proposal among these WAL entries.
fn proposal_entry(wal: &[WalEntry<HkContext>]) -> SignedProposal<HkContext> {
    wal.iter()
        .find_map(|entry| match entry {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(p)) => Some(p.clone()),
            _ => None,
        })
        .expect("a proposal entry")
}

/// The inputs a restart feeds for the value entries and the proposal entries among these, in
/// the order they were written.
fn value_and_proposal_inputs(wal: &[WalEntry<HkContext>]) -> Vec<Input<HkContext>> {
    replay_inputs(wal)
        .into_iter()
        .filter(|input| matches!(input, Input::ProposedValue(..) | Input::Proposal(_)))
        .collect()
}

/// The proposer of a round writes the value and then its signed proposal to the WAL. A node
/// with the same address that reads those entries back in order hands its host the value of
/// that proposal exactly once, naming itself and the value, before it votes; it signs no
/// proposal. The same proposal again, as a peer returns it, is not handed over a second time.
/// Caught mutant: never raise the hand-over for an own proposal and the count is 0; raise it
/// without the record of what was handed over and the last count is 2.
#[test]
fn a_proposal_of_this_node_read_back_from_the_log_is_handed_to_the_host_once() {
    let first = proposer_with_value(b"V");
    let me = first.addrs[0];
    let id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    assert_eq!(first.h.count("SignProposal"), 1, "{:?}", first.h.kinds());
    let wal = first.h.wal.clone();
    let kinds = entry_kinds(&wal);
    assert_eq!(kinds[..2].to_vec(), vec!["value", "proposal"], "the value is written before its proposal: {kinds:?}");
    drop(first);

    let mut n = replayed(OWN, &wal);
    assert_eq!(n.addrs[0], me, "the same seat");
    assert_eq!(n.h.count("SignProposal"), 0, "the proposal of the WAL is used: none is signed");
    let handed = n.h.details("VerifiedProposal");
    assert_eq!(handed.len(), 1, "{:?}", n.h.kinds());
    assert!(handed[0].contains(&format!("h={OWN} r=0 ")), "{}", handed[0]);
    assert!(handed[0].contains(&format!("addr={me}")), "this node's own proposal: {}", handed[0]);
    assert!(handed[0].contains(&format!("value={id}")), "{}", handed[0]);
    assert!(handed[0].contains("sig=honest"), "{}", handed[0]);
    assert!(n.st.own_values_handed.contains(&(Round::new(0), id)), "the pair is recorded");

    // The host is given the value before the driver is given the proposal.
    let effects = n.h.kinds();
    let handed_at = effects.iter().position(|k| *k == "VerifiedProposal").expect("handed over");
    let voted_at = effects.iter().position(|k| *k == "SignVote").expect("the node prevotes its proposal again");
    assert!(handed_at < voted_at, "the hand-over comes before the vote: {effects:?}");

    // The same proposal again, as a peer returns it.
    n.feed(Input::Proposal(proposal_entry(&wal)));
    assert_eq!(n.h.count("VerifiedProposal"), 1, "once per round and value: {:?}", n.h.kinds());
}

/// A proposal this node signs in this run is not handed to its host: not when it is signed, and
/// not when a peer returns it.
/// Caught mutant: leave the record out where the proposal is signed (`handle/driver.rs`, the
/// `Propose` arm) and the first count is 1.
#[test]
fn a_proposal_this_node_signs_is_not_handed_to_the_host_in_that_run() {
    let mut n = proposer_with_value(b"V");
    let id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    assert_eq!(n.h.details("SignProposal").len(), 1, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("SignVote"), 1, "the node prevotes its proposal: {:?}", n.h.details("SignVote"));
    assert!(n.st.own_values_handed.contains(&(Round::new(0), id)), "recorded where it is signed");

    let returned = proposal_entry(&n.h.wal);
    n.feed(Input::Proposal(returned));
    assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("SignVote"), 1, "and no second vote is cast");
}

/// After the hand-over of a value read back from the WAL, the host's answer (the proposed value
/// it builds from the proposal it was handed) asks for no signature, writes nothing to the WAL,
/// does not ask the host again, and leaves the driver where it is: the same round, step, lock
/// and valid value.
#[test]
fn the_hosts_answer_for_a_handed_back_value_asks_for_no_signature_and_writes_nothing() {
    let first = proposer_with_value(b"V");
    let me = first.addrs[0];
    let wal = first.h.wal.clone();
    drop(first);

    let mut n = replayed(OWN, &wal);
    assert_eq!(n.h.count("VerifiedProposal"), 1, "the value was handed to the host: {:?}", n.h.kinds());
    assert!(n.st.driver.step_is_prevote(), "the node has prevoted its proposal: {}", driver_state(&n));
    let before = driver_state(&n);
    let written = n.h.wal.len();
    n.h.clear();

    n.feed(proposed_value(OWN, Round::new(0), me, b"V"));
    assert_eq!(n.h.count("SignVote"), 0, "{:?}", n.h.details("SignVote"));
    assert_eq!(n.h.count("SignProposal"), 0, "{:?}", n.h.details("SignProposal"));
    assert_eq!(n.h.count("WalAppend"), 0, "the value is held: {:?}", n.h.details("WalAppend"));
    assert_eq!(n.h.wal.len(), written, "nothing is written to the WAL");
    assert_eq!(n.h.count("VerifiedProposal"), 0, "the answer does not ask the host again");
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.details("PublishConsensusMsg"));
    assert_eq!(driver_state(&n), before, "the same round, step, lock and valid value");
}

/// The own proposal of round 0 that arrives while the node is in round 1 (a peer returns it,
/// with its value read back before it): its value is handed to the host once, and no vote is
/// cast for a round the node has left.
#[test]
fn an_own_proposal_of_a_round_already_left_is_handed_to_the_host_once_and_not_voted() {
    let first = proposer_with_value(b"V");
    let me = first.addrs[0];
    let wal = first.h.wal.clone();
    drop(first);

    let mut n = Node::at(OWN);
    n.start_height(OWN);
    assert_ne!(n.proposer(OWN, 1), me, "round 1 of this height belongs to another seat");
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1");
    n.h.clear();

    for input in value_and_proposal_inputs(&wal) {
        n.feed(input);
    }
    let handed = n.h.details("VerifiedProposal");
    assert_eq!(handed.len(), 1, "{:?}", n.h.kinds());
    assert!(handed[0].contains(&format!("h={OWN} r=0 ")), "{}", handed[0]);
    assert!(handed[0].contains(&format!("addr={me}")), "{}", handed[0]);
    assert_eq!(n.h.count("SignVote"), 0, "no vote for a round the node has left: {:?}", n.h.details("SignVote"));
    assert_eq!(n.st.round(), Round::new(1));

    n.feed(Input::Proposal(proposal_entry(&wal)));
    assert_eq!(n.h.count("VerifiedProposal"), 1, "once per round and value: {:?}", n.h.kinds());
    assert_eq!(n.h.count("SignVote"), 0);
}

/// WAL entries that hold the value and not its proposal (the WAL ends between the two): nothing
/// is handed to the host, and nothing is recorded. The value the host builds after the start is
/// then proposed when the signer gives the signature, and that proposal, signed in this run, is
/// not handed back; when the signer refuses, nothing is published and nothing is recorded.
#[test]
fn a_value_read_back_without_its_proposal_is_not_handed_to_the_host() {
    let first = proposer_with_value(b"V");
    let wal = first.h.wal.clone();
    drop(first);
    let cut: Vec<WalEntry<HkContext>> =
        wal.iter().filter(|entry| matches!(entry, WalEntry::ProposedValue(_))).cloned().collect();
    assert_eq!(entry_kinds(&cut), vec!["value"]);
    let w_id = HkValue::new(Bytes::copy_from_slice(b"W")).id();

    // The signer gives the signature.
    {
        let mut n = replayed(OWN, &cut);
        assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
        assert_eq!(n.h.count("SignVote"), 0, "a value without its proposal is not voted");
        assert!(n.st.own_values_handed.is_empty(), "nothing is recorded for a value alone");

        n.feed(own_value(b"W"));
        let signed = n.h.details("SignProposal");
        assert_eq!(signed.len(), 1, "{:?}", n.h.kinds());
        assert!(signed[0].contains(&format!("value={w_id}")), "{}", signed[0]);
        assert_eq!(n.h.count("VerifiedProposal"), 0, "a proposal signed in this run is not handed back");
        assert!(n.st.own_values_handed.contains(&(Round::new(0), w_id)));
    }

    // The signer refuses.
    {
        let mut n = replayed(OWN, &cut);
        n.h.refuse_signing = true;
        let refused = n.try_feed(own_value(b"W"));
        assert!(refused.is_ok(), "the refused signature ends its proposal and the input ends without an error: {refused:?}");
        assert_eq!(n.h.details("SignRefused"), vec![format!("proposal h={OWN} r=0")]);
        assert_eq!(n.h.count("PublishConsensusMsg"), 0, "nothing is published for it");
        assert_eq!(n.h.count("VerifiedProposal"), 0, "{:?}", n.h.kinds());
        assert!(n.st.own_values_handed.is_empty(), "a proposal that is not signed is not recorded");
    }
}

/// The record of handed-over values is per height. When the height starts again it is empty:
/// the own proposal returned by a peer then has no value in the engine and is handed to the
/// host as any proposal without a value is, with nothing recorded; and the value and proposal
/// read back in a height that started again are handed over once more.
/// Caught mutant: keep the record across `State::reset_and_start_height` and the assertions
/// after each start fail.
#[test]
fn a_height_that_starts_again_holds_no_record_of_handed_values() {
    let first = proposer_with_value(b"V");
    let me = first.addrs[0];
    let id = HkValue::new(Bytes::copy_from_slice(b"V")).id();
    let wal = first.h.wal.clone();
    drop(first);

    let mut n = replayed(OWN, &wal);
    assert_eq!(n.h.count("VerifiedProposal"), 1, "{:?}", n.h.kinds());
    assert_eq!(n.st.own_values_handed.len(), 1);
    assert!(n.st.own_values_handed.contains(&(Round::new(0), id)));

    // The height starts again.
    let set = n.set.clone();
    n.feed(Input::StartHeight(HkHeight::new(OWN), set, true));
    assert!(n.st.own_values_handed.is_empty(), "a height that starts again holds no record");
    assert!(
        n.st.full_proposal_at_round_and_proposer(&HkHeight::new(OWN), Round::new(0), &me).is_none(),
        "as it holds no proposal and no value"
    );
    n.h.clear();

    // The own proposal returned by a peer: no value is held for it.
    n.feed(Input::Proposal(proposal_entry(&wal)));
    assert_eq!(n.h.count("VerifiedProposal"), 1, "handed over as a proposal without a value: {:?}", n.h.kinds());
    assert!(n.st.own_values_handed.is_empty(), "a proposal without a value is not recorded");
    assert_eq!(n.h.count("SignVote"), 0, "and not voted before its value is held");

    // The height starts once more, and the value and its proposal are read back in order.
    let set = n.set.clone();
    n.feed(Input::StartHeight(HkHeight::new(OWN), set, true));
    n.h.clear();
    for input in value_and_proposal_inputs(&wal) {
        n.feed(input);
    }
    assert_eq!(n.h.count("VerifiedProposal"), 1, "handed over once more: {:?}", n.h.kinds());
    assert!(n.st.own_values_handed.contains(&(Round::new(0), id)));
    assert_eq!(n.st.own_values_handed.len(), 1);
}

// ---------------------------------------------------------------------------------------------
// A signature the signer does not give ends only the vote or the proposal it was asked for. The
// input that led to the request ends without an error, and what follows the request is handled:
// the later outputs of the same input, the timeouts among them, and the inputs that wait for a
// height that starts.
// ---------------------------------------------------------------------------------------------

/// Three inputs wait for a height: the proposal of its round 0, the value of that proposal, and
/// another seat's prevote. The height starts with a signer that refuses. The value completes
/// the proposal and asks for this node's prevote, which gets no signature. The start of the
/// height ends without an error, nothing is published for that prevote, and the input after it
/// is handled: the other seat's prevote is held by the vote keeper.
/// Caught mutant: answer `Resume::Continue` with an error in `try_sign_vote` and the start of
/// the height returns that error, with the other seat's prevote not held.
#[test]
fn an_input_goes_on_after_a_signature_that_is_not_given() {
    const HH: u64 = 42; // round 0 of 42 belongs to another seat
    let mut n = Node::at(HH - 1);
    n.start_height(HH - 1);
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    let other = n.other_member(p0);

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    n.feed(Input::Vote(prevote_for(HH, 0, b"V", other)));
    assert_eq!(n.queued(), 3, "the proposal, its value and the vote wait for their height");
    n.h.clear();
    n.h.refuse_signing = true;

    let set = n.set.clone();
    let started = n.try_feed(Input::StartHeight(HkHeight::new(HH), set, false));
    assert!(started.is_ok(), "the height starts without an error: {started:?}");
    assert_eq!(n.queued(), 0, "the three inputs were taken");
    assert_eq!(n.h.details("SignRefused"), vec![format!("vote Prevote h={HH} r=0")], "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "nothing is published for the vote that got no signature");
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "and no vote of this node is held");
    assert_eq!(
        held(&n, 0, VoteType::Prevote, other).len(),
        1,
        "the input after it is handled, and the other seat's prevote is held: {:?}",
        n.h.kinds()
    );
}

/// This node is the proposer of the round and its signer refuses the proposal. The input that
/// brought the value ends without an error. No proposal is recorded, written to the WAL or
/// published, no vote is asked for it, and the node stays in the propose step. The propose
/// timeout of the round, which was cancelled when the node's own value arrived
/// (`apply_driver_input`), is scheduled again right after the request that got no signature.
/// The round goes on from there: when that timeout ends (the test feeds it, as the engine's
/// timer does), the node prevotes nil, and the prevote is signed and published.
/// Caught mutant: answer `Resume::Continue` with an error in `try_sign_proposal` and the first
/// input returns that error; leave the schedule out of the `Propose` arm (`handle/driver.rs`)
/// and no propose timeout follows the request.
#[test]
fn a_proposal_that_gets_no_signature_ends_only_its_own_output() {
    let mut n = Node::at(OWN);
    n.start_height(OWN);
    let me = n.addrs[0];
    assert_eq!(n.proposer(OWN, 0), me, "round 0 of this height is this node's own");
    n.h.clear();
    n.h.refuse_signing = true;

    let proposed = n.try_feed(own_value(b"V"));
    assert!(proposed.is_ok(), "the input ends without an error: {proposed:?}");
    assert_eq!(
        n.h.details("SignRefused"),
        vec![format!("proposal h={OWN} r=0")],
        "the proposal was asked for and nothing after it: {:?}",
        n.h.kinds()
    );
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "no proposal is published");
    assert_eq!(entry_kinds(&n.h.wal), vec!["value"], "and none is written to the WAL");
    assert!(n.st.own_values_handed.is_empty(), "a proposal that is not signed is not recorded");
    assert!(n.st.driver.step_is_propose(), "the node is in the propose step: {}", driver_state(&n));

    // The propose timeout of the round was cancelled when the value arrived, and it is
    // scheduled again after the request that got no signature.
    let cancelled_at = n
        .h
        .log
        .iter()
        .position(|r| r.kind == "CancelTimeout" && r.detail == "ProposeTimeout(0)")
        .expect("the propose timeout is cancelled when the node's own value arrives");
    let refused_at = n.h.log.iter().position(|r| r.kind == "SignRefused").expect("the proposal was asked for");
    let scheduled_at = n
        .h
        .log
        .iter()
        .rposition(|r| r.kind == "ScheduleTimeout" && r.detail == "ProposeTimeout(0)")
        .expect("the propose timeout of the round is scheduled again");
    assert!(
        cancelled_at < refused_at && refused_at < scheduled_at,
        "cancelled, then the request, then scheduled again: {:?}",
        n.h.log
    );

    // The round goes on: the propose timeout asks for the node's prevote.
    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(0))));
    let asked = n.h.details("SignVote");
    assert_eq!(asked.len(), 1, "{:?}", n.h.kinds());
    assert!(
        asked[0].starts_with("Prevote") && asked[0].contains(" r=0 ") && asked[0].contains("Nil"),
        "a prevote for nil in round 0: {}",
        asked[0]
    );
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(published[0].starts_with("vote Prevote"), "{}", published[0]);
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "the node's prevote is held");
}

/// One input whose outputs are this node's prevote, its precommit and the precommit timeout.
/// When the value completes the proposal of the round, the node already holds the other seats'
/// prevotes for V (a polka) and their three precommits (a precommit quorum of any value: one
/// for V, two for nil). The signer refuses the prevote and signs the rest. The prevote ends
/// there and the input goes on: the precommit for V is asked, signed, held and published, and
/// the precommit timeout is scheduled. The input ends without an error.
/// Caught mutant: return the error of a signature that is not given from the `Vote` arm
/// (`handle/driver.rs`) and the input returns it, with no precommit asked and no timeout
/// scheduled.
#[test]
fn the_outputs_after_a_vote_that_gets_no_signature_are_handled() {
    const HH: u64 = 42; // round 0 of 42 belongs to another seat
    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    let precommit_timeouts =
        |n: &Node| n.h.details("ScheduleTimeout").iter().filter(|d| d.as_str() == "PrecommitTimeout(0)").count();

    // Before the proposal: a polka for V, and the precommits of the three other seats.
    for a in &others {
        n.feed(Input::Vote(prevote_for(HH, 0, b"V", *a)));
    }
    n.feed(Input::Vote(precommit_for(HH, 0, b"V", others[0])));
    n.feed(Input::Vote(vote(HH, 0, VoteType::Precommit, others[1], HONEST)));
    n.feed(Input::Vote(vote(HH, 0, VoteType::Precommit, others[2], HONEST)));
    assert_eq!(n.h.count("SignVote"), 0, "no vote of this node before the proposal: {:?}", n.h.details("SignVote"));
    assert!(n.st.driver.step_is_propose(), "{}", driver_state(&n));
    n.h.clear();
    n.h.refuse_prevotes = true;

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    assert_eq!(n.h.count("SignRefused") + n.h.count("SignVote"), 0, "no vote before the value is held");
    let completed = n.try_feed(proposed_value(HH, Round::new(0), p0, b"V"));
    assert!(completed.is_ok(), "the input ends without an error: {completed:?}");

    assert_eq!(n.h.details("SignRefused"), vec![format!("vote Prevote h={HH} r=0")], "the prevote got no signature");
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "the precommit is asked: {:?}", n.h.kinds());
    assert!(signed[0].starts_with("Precommit") && signed[0].contains("Val("), "a precommit for V: {}", signed[0]);
    let effects = n.h.kinds();
    let refused_at = effects.iter().position(|k| *k == "SignRefused").expect("the prevote was asked");
    let signed_at = effects.iter().position(|k| *k == "SignVote").expect("the precommit was asked");
    assert!(refused_at < signed_at, "the precommit is asked after the prevote: {effects:?}");

    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "the precommit alone is published: {published:?}");
    assert!(published[0].starts_with("vote Precommit"), "{}", published[0]);
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "no prevote of this node is held");
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "its precommit is held");
    assert!(
        precommit_timeouts(&n) >= 1,
        "the precommit timeout is scheduled: {:?}",
        n.h.details("ScheduleTimeout")
    );
    assert_eq!(n.h.count("Decide"), 0, "two precommits for V of four seats decide nothing");
}

/// This node is the proposer of round 1 and holds a valid value from round 0, so it enters the
/// round with its re-proposal and without a propose timeout. Its signer refuses the proposal.
/// The input that brought the node into the round ends without an error, nothing is published
/// for the proposal, and the propose timeout of round 1 is scheduled after the request. When
/// that timeout ends, the node prevotes nil, and the prevote is signed and published.
/// Caught mutant: leave the schedule out of the `Propose` arm (`handle/driver.rs`) and no propose
/// timeout of round 1 is in the effects.
#[test]
fn a_re_proposal_that_gets_no_signature_schedules_the_propose_timeout_of_its_round() {
    const HH: u64 = 44; // round 0 of 44 belongs to another seat, round 1 to this node
    let mut n = Node::at(HH);
    n.start_height(HH);
    let me = n.addrs[0];
    let p0 = n.proposer(HH, 0);
    assert_ne!(p0, me);
    assert_eq!(n.proposer(HH, 1), me, "round 1 of this height is this node's");
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(0), p0, b"V")));
    n.feed(proposed_value(HH, Round::new(0), p0, b"V"));
    for a in &others {
        n.feed(Input::Vote(prevote_for(HH, 0, b"V", *a)));
    }
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "precommitted V in round 0: V is its valid value");

    n.h.clear();
    n.h.refuse_signing = true;
    let entered = n.try_feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert!(entered.is_ok(), "the input ends without an error: {entered:?}");
    assert_eq!(n.st.round(), Round::new(1));
    assert_eq!(n.h.count("GetValue"), 0, "the node holds a valid value: the host is not asked for one");
    assert_eq!(n.h.details("SignRefused"), vec![format!("proposal h={HH} r=1")], "{:?}", n.h.kinds());
    let refused_at = n.h.log.iter().position(|r| r.kind == "SignRefused").expect("the proposal was asked for");
    assert!(
        effect_index(&n, refused_at, "ScheduleTimeout", "ProposeTimeout(1)").is_some(),
        "the propose timeout of round 1 is scheduled after the request: {:?}",
        n.h.log
    );
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "no proposal is published");
    assert!(n.st.driver.step_is_propose(), "the node is in the propose step: {}", driver_state(&n));

    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(1))));
    let voted = n.h.details("SignVote");
    assert_eq!(voted.len(), 1, "{:?}", n.h.kinds());
    assert!(
        voted[0].starts_with(&format!("Prevote h={HH} r=1 ")) && voted[0].contains("Nil"),
        "a prevote for nil in round 1: {}",
        voted[0]
    );
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(published[0].starts_with("vote Prevote"), "{}", published[0]);
}

// ---------------------------------------------------------------------------------------------
// A vote that got no signature is kept, one prevote and one precommit of the current round at
// most, and its signature is asked for again at every rebroadcast timeout of the round: the
// prevote first, then the precommit, each with its own request. The next timeout is scheduled
// before anything is asked. A kept vote is released once it was signed and published, when its
// round or height is over, and when its height is decided; a kept prevote that was never signed
// is released as well once the precommit of its round is signed, because a signer gives the
// votes of a round in their order. Nothing is written to the WAL for a kept vote. A node that
// is abstaining asks for nothing.
// ---------------------------------------------------------------------------------------------

/// The height of the tests below: its rounds 0, 1 and 2 belong to other seats.
const KEPT: u64 = 42;

/// A node in round 0 of height `KEPT` whose signer gave no signature for the prevote for V that
/// the proposal of the round asked for. The signer still refuses. The effect log holds the
/// effects of the input that completed the proposal.
fn node_with_a_kept_prevote() -> Node {
    let mut n = Node::at(KEPT);
    n.start_height(KEPT);
    let p0 = n.proposer(KEPT, 0);
    assert_ne!(p0, n.addrs[0], "round 0 of this height belongs to another seat");
    n.h.refuse_signing = true;
    n.feed(Input::Proposal(honest_proposal(KEPT, Round::new(0), p0, b"V")));
    n.h.clear();
    n.feed(proposed_value(KEPT, Round::new(0), p0, b"V"));
    n
}

/// The rebroadcast timeout of `round` ends.
fn rebroadcast_timeout(round: u32) -> Input<HkContext> {
    Input::TimeoutElapsed(Timeout::rebroadcast(Round::new(round)))
}

/// The index of the first effect of this kind and detail at or after index `from`.
fn effect_index(n: &Node, from: usize, kind: &str, detail: &str) -> Option<usize> {
    n.h.log
        .iter()
        .enumerate()
        .skip(from)
        .find(|(_, r)| r.kind == kind && r.detail == detail)
        .map(|(i, _)| i)
}

/// How many signatures the node asked its signer for, given or not.
fn signatures_asked(n: &Node) -> usize {
    n.h.count("SignVote") + n.h.count("SignProposal") + n.h.count("SignRefused")
}

/// Feed one input through the real entry point as `Node::try_feed` does, with `answer` in the
/// place of the recorder: it is given the harness and each effect, and what it returns resumes
/// the input.
fn try_feed_through(
    n: &mut Node,
    input: Input<HkContext>,
    mut answer: impl FnMut(&mut Harness, Effect<HkContext>) -> Result<Resume<HkContext>, String>,
) -> Result<(), Error<HkContext>> {
    malachitebft_core_consensus::process!(
        input: input,
        state: &mut n.st,
        metrics: &n.m,
        with: effect => answer(&mut n.h, effect)
    )
}

/// The recorder, with a signature check that gives no answer: the step that applies a vote
/// (`on_vote`) then ends with an error.
fn without_an_answer_to_verification(
    h: &mut Harness,
    effect: Effect<HkContext>,
) -> Result<Resume<HkContext>, String> {
    if matches!(effect, Effect::VerifySignature(..)) {
        rec(&mut h.log, "VerifyUnanswered", String::new());
        return Err("the verification gives no answer".to_string());
    }
    on_effect(h, effect)
}

/// The signer refuses the prevote that the proposal of the round asks for. The input ends
/// without an error, nothing is published or written to the WAL for the vote, the vote is kept
/// as it was handed to the signer, and the rebroadcast timeout of the round is scheduled after
/// the request. With the signer signing again, that timeout asks for the kept prevote: it is
/// signed, written to the WAL, published, held once by the vote keeper and remembered for the
/// rebroadcast, and it is not kept any more. The timeout after that asks for no signature.
/// Caught mutant: do not keep the vote in the `Vote` arm (`handle/driver.rs`) and the timeout
/// asks for nothing; leave the schedule out there and no rebroadcast timeout follows the
/// request; release the vote without publishing it (`handle/rebroadcast_timeout.rs`) and the
/// `PublishConsensusMsg` count is 0.
#[test]
fn a_vote_that_gets_no_signature_is_asked_for_again_at_the_rebroadcast_timeout() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let v_id = HkValue::new(Bytes::copy_from_slice(b"V")).id();

    let request = format!("vote Prevote h={KEPT} r=0");
    assert_eq!(n.h.details("SignRefused"), vec![request.clone()], "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "nothing is published for it");
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "and no vote of this node is held");
    let refused_at = effect_index(&n, 0, "SignRefused", &request).expect("the prevote was asked for");
    assert!(
        effect_index(&n, refused_at, "ScheduleTimeout", "RebroadcastTimeout(0)").is_some(),
        "the rebroadcast timeout of the round is scheduled after the request: {:?}",
        n.h.log
    );
    assert_eq!(
        n.st.unsigned_prevote,
        Some(HkVote::new_prevote(HkHeight::new(KEPT), Round::new(0), NilOrVal::Val(v_id), me)),
        "the prevote is kept as it was handed to the signer"
    );
    assert!(n.st.unsigned_precommit.is_none());
    assert_eq!(entry_kinds(&n.h.wal), vec!["proposal", "value"], "nothing is written to the WAL for a kept vote");

    // The signer signs again: the rebroadcast timeout asks for the kept vote.
    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(0));
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "{:?}", n.h.kinds());
    assert!(
        signed[0].starts_with(&format!("Prevote h={KEPT} r=0 ")) && signed[0].contains("Val("),
        "the prevote for V: {}",
        signed[0]
    );
    assert_eq!(n.h.details("WalAppend"), vec![format!("h={KEPT} vote")], "the signed vote is written to the WAL");
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(
        published[0].starts_with("vote Prevote") && published[0].ends_with(&format!("addr={me}")),
        "{}",
        published[0]
    );
    let effects = n.h.kinds();
    let at = |kind: &str| effects.iter().position(|k| *k == kind).unwrap_or_else(|| panic!("no {kind}: {effects:?}"));
    assert!(
        at("SignVote") < at("WalAppend") && at("WalAppend") < at("PublishConsensusMsg"),
        "signed, written, published: {effects:?}"
    );
    let mine = held(&n, 0, VoteType::Prevote, me);
    assert_eq!(mine.len(), 1, "this node's prevote is held once");
    assert_eq!(mine[0].message.value, NilOrVal::Val(v_id));
    assert!(n.st.unsigned_prevote.is_none(), "a vote that was signed and published is not kept any more");
    assert!(n.st.last_signed_prevote.is_some(), "it is remembered for the rebroadcast");

    // The timeout after that publishes the signed vote again and asks for no signature.
    n.h.clear();
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("RepublishVote"), 1, "{:?}", n.h.kinds());
}

/// Both votes of the round are kept: the prevote, and the precommit that the other seats'
/// polka asked for. At a rebroadcast timeout the prevote is asked for first. A signer that
/// gives no signature for the prevote and signs precommits: the precommit is asked for all the
/// same, at that same timeout, and it is signed, published and held, and the next timeout is
/// scheduled. With the precommit of the round signed, the prevote, which was never signed, is
/// let go: a signer that follows a sign record gives no signature for it any more. The next
/// timeout, with a signer that would sign anything, asks for no signature and publishes the
/// precommit again.
/// Caught mutant: ask for the precommit first (`handle/rebroadcast_timeout.rs`) and the order
/// assertion fails; end the asking at the first request that gets no signature and no
/// precommit is signed at the first timeout; keep the prevote when the kept precommit is
/// signed and the next timeout asks for it.
#[test]
fn the_unsigned_prevote_is_asked_for_before_the_precommit_and_each_has_its_own_request() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    for a in &others {
        n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", *a)));
    }
    assert_eq!(
        n.h.details("SignRefused"),
        vec![format!("vote Prevote h={KEPT} r=0"), format!("vote Precommit h={KEPT} r=0")],
        "the polka asked for the precommit, which got no signature either"
    );
    assert!(n.st.unsigned_prevote.is_some() && n.st.unsigned_precommit.is_some(), "both votes are kept");

    // A signer that gives no signature for prevotes and signs precommits.
    n.h.clear();
    n.h.refuse_signing = false;
    n.h.refuse_prevotes = true;
    n.feed(rebroadcast_timeout(0));
    assert_eq!(n.h.details("SignRefused"), vec![format!("vote Prevote h={KEPT} r=0")], "the prevote is asked for");
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "the precommit is asked for at the same timeout: {:?}", n.h.kinds());
    assert!(
        signed[0].starts_with(&format!("Precommit h={KEPT} r=0 ")) && signed[0].contains("Val("),
        "the precommit for V: {}",
        signed[0]
    );
    let effects = n.h.kinds();
    let scheduled_at =
        effect_index(&n, 0, "ScheduleTimeout", "RebroadcastTimeout(0)").expect("the next timeout is scheduled");
    let refused_at = effects.iter().position(|k| *k == "SignRefused").expect("the prevote was asked for");
    let signed_at = effects.iter().position(|k| *k == "SignVote").expect("the precommit was asked for");
    assert!(scheduled_at < refused_at, "the next timeout is scheduled before the first request: {effects:?}");
    assert!(refused_at < signed_at, "the prevote is asked for before the precommit: {effects:?}");
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "the precommit alone is published: {published:?}");
    assert!(published[0].starts_with("vote Precommit"), "{}", published[0]);
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "this node's precommit is held");
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "no prevote of this node is held");
    assert!(
        n.st.unsigned_prevote.is_none(),
        "the prevote is let go: the precommit of its round is signed"
    );
    assert!(n.st.unsigned_precommit.is_none(), "the precommit was signed and published");

    // A signer that would sign anything: the next timeout asks for no signature.
    n.h.clear();
    n.h.refuse_prevotes = false;
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "the prevote is not asked for again: {:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("RepublishVote"), 1, "the signed precommit is published again: {:?}", n.h.kinds());
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "no prevote of this node is held");
    assert!(!n.st.has_unsigned_vote(), "no vote is kept any more");
}

/// The prevote of the round is kept, and the signer still gives no signature for prevotes. The
/// other seats' prevotes are a polka for V, so the precommit for V is derived between two
/// rebroadcast timeouts and signed. The kept prevote is not asked for at that point, and with
/// the precommit of its round signed it is let go. The next timeout, with a signer that would
/// sign anything, asks for no signature and publishes the precommit again; no prevote of this
/// node exists for the round.
/// Caught mutant: leave the prevote kept when a precommit is signed where it is derived
/// (`handle/driver.rs`, the `Vote` arm) and the assertions after the polka fail.
#[test]
fn a_kept_prevote_is_let_go_once_the_precommit_of_its_round_is_signed() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    assert!(n.st.unsigned_prevote.is_some(), "the prevote of round 0 is kept");

    // A signer that gives no signature for prevotes and signs precommits.
    n.h.clear();
    n.h.refuse_signing = false;
    n.h.refuse_prevotes = true;
    for a in &others {
        n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", *a)));
    }
    assert_eq!(
        n.h.count("SignRefused"),
        0,
        "the kept prevote is not asked for between two timeouts: {:?}",
        n.h.details("SignRefused")
    );
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "the polka asks for the precommit: {:?}", n.h.kinds());
    assert!(
        signed[0].starts_with(&format!("Precommit h={KEPT} r=0 ")) && signed[0].contains("Val("),
        "the precommit for V: {}",
        signed[0]
    );
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "this node's precommit is held");
    assert!(
        n.st.unsigned_prevote.is_none(),
        "the prevote is let go once the precommit of its round is signed"
    );
    assert!(!n.st.has_unsigned_vote(), "no vote is kept");

    // A signer that would sign anything: the timeout asks for no signature.
    n.h.clear();
    n.h.refuse_prevotes = false;
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "the prevote is not asked for again: {:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("RepublishVote"), 1, "the signed precommit is published again: {:?}", n.h.kinds());
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "no prevote of this node is held");
}

/// The kept prevote is signed at a rebroadcast timeout and completes the polka, so the
/// precommit follows inside that timeout and is signed. The step that applies the precommit
/// then ends with an error (its signature check gets no answer), and the timeout returns that
/// error before the prevote is published. The prevote, which was signed and is held by the vote
/// keeper, stays kept although the precommit of its round is signed: the next timeout asks for
/// it again, publishes it and releases it.
/// Caught mutant: let a kept prevote go that the vote keeper already holds
/// (`State::release_unsigned_prevote_behind`) and the prevote is not kept after the first
/// timeout and never published.
#[test]
fn a_kept_prevote_that_was_signed_stays_kept_until_it_is_published_whatever_follows_it() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", others[0])));
    n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", others[1])));
    assert!(n.st.unsigned_prevote.is_some(), "the prevote of round 0 is kept");

    // The signer signs. The check of the precommit's signature gives no answer.
    n.h.clear();
    n.h.refuse_signing = false;
    let ended = try_feed_through(&mut n, rebroadcast_timeout(0), |h, effect| {
        let of_a_precommit = match &effect {
            Effect::VerifySignature(msg, ..) => {
                matches!(&msg.message, ConsensusMsg::Vote(v) if v.typ == VoteType::Precommit)
            }
            _ => false,
        };
        if of_a_precommit {
            rec(&mut h.log, "VerifyUnanswered", String::new());
            return Err("the verification gives no answer".to_string());
        }
        on_effect(h, effect)
    });
    assert!(ended.is_err(), "the error of the step that applies the precommit is returned");
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 2, "the prevote, and the precommit that follows from it: {signed:?}");
    assert!(signed[0].starts_with(&format!("Prevote h={KEPT} r=0 ")), "{}", signed[0]);
    assert!(signed[1].starts_with(&format!("Precommit h={KEPT} r=0 ")), "{}", signed[1]);
    assert_eq!(n.h.count("VerifyUnanswered"), 1, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "the prevote was not published yet");
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "the signed prevote is held by the vote keeper");
    assert!(
        n.st.unsigned_prevote.is_some(),
        "a prevote that was signed and is not published yet stays kept"
    );

    // The timeout that was scheduled asks for the prevote again and publishes it.
    n.h.clear();
    n.feed(rebroadcast_timeout(0));
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "{:?}", n.h.kinds());
    assert!(signed[0].starts_with(&format!("Prevote h={KEPT} r=0 ")), "{}", signed[0]);
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(
        published[0].starts_with("vote Prevote") && published[0].ends_with(&format!("addr={me}")),
        "{}",
        published[0]
    );
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "this node's prevote is held once");
    assert!(n.st.unsigned_prevote.is_none(), "signed and published: not kept any more");
}

/// A kept prevote is let go only for a precommit of its own height and round. A node that
/// signed its precommit of round 0 keeps its prevote of round 1: a precommit of round 0, a
/// precommit of another height and a prevote let nothing go, and the prevote of round 1 is
/// asked for at the timeout of round 1 and signed.
/// Caught mutant: compare the height alone, or the round alone
/// (`State::release_unsigned_prevote_behind`), and one of the three answers is `true`.
#[test]
fn a_kept_prevote_stays_while_no_precommit_of_its_round_is_signed() {
    let mut n = Node::at(KEPT);
    n.start_height(KEPT);
    let me = n.addrs[0];
    let p0 = n.proposer(KEPT, 0);
    assert_ne!(p0, me, "round 0 of this height belongs to another seat");
    assert_ne!(n.proposer(KEPT, 1), me, "and so does round 1");
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    // Round 0: the node prevotes and precommits V, both signed.
    n.feed(Input::Proposal(honest_proposal(KEPT, Round::new(0), p0, b"V")));
    n.feed(proposed_value(KEPT, Round::new(0), p0, b"V"));
    for a in &others {
        n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", *a)));
    }
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "precommitted V in round 0");

    // Round 1: the propose timeout asks for the prevote, and the signer gives none.
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1");
    n.h.clear();
    n.h.refuse_signing = true;
    n.feed(Input::TimeoutElapsed(Timeout::propose(Round::new(1))));
    assert_eq!(n.h.details("SignRefused"), vec![format!("vote Prevote h={KEPT} r=1")], "{:?}", n.h.kinds());
    let kept = n.st.unsigned_prevote.clone().expect("the prevote of round 1 is kept");

    // A precommit of round 0 is no precommit of the kept prevote's round.
    let of_round_0 = HkVote::new_precommit(HkHeight::new(KEPT), Round::new(0), NilOrVal::Nil, me);
    assert!(!n.st.release_unsigned_prevote_behind(&of_round_0), "another round");
    let of_another_height = HkVote::new_precommit(HkHeight::new(KEPT + 1), Round::new(1), NilOrVal::Nil, me);
    assert!(!n.st.release_unsigned_prevote_behind(&of_another_height), "another height");
    let a_prevote = HkVote::new_prevote(HkHeight::new(KEPT), Round::new(1), NilOrVal::Nil, me);
    assert!(!n.st.release_unsigned_prevote_behind(&a_prevote), "a prevote lets no prevote go");
    assert_eq!(n.st.unsigned_prevote, Some(kept), "the prevote of round 1 is still kept");

    // The timeout of round 1 asks for it, and a signer that signs gives the signature.
    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(1));
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "{:?}", n.h.kinds());
    assert!(signed[0].starts_with(&format!("Prevote h={KEPT} r=1 ")), "{}", signed[0]);
    assert!(n.st.unsigned_prevote.is_none(), "signed and published: not kept any more");
}

/// The next rebroadcast timeout is scheduled before a kept vote is asked for. The kept prevote
/// is signed at a timeout, and the step that applies the signed vote ends with an error (its
/// signature check gets no answer): the timeout returns that error, the schedule of the next
/// timeout is among its effects, ahead of the request, and the vote, which was not published,
/// is still kept. The next timeout asks for it again, and it is applied, published and
/// released.
/// Caught mutant: schedule the next timeout after the requests (`handle/rebroadcast_timeout.rs`)
/// and no `ScheduleTimeout` is among the effects of the timeout that ends with the error;
/// release the kept vote before it is published and the second timeout asks for nothing.
#[test]
fn the_next_rebroadcast_timeout_is_scheduled_before_a_kept_vote_is_asked_for() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    n.h.clear();
    n.h.refuse_signing = false;

    let ended = try_feed_through(&mut n, rebroadcast_timeout(0), without_an_answer_to_verification);
    assert!(ended.is_err(), "the error of the step that applies the vote is returned");
    let effects = n.h.kinds();
    let scheduled_at =
        effect_index(&n, 0, "ScheduleTimeout", "RebroadcastTimeout(0)").expect("the next timeout is scheduled");
    let signed_at = effects.iter().position(|k| *k == "SignVote").expect("the kept vote was asked for");
    assert!(scheduled_at < signed_at, "scheduled before the request: {effects:?}");
    assert_eq!(n.h.count("VerifyUnanswered"), 1, "{effects:?}");
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "the vote was not published");
    assert!(held(&n, 0, VoteType::Prevote, me).is_empty(), "nor applied");
    assert!(n.st.unsigned_prevote.is_some(), "a vote that was not published is still kept");

    // The timeout that was scheduled asks again.
    n.h.clear();
    n.feed(rebroadcast_timeout(0));
    assert_eq!(n.h.count("SignVote"), 1, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 1, "{:?}", n.h.kinds());
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "this node's prevote is held");
    assert!(n.st.unsigned_prevote.is_none(), "signed and published: not kept any more");
}

/// A round that starts keeps no vote of the round before it. Both votes of round 0 are kept
/// when the node leaves the round. In round 1, with the signer signing again, the rebroadcast
/// timeout asks for no signature, and neither does a timeout of the round that was left.
/// Caught mutant: do not clear the kept votes in the `NewRound` arm (`handle/driver.rs`) and
/// the assertion after the round change fails.
#[test]
fn an_unsigned_vote_of_a_round_that_was_left_is_not_asked_for_again() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    for a in &others {
        n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", *a)));
    }
    assert!(n.st.unsigned_prevote.is_some() && n.st.unsigned_precommit.is_some(), "both votes of round 0 are kept");

    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1");
    assert_ne!(n.proposer(KEPT, 1), me, "round 1 of this height belongs to another seat");
    assert!(!n.st.has_unsigned_vote(), "a round that starts keeps no vote of the round before it");

    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(1));
    assert_eq!(signatures_asked(&n), 0, "the timeout of round 1 asks for no signature: {:?}", n.h.kinds());
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "nor does a timeout of the round that was left: {:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
}

/// The kept prevote is the one vote missing for a polka: two other seats have prevoted V. At
/// the rebroadcast timeout the prevote is signed and applied, the polka is complete, and the
/// precommit for V follows inside that same timeout: asked for once, signed and published.
/// Both votes are held once, none is kept, and the timeout after that asks for no signature.
#[test]
fn a_kept_prevote_signed_at_a_rebroadcast_timeout_completes_the_polka_and_the_precommit_follows_once() {
    let mut n = node_with_a_kept_prevote();
    let me = n.addrs[0];
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", others[0])));
    n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", others[1])));
    assert_eq!(n.h.count("SignRefused"), 1, "two prevotes of four are no polka: {:?}", n.h.details("SignRefused"));
    assert!(n.st.driver.step_is_prevote(), "{}", driver_state(&n));

    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(0));
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 2, "the prevote, and the precommit that follows from it: {signed:?}");
    assert!(signed[0].starts_with(&format!("Prevote h={KEPT} r=0 ")), "{}", signed[0]);
    assert!(
        signed[1].starts_with(&format!("Precommit h={KEPT} r=0 ")) && signed[1].contains("Val("),
        "the precommit for V: {}",
        signed[1]
    );
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 2, "{published:?}");
    assert_eq!(published.iter().filter(|d| d.starts_with("vote Prevote")).count(), 1, "{published:?}");
    assert_eq!(published.iter().filter(|d| d.starts_with("vote Precommit")).count(), 1, "{published:?}");
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "this node's prevote is held once");
    assert_eq!(held(&n, 0, VoteType::Precommit, me).len(), 1, "its precommit is held once");
    assert!(n.st.driver.step_is_precommit(), "{}", driver_state(&n));
    assert!(!n.st.has_unsigned_vote(), "no vote is kept");

    n.h.clear();
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("RepublishVote"), 2, "both signed votes are published again: {:?}", n.h.kinds());
}

/// The height is decided by the three other seats while both votes of this node are kept. A
/// rebroadcast timeout after the decision and before the next height asks for no signature,
/// although the signer signs again: a decided height owes no vote, and the kept votes are
/// released. The timeout still schedules the next one.
/// Caught mutant: ask for a kept vote in the commit step (`handle/rebroadcast_timeout.rs`) and
/// two signatures are asked for.
#[test]
fn a_rebroadcast_timeout_after_the_decision_asks_for_no_signature() {
    let mut n = node_with_a_kept_prevote();
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    for a in &others {
        n.feed(Input::Vote(prevote_for(KEPT, 0, b"V", *a)));
    }
    for a in &others {
        n.feed(Input::Vote(precommit_for(KEPT, 0, b"V", *a)));
    }
    assert_eq!(n.h.count("Decide"), 1, "the node decides with the three other seats: {:?}", n.h.kinds());
    assert!(n.st.driver.step_is_commit(), "{}", driver_state(&n));
    assert!(
        n.st.unsigned_prevote.is_some() && n.st.unsigned_precommit.is_some(),
        "both votes were kept when the height was decided"
    );

    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
    assert!(!n.st.has_unsigned_vote(), "a decided height owes no vote");
    assert!(
        effect_index(&n, 0, "ScheduleTimeout", "RebroadcastTimeout(0)").is_some(),
        "the next timeout is scheduled: {:?}",
        n.h.log
    );
}

/// Nothing is written to the WAL for a kept vote: the first run, whose signer refused the
/// prevote, wrote the proposal and its value. A new node with a signer that signs reads those
/// entries back, derives the prevote again, and signs and publishes it once.
#[test]
fn a_vote_kept_in_one_run_is_signed_when_the_log_is_read_back() {
    let first = node_with_a_kept_prevote();
    let me = first.addrs[0];
    let wal = first.h.wal.clone();
    assert_eq!(entry_kinds(&wal), vec!["proposal", "value"], "the first run wrote nothing for the vote it kept");
    drop(first);

    let n = replayed(KEPT, &wal);
    assert_eq!(n.addrs[0], me, "the same seat");
    let signed = n.h.details("SignVote");
    assert_eq!(signed.len(), 1, "{:?}", n.h.kinds());
    assert!(
        signed[0].starts_with(&format!("Prevote h={KEPT} r=0 ")) && signed[0].contains("Val("),
        "the prevote for V: {}",
        signed[0]
    );
    let published = n.h.details("PublishConsensusMsg");
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(published[0].starts_with("vote Prevote"), "{}", published[0]);
    assert_eq!(held(&n, 0, VoteType::Prevote, me).len(), 1, "this node's prevote is held once");
}

/// A node that is abstaining asks for no signature at a rebroadcast timeout: the prevote is
/// kept, then two of the four seats vouch for a height far above this node's, and the timeout,
/// with a signer that signs, asks for nothing. The vote stays kept and the timeouts go on.
/// Caught mutant: drop the abstain condition from the asking (`handle/rebroadcast_timeout.rs`)
/// and the prevote is signed.
#[test]
fn while_abstaining_a_rebroadcast_timeout_asks_for_no_signature() {
    let mut n = node_with_a_kept_prevote();
    let (a, b) = (n.addrs[1], n.addrs[2]);
    n.feed(Input::Vote(honest_vote(CLAIM, a)));
    n.feed(Input::Vote(honest_vote(CLAIM, b)));
    assert!(n.st.should_abstain(), "two of four seats vouch for a height {GAP} or more above this node's");

    n.h.clear();
    n.h.refuse_signing = false;
    n.feed(rebroadcast_timeout(0));
    assert_eq!(signatures_asked(&n), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
    assert!(n.st.unsigned_prevote.is_some(), "the vote stays kept");
    assert!(
        effect_index(&n, 0, "ScheduleTimeout", "RebroadcastTimeout(0)").is_some(),
        "the next timeout is scheduled: {:?}",
        n.h.log
    );
}

// ---------------------------------------------------------------------------------------------
// A log that is read back with an entry missing, under a signer that follows the seat's sign
// record (`hk_consensus::SignRecord`, read from its file as a new process reads it). The record
// decides for every request: what the new node asks for is the message the record holds at
// that place, or it is not signed.
// ---------------------------------------------------------------------------------------------

/// The recorder with a signer that asks `record` first, as the node's signing provider does
/// (`hk-consensus` `provider.rs`, `sign_once`): the place of a vote is its round and step, a
/// precommit for a value is a lock, and the message is named by the fields its sign-bytes are
/// built from. A request the record allows is recorded as `SignNew` (a new place) or
/// `SignAgain` (the message the record holds at that place) and then signed by the recorder; a
/// request it does not allow is recorded as `SignRefused` with the record's reason and gets no
/// signature.
fn sign_as_the_record_allows(
    h: &mut Harness,
    record: &hk_consensus::SignRecord,
    effect: Effect<HkContext>,
) -> Result<Resume<HkContext>, String> {
    use hk_consensus::sign_record::{item_digest, Allowed, Step};

    let request = match &effect {
        Effect::SignVote(vote, _) => {
            let (step, lock) = match vote.typ {
                VoteType::Prevote => (Step::Prevote, false),
                VoteType::Precommit => (Step::Precommit, matches!(vote.value, NilOrVal::Val(_))),
            };
            let bytes = vote.to_sign_bytes();
            Some((
                vote.height.as_u64(),
                vote.round.as_i64(),
                step,
                lock,
                item_digest(1, &[&bytes[..]]),
                format!("vote {:?} h={} r={}", vote.typ, vote.height, vote.round),
            ))
        }
        Effect::SignProposal(p, _) => Some((
            p.height.as_u64(),
            p.round.as_i64(),
            Step::Proposal,
            false,
            item_digest(
                0,
                &[
                    &p.height.as_u64().to_le_bytes()[..],
                    &p.round.as_i64().to_le_bytes()[..],
                    &p.pol_round.as_i64().to_le_bytes()[..],
                    &p.value.id().as_bytes()[..],
                    &(p.value.txs.len() as u64).to_le_bytes()[..],
                    &p.validator_address.as_bytes()[..],
                ],
            ),
            format!("proposal h={} r={}", p.height, p.round),
        )),
        _ => None,
    };

    if let Some((height, round, step, lock, digest, what)) = request {
        let Ok(round) = u32::try_from(round) else {
            rec(&mut h.log, "SignRefused", format!("{what}: it names no round"));
            return Err("a message that names no round is not signed".to_string());
        };
        match record.admit(height, round, step, lock, digest) {
            Ok(Allowed::New) => rec(&mut h.log, "SignNew", what),
            Ok(Allowed::Again) => rec(&mut h.log, "SignAgain", what),
            Err(refusal) => {
                rec(&mut h.log, "SignRefused", format!("{what}: {refusal:?}"));
                return Err(format!("the sign record does not allow it: {refusal}"));
            }
        }
    }

    on_effect(h, effect)
}

/// One run of a height under the seat's sign record: the node prevotes and precommits V in
/// round 0 (the precommit is a lock in the record), moves to round 1, and prevotes and
/// precommits nil there. Four places are in the record's file. A new process opens that file
/// and reads the log back with ONE entry in its middle missing: the value of the proposal. It
/// cannot derive the votes of round 0 again, so the lock the record holds is not rebuilt.
///
/// Every signature the new node asks for is then either the message the record holds at that
/// place (the two votes of round 1, signed again) or is not given (the votes of round 2, past
/// the end of the log, which would be new places): no new place is taken at the height. A
/// rebroadcast timeout asks for the two kept votes of round 2 again, and the record's answer
/// is the same.
/// Caught mutant: let `sign_as_the_record_allows` sign without asking the record and the `SignNew`
/// and `stands_at` assertions of the second run fail.
#[test]
fn a_log_read_back_with_an_entry_missing_takes_no_new_place_beside_a_recorded_lock() {
    let dir = std::env::temp_dir().join(format!("hk_r8_claims_sign_record_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch folder");
    let path = dir.join("sign_record.bin");
    let seat = hk_consensus::sign_record::seat_id(&[1u8; 32], b"seat");
    let open = || hk_consensus::SignRecord::open(path.clone(), seat).expect("the record opens");

    // The first run.
    let record = open();
    let mut n = Node::at(KEPT);
    n.start_height(KEPT);
    let me = n.addrs[0];
    let p0 = n.proposer(KEPT, 0);
    assert_ne!(p0, me, "round 0 of this height belongs to another seat");
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();
    let mut inputs = vec![
        Input::Proposal(honest_proposal(KEPT, Round::new(0), p0, b"V")),
        proposed_value(KEPT, Round::new(0), p0, b"V"),
    ];
    inputs.extend(others.iter().map(|a| Input::Vote(prevote_for(KEPT, 0, b"V", *a))));
    inputs.push(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    inputs.push(Input::TimeoutElapsed(Timeout::propose(Round::new(1))));
    inputs.push(Input::TimeoutElapsed(Timeout::prevote(Round::new(1))));
    for input in inputs {
        try_feed_through(&mut n, input, |h, effect| sign_as_the_record_allows(h, &record, effect))
            .unwrap_or_else(|e| panic!("the first run: {e}"));
    }
    let places = vec![
        format!("vote Prevote h={KEPT} r=0"),
        format!("vote Precommit h={KEPT} r=0"),
        format!("vote Prevote h={KEPT} r=1"),
        format!("vote Precommit h={KEPT} r=1"),
    ];
    assert_eq!(n.h.details("SignNew"), places, "the four votes of the first run, each a new place");
    assert_eq!(n.h.count("SignAgain") + n.h.count("SignRefused"), 0, "{:?}", n.h.kinds());
    assert!(driver_state(&n).contains("locked=Some("), "the first run locked on V: {}", driver_state(&n));
    assert_eq!(record.stands_at(), (KEPT, 4), "the record holds the four places");
    let wal = n.h.wal.clone();
    drop(n);
    drop(record);

    // A new process: the record is read from its file, and the log is read back without the
    // value entry (the second of its entries).
    let kinds = entry_kinds(&wal);
    assert_eq!(kinds[..2].to_vec(), vec!["proposal", "value"], "{kinds:?}");
    assert!(kinds.len() > 2, "the value entry is in the middle of the log: {kinds:?}");
    let mut with_a_hole = wal.clone();
    with_a_hole.remove(1);

    let record = open();
    assert_eq!(record.stands_at(), (KEPT, 4), "the record read from its file holds the places of the whole run");
    let mut n = Node::at(KEPT);
    n.start_height(KEPT);
    for input in replay_inputs(&with_a_hole) {
        try_feed_through(&mut n, input, |h, effect| sign_as_the_record_allows(h, &record, effect))
            .unwrap_or_else(|e| panic!("the log is read back without error: {e}"));
    }
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1, where the log ends");
    assert!(
        driver_state(&n).contains("locked=None"),
        "without the value the lock of round 0 is not rebuilt: {}",
        driver_state(&n)
    );
    assert_eq!(
        n.h.details("SignAgain"),
        places[2..].to_vec(),
        "the votes of round 1 are the messages the record holds at their places"
    );
    assert_eq!(n.h.count("SignNew"), 0, "no new place while the log is read back: {:?}", n.h.details("SignNew"));
    assert_eq!(n.h.count("SignRefused"), 0, "{:?}", n.h.details("SignRefused"));
    assert_eq!(record.stands_at(), (KEPT, 4));

    // Past the end of the log: round 2 would take new places.
    n.h.clear();
    for timeout in [
        Timeout::precommit(Round::new(1)),
        Timeout::propose(Round::new(2)),
        Timeout::prevote(Round::new(2)),
    ] {
        try_feed_through(&mut n, Input::TimeoutElapsed(timeout), |h, effect| {
            sign_as_the_record_allows(h, &record, effect)
        })
        .unwrap_or_else(|e| panic!("round 2: {e}"));
    }
    assert_eq!(n.st.round(), Round::new(2), "the node is in round 2");
    let not_given = vec![
        format!("vote Prevote h={KEPT} r=2: LockNotRebuilt"),
        format!("vote Precommit h={KEPT} r=2: LockNotRebuilt"),
    ];
    assert_eq!(n.h.details("SignRefused"), not_given, "the votes of round 2 get no signature");
    assert_eq!(n.h.count("SignNew") + n.h.count("SignAgain"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "nothing is published for them");

    // A rebroadcast timeout asks for the two votes again: the record's answer is the same.
    n.h.clear();
    try_feed_through(&mut n, rebroadcast_timeout(2), |h, effect| sign_as_the_record_allows(h, &record, effect))
        .unwrap_or_else(|e| panic!("the rebroadcast timeout: {e}"));
    assert_eq!(n.h.details("SignRefused"), not_given, "both kept votes are asked for again and get no signature");
    assert_eq!(n.h.count("SignNew") + n.h.count("SignAgain"), 0, "{:?}", n.h.kinds());
    assert_eq!(n.h.count("PublishConsensusMsg"), 0, "{:?}", n.h.kinds());
    assert_eq!(record.stands_at(), (KEPT, 4), "no new place was taken at the height");

    drop(n);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A seat under its sign record whose prevote of the round got no signature (one request that
/// its signer left without an answer) and whose precommit is derived and signed before the
/// next rebroadcast timeout. The record then holds the precommit's place, and the place of the
/// prevote lies below it: the record gives that place to no request. The node lets the prevote
/// go when the precommit is signed, so the rebroadcast timeout asks the record for nothing and
/// publishes the precommit again.
/// Caught mutant: keep the prevote when the precommit is signed (`handle/driver.rs`, the `Vote`
/// arm) and the timeout asks the record for it, which answers `BelowLastPlace`.
#[test]
fn under_the_sign_record_a_prevote_below_a_signed_precommit_is_not_asked_for_again() {
    use hk_consensus::sign_record::{item_digest, Refusal, Step};

    let dir = std::env::temp_dir().join(format!("hk_r8_claims_prevote_below_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch folder");
    let path = dir.join("sign_record.bin");
    let seat = hk_consensus::sign_record::seat_id(&[1u8; 32], b"seat");
    let record = hk_consensus::SignRecord::open(path, seat).expect("the record opens");

    let mut n = Node::at(KEPT);
    n.start_height(KEPT);
    let me = n.addrs[0];
    let p0 = n.proposer(KEPT, 0);
    assert_ne!(p0, me, "round 0 of this height belongs to another seat");
    let others: Vec<HkAddress> = n.addrs[1..].to_vec();

    // The proposal of round 0 asks for the prevote, and that one request gets no answer: the
    // record is not asked, and the vote is kept.
    n.feed(Input::Proposal(honest_proposal(KEPT, Round::new(0), p0, b"V")));
    try_feed_through(&mut n, proposed_value(KEPT, Round::new(0), p0, b"V"), |h, effect| {
        if matches!(effect, Effect::SignVote(..)) {
            rec(&mut h.log, "SignUnanswered", String::new());
            return Err("the signer gives no answer".to_string());
        }
        sign_as_the_record_allows(h, &record, effect)
    })
    .unwrap_or_else(|e| panic!("the value of the proposal: {e}"));
    assert_eq!(n.h.count("SignUnanswered"), 1, "{:?}", n.h.kinds());
    let kept = n.st.unsigned_prevote.clone().expect("the prevote of round 0 is kept");

    // The other seats' polka: the precommit is derived and takes a new place in the record.
    n.h.clear();
    for a in &others {
        try_feed_through(&mut n, Input::Vote(prevote_for(KEPT, 0, b"V", *a)), |h, effect| {
            sign_as_the_record_allows(h, &record, effect)
        })
        .unwrap_or_else(|e| panic!("a prevote of another seat: {e}"));
    }
    assert_eq!(n.h.details("SignNew"), vec![format!("vote Precommit h={KEPT} r=0")], "{:?}", n.h.kinds());
    assert_eq!(n.h.count("SignAgain") + n.h.count("SignRefused"), 0, "{:?}", n.h.kinds());
    assert_eq!(record.stands_at(), (KEPT, 1), "the record holds the precommit's place");
    assert!(n.st.unsigned_prevote.is_none(), "the prevote is let go when the precommit is signed");

    // The rebroadcast timeout asks the record for nothing.
    n.h.clear();
    try_feed_through(&mut n, rebroadcast_timeout(0), |h, effect| sign_as_the_record_allows(h, &record, effect))
        .unwrap_or_else(|e| panic!("the rebroadcast timeout: {e}"));
    assert_eq!(
        n.h.count("SignNew") + n.h.count("SignAgain") + n.h.count("SignRefused"),
        0,
        "no signature is asked for: {:?}",
        n.h.kinds()
    );
    assert_eq!(n.h.count("RepublishVote"), 1, "the signed precommit is published again: {:?}", n.h.kinds());
    assert_eq!(record.stands_at(), (KEPT, 1));

    // What the record answers for the prevote that was let go: its place lies below a place
    // that is taken.
    let bytes = kept.to_sign_bytes();
    assert_eq!(
        record.admit(KEPT, 0, Step::Prevote, false, item_digest(1, &[&bytes[..]])),
        Err(Refusal::BelowLastPlace),
        "the record gives no signature for a prevote below the precommit of its round"
    );

    drop(n);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A round certificate does not take the rebroadcast timeout from a node that keeps a vote
/// without a signature: that timeout is what asks the signer for the vote again. A node that
/// keeps no such vote has the timeout of the certificate's round cancelled, as before.
/// Caught mutant: cancel whatever the node keeps (`handle/liveness.rs`, `on_round_certificate`)
/// and the first node shows the cancel; never cancel and the second node shows none.
#[test]
fn a_round_certificate_leaves_the_rebroadcast_timeout_to_a_node_that_keeps_an_unsigned_vote() {
    let rebroadcast = format!("{}", Timeout::rebroadcast(Round::new(0)));
    let precommits_of = |n: &Node| {
        [
            vote(KEPT, 0, VoteType::Precommit, n.addrs[1], HONEST),
            vote(KEPT, 0, VoteType::Precommit, n.addrs[2], HONEST),
            vote(KEPT, 0, VoteType::Precommit, n.addrs[3], HONEST),
        ]
    };

    // A node that keeps its prevote of round 0 without a signature. The node ends with this
    // block: the harness runs one node at a time.
    {
        let mut n = node_with_a_kept_prevote();
        assert!(n.st.has_unsigned_vote(), "the prevote that got no signature is kept");
        let precommits = precommits_of(&n);
        n.h.clear();
        n.feed(round_cert(KEPT, 0, RoundCertificateType::Precommit, &precommits));
        assert_eq!(n.h.details("VerifyRoundCertificate"), vec!["ok".to_string()]);
        assert!(n.st.has_unsigned_vote(), "the certificate's nil precommits decide nothing: the vote is still kept");
        assert!(
            effect_index(&n, 0, "CancelTimeout", &rebroadcast).is_none(),
            "the rebroadcast timeout stays with a node that keeps an unsigned vote: {:?}",
            n.h.kinds()
        );
    }

    // The same certificate for a node of the same height that keeps no vote.
    let mut m = Node::at(KEPT);
    m.start_height(KEPT);
    assert!(!m.st.has_unsigned_vote());
    let precommits = precommits_of(&m);
    m.h.clear();
    m.feed(round_cert(KEPT, 0, RoundCertificateType::Precommit, &precommits));
    assert_eq!(m.h.details("VerifyRoundCertificate"), vec!["ok".to_string()]);
    assert!(
        effect_index(&m, 0, "CancelTimeout", &rebroadcast).is_some(),
        "without a kept vote the certificate cancels the rebroadcast timeout of its round: {:?}",
        m.h.kinds()
    );
}

// ---------------------------------------------------------------------------------------------
// A proposal is written to the log when the keeper of full proposals takes it, and only then:
// the log holds one entry for each proposal the proposal handler stored. A proposal the keeper
// already holds for the same height, round and value id is not written again, whatever its
// signature or its proof-of-lock round, and the handler does everything else for it as for the
// first delivery. A proposal for another value of the same round is an entry of its own, in
// the keeper and in the log.
// ---------------------------------------------------------------------------------------------

/// The effects the recorder holds, in order, each with its detail.
fn effects_with_details(n: &Node) -> Vec<(&'static str, String)> {
    n.h.log.iter().map(|r| (r.kind, r.detail.clone())).collect()
}

/// The proposals the node has asked its log to hold since it was built, in order.
fn proposals_written(n: &Node) -> Vec<SignedProposal<HkContext>> {
    n.h.wal
        .iter()
        .filter_map(|entry| match entry {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(p)) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// The same proposal under another valid signature of its proposer (another one-time leaf);
/// `k` picks which one.
fn proposal_signed_again(p: &SignedProposal<HkContext>, k: u64) -> SignedProposal<HkContext> {
    SignedMessage::new(p.message.clone(), signed_sig(u64::MAX - k))
}

/// The same proposal delivered twice while its value is not held. The first delivery is
/// verified, written to the log and handed to the host. The second is verified and handed to
/// the host, in that order and with the same details, and asks the log for nothing. A copy
/// under another signature of the proposer is handled as the second delivery is, and the log
/// holds the first copy.
#[test]
fn a_proposal_delivered_twice_is_written_to_the_log_once() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);
    assert_ne!(p, n.addrs[0], "round 0 of this height belongs to another seat");
    let signed = honest_proposal(H, Round::new(0), p, b"batch");

    n.feed(Input::Proposal(signed.clone()));
    assert_eq!(n.h.kinds(), vec!["VerifySignature", "WalAppend", "VerifiedProposal"]);
    assert_eq!(n.h.details("WalAppend"), vec![format!("h={H} proposal")]);
    let without_the_entry: Vec<(&'static str, String)> =
        effects_with_details(&n).into_iter().filter(|(kind, _)| *kind != "WalAppend").collect();

    // The second delivery: every effect of the first one but the entry for the log.
    n.h.clear();
    n.feed(Input::Proposal(signed.clone()));
    assert_eq!(
        effects_with_details(&n),
        without_the_entry,
        "the second delivery is verified and handed to the host as the first was, and writes nothing"
    );

    // The same proposal under another signature.
    n.h.clear();
    n.feed(Input::Proposal(proposal_signed_again(&signed, 1)));
    assert_eq!(
        n.h.kinds(),
        vec!["VerifySignature", "VerifiedProposal"],
        "a copy signed again is verified and handed over, and writes nothing"
    );

    let written = proposals_written(&n);
    assert_eq!(written.len(), 1, "the log holds the proposal once");
    assert_eq!(written[0].signature, signed.signature, "the copy that was stored");
    assert_eq!(n.h.count("SignVote"), 0, "no vote before the value is held");
}

/// The same proposal delivered again once its value is held and the node has prevoted it. The
/// delivery is verified and given to the driver as the first one was; a proposal in the
/// prevote step is no transition there, so nothing else is asked for: the host is not asked,
/// no vote follows, and the log is asked for nothing.
#[test]
fn a_proposal_delivered_again_after_its_value_asks_the_log_for_nothing() {
    let mut n = Node::at(H);
    n.start_height(H);
    let p = n.proposer(H, 0);
    let signed = honest_proposal(H, Round::new(0), p, b"batch");

    n.feed(Input::Proposal(signed.clone()));
    n.feed(proposed_value(H, Round::new(0), p, b"batch"));
    assert_eq!(n.h.count("SignVote"), 1, "the node prevotes the full proposal: {:?}", n.h.kinds());
    assert!(n.st.driver.step_is_prevote(), "{}", driver_state(&n));
    assert_eq!(proposals_written(&n).len(), 1, "{:?}", entry_kinds(&n.h.wal));
    let before = driver_state(&n);
    let written = n.h.wal.len();
    n.h.clear();

    n.feed(Input::Proposal(signed));
    assert_eq!(n.h.kinds(), vec!["VerifySignature"], "verified, and nothing else is asked for");
    assert_eq!(n.h.wal.len(), written, "nothing is written to the log");
    assert_eq!(driver_state(&n), before, "the same round, step, lock and valid value");
}

/// A proposer that signs two values for one round. Each proposal is an entry of its own in the
/// keeper, each is written to the log, in the order of delivery, and each is handed to the
/// host. Delivered again, each is verified and handed to the host again, and neither is
/// written again.
#[test]
fn proposals_for_two_values_of_one_round_are_each_written_to_the_log_once() {
    let mut n = Node::at(H);
    n.start_height(H);
    n.h.clear();
    let p = n.proposer(H, 0);
    let one = honest_proposal(H, Round::new(0), p, b"one");
    let two = honest_proposal(H, Round::new(0), p, b"two");
    let ids = vec![one.message.value.id(), two.message.value.id()];
    assert_ne!(ids[0], ids[1], "two different values");

    n.feed(Input::Proposal(one.clone()));
    n.feed(Input::Proposal(two.clone()));
    assert_eq!(
        n.h.details("WalAppend"),
        vec![format!("h={H} proposal"), format!("h={H} proposal")],
        "each of the two is written"
    );
    let written: Vec<_> = proposals_written(&n).iter().map(|p| p.message.value.id()).collect();
    assert_eq!(written, ids, "in the order they were delivered");
    assert_eq!(n.h.count("VerifiedProposal"), 2, "{:?}", n.h.kinds());

    n.h.clear();
    n.feed(Input::Proposal(two));
    n.feed(Input::Proposal(one));
    assert_eq!(
        n.h.kinds(),
        vec!["VerifySignature", "VerifiedProposal", "VerifySignature", "VerifiedProposal"],
        "each is verified and handed to the host again, and neither is written again"
    );
    assert_eq!(proposals_written(&n).len(), 2, "the log holds each of the two once");
}

/// Two proposals of one round for the same value that differ in their proof-of-lock round. The
/// keeper holds one proposal for a height, round and value id: it keeps the first and drops
/// the second. So the log holds the first and is asked for nothing by the second, which is
/// verified and handed to the host as every delivery is; and when the value arrives, the full
/// proposal is the first copy.
#[test]
fn a_proposal_that_differs_only_in_its_pol_round_is_not_a_second_entry() {
    const HH: u64 = 42; // rounds 0 and 1 of 42 both belong to other seats
    let mut n = Node::at(HH);
    n.start_height(HH);
    n.feed(Input::TimeoutElapsed(Timeout::precommit(Round::new(0))));
    assert_eq!(n.st.round(), Round::new(1), "the node is in round 1");
    let p1 = n.proposer(HH, 1);
    assert_ne!(p1, n.addrs[0]);
    assert!(proposals_written(&n).is_empty(), "{:?}", entry_kinds(&n.h.wal));
    n.h.clear();

    n.feed(Input::Proposal(honest_proposal(HH, Round::new(1), p1, b"V")));
    assert_eq!(n.h.kinds(), vec!["VerifySignature", "WalAppend", "VerifiedProposal"]);

    n.h.clear();
    n.feed(Input::Proposal(proposal_with_pol(HH, Round::new(1), Round::new(0), p1, b"V")));
    assert_eq!(
        n.h.kinds(),
        vec!["VerifySignature", "VerifiedProposal"],
        "verified and handed to the host, and nothing is written for it"
    );
    let written = proposals_written(&n);
    assert_eq!(written.len(), 1, "the log holds one proposal for this round and value");
    assert_eq!(written[0].message.pol_round, Round::Nil, "the first copy");

    n.feed(proposed_value(HH, Round::new(1), p1, b"V"));
    let full = n
        .st
        .full_proposal_at_round_and_proposer(&HkHeight::new(HH), Round::new(1), &p1)
        .expect("the value completes the proposal");
    assert_eq!(full.proposal.message.pol_round, Round::Nil, "the keeper holds the first copy");
}

/// A node that starts again on its log. The log of the first run holds the proposal once,
/// however often it was delivered; the read-back stores it once; and the same proposal
/// delivered again after the read-back is verified and handed to the host, and asks the log
/// for nothing. (The recorder keeps the entry the core names while the log is read back; the
/// engine writes nothing in that phase, so the file holds the proposal once.)
#[test]
fn a_proposal_read_back_from_the_log_is_not_written_again() {
    // The first run. The node ends with this block: the harness runs one node at a time.
    let (signed, wal) = {
        let mut first = Node::at(H);
        first.start_height(H);
        let p = first.proposer(H, 0);
        let signed = honest_proposal(H, Round::new(0), p, b"batch");
        first.feed(Input::Proposal(signed.clone()));
        first.feed(Input::Proposal(signed.clone()));
        assert_eq!(
            entry_kinds(&first.h.wal),
            vec!["proposal"],
            "the log of the first run holds the proposal once"
        );
        (signed, first.h.wal.clone())
    };

    let mut n = replayed(H, &wal);
    assert_eq!(entry_kinds(&n.h.wal), vec!["proposal"], "the read-back stores the proposal once");
    n.h.clear();

    n.feed(Input::Proposal(signed));
    assert_eq!(
        n.h.kinds(),
        vec!["VerifySignature", "VerifiedProposal"],
        "verified and handed to the host, and nothing is written"
    );
    assert_eq!(
        entry_kinds(&n.h.wal),
        vec!["proposal"],
        "nothing is added for a proposal that was read back"
    );
}
