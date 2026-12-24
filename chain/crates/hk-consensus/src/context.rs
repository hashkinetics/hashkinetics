//! The HashKinetics consensus Context: every datatype Malachite abstracts over.
//! Mirrors crates/test/src/{address,height,value,vote,proposal,proposal_part,
//! validator_set,context}.rs from the vendored engine — same trait surfaces, our
//! encodings (SHAKE-256 + hk/v1 domain tags, no protobuf).

use core::fmt;
use std::sync::Arc;

use bytes::Bytes;

use hk_crypto::hash::shake256_32;
use malachitebft_core_types::{
    Context, NilOrVal, Round, SignedExtension, VoteType, VotingPower,
};
use crate::hashsig_scheme::{HkHashScheme, HkPub, HkSig};

// Frozen v1 domain tags for consensus objects.
pub const DOM_VALIDATOR_ADDR: &str = "hk/v1/validator-address";
pub const DOM_BLOCK_VALUE: &str = "hk/v1/block-value";
pub const DOM_SIGN_VOTE: &str = "hk/v1/consensus-vote";
pub const DOM_SIGN_PROPOSAL: &str = "hk/v1/consensus-proposal";
pub const DOM_SIGN_PART: &str = "hk/v1/consensus-proposal-part";

// v0.19.14: the domain tags of the validator set's two digests (`HkValidatorSet::set_hash`,
// `HkValidatorSet::seats_hash`), frozen like the tags above. A node reports the two digests;
// no vote, proposal, block or state commitment carries them.
pub const DOM_VALIDATOR_SET: &str = "hk/v1/validator-set";
pub const DOM_VALIDATOR_SEATS: &str = "hk/v1/validator-seats";

// ---------------------------------------------------------------------------
// Address
// ---------------------------------------------------------------------------

/// Validator address: first 20 bytes of SHAKE-256(domain ‖ ed25519 pubkey).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct HkAddress([u8; Self::LENGTH]);

impl HkAddress {
    pub const LENGTH: usize = 20;

    pub const fn new(value: [u8; Self::LENGTH]) -> Self {
        Self(value)
    }

    pub fn from_public_key(public_key: &HkPub) -> Self {
        let hash = shake256_32(DOM_VALIDATOR_ADDR, &[&public_key.0]);
        let mut address = [0; Self::LENGTH];
        address.copy_from_slice(&hash[..Self::LENGTH]);
        Self(address)
    }

    pub fn into_inner(self) -> [u8; Self::LENGTH] {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }
}

impl fmt::Display for HkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for HkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HkAddress({self})")
    }
}

impl malachitebft_core_types::Address for HkAddress {}

// ---------------------------------------------------------------------------
// Height
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct HkHeight(u64);

impl HkHeight {
    pub const fn new(height: u64) -> Self {
        Self(height)
    }

    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    pub fn increment(&self) -> Self {
        Self(self.0 + 1)
    }
}

impl Default for HkHeight {
    fn default() -> Self {
        malachitebft_core_types::Height::ZERO
    }
}

impl fmt::Display for HkHeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for HkHeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HkHeight({})", self.0)
    }
}

impl malachitebft_core_types::Height for HkHeight {
    const ZERO: Self = Self(0);
    const INITIAL: Self = Self(1);

    fn increment_by(&self, n: u64) -> Self {
        Self(self.0 + n)
    }

    fn decrement_by(&self, n: u64) -> Option<Self> {
        Some(Self(self.0.saturating_sub(n)))
    }

    fn as_u64(&self) -> u64 {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Value (the block payload consensus decides on)
// ---------------------------------------------------------------------------

/// 32-byte value id = SHAKE-256(domain ‖ tx bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct HkValueId([u8; 32]);

impl HkValueId {
    pub const fn new(id: [u8; 32]) -> Self {
        Self(id)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for HkValueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter().take(8) {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The proposed block payload: opaque tx batch bytes (hk-state SignedTxs, encoded
/// by the app layer) + their digest. Consensus only ever needs the digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct HkValue {
    pub id: HkValueId,
    pub txs: Bytes,
}

impl HkValue {
    pub fn new(txs: Bytes) -> Self {
        let id = HkValueId(shake256_32(DOM_BLOCK_VALUE, &[&txs]));
        Self { id, txs }
    }

    pub fn id(&self) -> HkValueId {
        self.id
    }

    pub fn size_bytes(&self) -> usize {
        self.txs.len()
    }
}

impl malachitebft_core_types::Value for HkValue {
    type Id = HkValueId;

    fn id(&self) -> HkValueId {
        self.id
    }
}

// ---------------------------------------------------------------------------
// Vote
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HkVote {
    pub typ: VoteType,
    pub height: HkHeight,
    pub round: Round,
    pub value: NilOrVal<HkValueId>,
    pub validator_address: HkAddress,
    pub extension: Option<SignedExtension<HkContext>>,
}

impl HkVote {
    pub fn new_prevote(
        height: HkHeight,
        round: Round,
        value: NilOrVal<HkValueId>,
        validator_address: HkAddress,
    ) -> Self {
        Self { typ: VoteType::Prevote, height, round, value, validator_address, extension: None }
    }

    pub fn new_precommit(
        height: HkHeight,
        round: Round,
        value: NilOrVal<HkValueId>,
        validator_address: HkAddress,
    ) -> Self {
        Self { typ: VoteType::Precommit, height, round, value, validator_address, extension: None }
    }

    /// Deterministic sign-bytes. Extensions are excluded (they carry their own
    /// signature), mirroring the engine's reference behavior.
    pub fn to_sign_bytes(&self) -> Bytes {
        let mut buf = Vec::with_capacity(80);
        buf.extend_from_slice(DOM_SIGN_VOTE.as_bytes());
        buf.push(0x00);
        buf.push(match self.typ {
            VoteType::Prevote => 0,
            VoteType::Precommit => 1,
        });
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.round.as_i64().to_le_bytes());
        match &self.value {
            NilOrVal::Nil => buf.push(0),
            NilOrVal::Val(id) => {
                buf.push(1);
                buf.extend_from_slice(id.as_bytes());
            }
        }
        buf.extend_from_slice(self.validator_address.as_bytes());
        Bytes::from(buf)
    }
}

impl malachitebft_core_types::Vote<HkContext> for HkVote {
    fn height(&self) -> HkHeight {
        self.height
    }

    fn round(&self) -> Round {
        self.round
    }

    fn value(&self) -> &NilOrVal<HkValueId> {
        &self.value
    }

    fn take_value(self) -> NilOrVal<HkValueId> {
        self.value
    }

    fn vote_type(&self) -> VoteType {
        self.typ
    }

    fn validator_address(&self) -> &HkAddress {
        &self.validator_address
    }

    fn extension(&self) -> Option<&SignedExtension<HkContext>> {
        self.extension.as_ref()
    }

    fn take_extension(&mut self) -> Option<SignedExtension<HkContext>> {
        self.extension.take()
    }

    fn extend(self, extension: SignedExtension<HkContext>) -> Self {
        Self { extension: Some(extension), ..self }
    }
}

// ---------------------------------------------------------------------------
// Proposal
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HkProposal {
    pub height: HkHeight,
    pub round: Round,
    pub value: HkValue,
    pub pol_round: Round,
    pub validator_address: HkAddress,
}

impl HkProposal {
    pub fn new(
        height: HkHeight,
        round: Round,
        value: HkValue,
        pol_round: Round,
        validator_address: HkAddress,
    ) -> Self {
        Self { height, round, value, pol_round, validator_address }
    }

    pub fn to_sign_bytes(&self) -> Bytes {
        let mut buf = Vec::with_capacity(96 + self.value.txs.len());
        buf.extend_from_slice(DOM_SIGN_PROPOSAL.as_bytes());
        buf.push(0x00);
        buf.extend_from_slice(&self.height.as_u64().to_le_bytes());
        buf.extend_from_slice(&self.round.as_i64().to_le_bytes());
        buf.extend_from_slice(&self.pol_round.as_i64().to_le_bytes());
        buf.extend_from_slice(self.value.id.as_bytes());
        buf.extend_from_slice(&(self.value.txs.len() as u64).to_le_bytes());
        buf.extend_from_slice(&self.value.txs);
        buf.extend_from_slice(self.validator_address.as_bytes());
        Bytes::from(buf)
    }
}

impl malachitebft_core_types::Proposal<HkContext> for HkProposal {
    fn height(&self) -> HkHeight {
        self.height
    }

    fn round(&self) -> Round {
        self.round
    }

    fn value(&self) -> &HkValue {
        &self.value
    }

    fn take_value(self) -> HkValue {
        self.value
    }

    fn pol_round(&self) -> Round {
        self.pol_round
    }

    fn validator_address(&self) -> &HkAddress {
        &self.validator_address
    }
}

// ---------------------------------------------------------------------------
// Proposal parts (streamed proposals)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HkProposalInit {
    pub height: HkHeight,
    pub round: Round,
    pub pol_round: Round,
    pub proposer: HkAddress,
}

/// Closes a streamed proposal. It carries the value id for a cheap reassembly
/// consistency check — NOT a consensus signature. Proposal authenticity comes from
/// the engine's `SignedProposal` over this same id (the value id is a hash of the
/// content), so a second signature here would be redundant AND would force a second
/// advancing signer over the one-time-leaf tree (leaf reuse). See
/// docs/MAINNET-KEY-MANAGEMENT.md — "one key, one signer".
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HkProposalFin {
    pub value_id: HkValueId,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HkProposalPart {
    Init(HkProposalInit),
    /// A chunk of the tx batch.
    TxBatch(Bytes),
    Fin(HkProposalFin),
}

impl HkProposalPart {
    pub fn get_type(&self) -> &'static str {
        match self {
            Self::Init(_) => "init",
            Self::TxBatch(_) => "tx-batch",
            Self::Fin(_) => "fin",
        }
    }

    pub fn as_init(&self) -> Option<&HkProposalInit> {
        match self {
            Self::Init(init) => Some(init),
            _ => None,
        }
    }

    pub fn as_tx_batch(&self) -> Option<&Bytes> {
        match self {
            Self::TxBatch(data) => Some(data),
            _ => None,
        }
    }

    pub fn as_fin(&self) -> Option<&HkProposalFin> {
        match self {
            Self::Fin(fin) => Some(fin),
            _ => None,
        }
    }

    pub fn to_sign_bytes(&self) -> Bytes {
        let mut buf = Vec::new();
        buf.extend_from_slice(DOM_SIGN_PART.as_bytes());
        buf.push(0x00);
        match self {
            Self::Init(init) => {
                buf.push(0);
                buf.extend_from_slice(&init.height.as_u64().to_le_bytes());
                buf.extend_from_slice(&init.round.as_i64().to_le_bytes());
                buf.extend_from_slice(&init.pol_round.as_i64().to_le_bytes());
                buf.extend_from_slice(init.proposer.as_bytes());
            }
            Self::TxBatch(data) => {
                buf.push(1);
                buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
                buf.extend_from_slice(data);
            }
            Self::Fin(fin) => {
                buf.push(2);
                buf.extend_from_slice(fin.value_id.as_bytes());
            }
        }
        Bytes::from(buf)
    }
}

impl malachitebft_core_types::ProposalPart<HkContext> for HkProposalPart {
    fn is_first(&self) -> bool {
        matches!(self, Self::Init(_))
    }

    fn is_last(&self) -> bool {
        matches!(self, Self::Fin(_))
    }
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HkValidator {
    pub address: HkAddress,
    /// Permanent SLH-DSA-192s root identity (48 bytes) — the anchor that certifies this
    /// validator's operational-key rotations. Fixed for life. The address is derived from
    /// the genesis operational key and is likewise stable across rotations.
    pub root_pk: Vec<u8>,
    /// Current operational (consensus) public key — swapped when a RotationCert is applied.
    pub public_key: HkPub,
    /// Last accepted rotation epoch (0 = the genesis operational key, no cert yet).
    pub epoch: u64,
    pub voting_power: VotingPower,
}

impl HkValidator {
    /// Build a validator from its permanent root identity + its genesis operational key.
    /// The address is derived from the operational key once and never recomputed.
    pub fn new(root_pk: Vec<u8>, public_key: HkPub, voting_power: VotingPower) -> Self {
        Self {
            address: HkAddress::from_public_key(&public_key),
            root_pk,
            public_key,
            epoch: 0,
            voting_power,
        }
    }
}

impl PartialOrd for HkValidator {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HkValidator {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.address.cmp(&other.address)
    }
}

impl malachitebft_core_types::Validator<HkContext> for HkValidator {
    fn address(&self) -> &HkAddress {
        &self.address
    }

    fn public_key(&self) -> &HkPub {
        &self.public_key
    }

    fn voting_power(&self) -> VotingPower {
        self.voting_power
    }
}

/// Validator set, deterministically ordered CometBFT-style:
/// voting power descending, then address ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HkValidatorSet {
    pub validators: Arc<Vec<HkValidator>>,
}

impl HkValidatorSet {
    /// # Panics
    /// If the validator set is empty.
    pub fn new(validators: impl IntoIterator<Item = HkValidator>) -> Self {
        let mut validators: Vec<_> = validators.into_iter().collect();
        assert!(!validators.is_empty());
        validators.sort_by(|a, b| {
            b.voting_power.cmp(&a.voting_power).then_with(|| a.address.cmp(&b.address))
        });
        Self { validators: Arc::new(validators) }
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, HkValidator> {
        self.validators.iter()
    }

    /// Sum of every seat's power. M-1 (audit intake, reported 2026-10-06): SATURATING, never
    /// wrapping. The release profile has no overflow checks, so a plain `sum()` over powers
    /// that exceed u64 would wrap to a SMALL total that a minority passes "> ⅔" of — a
    /// safety break. The fold removes that break and nothing more: a saturated total is
    /// NOT survivable — HK's own `verify_against` (setchange.rs, saturating arithmetic)
    /// fails closed on it, but the engine's quorum test (vendored
    /// `core-types/src/threshold.rs` `is_met`, `checked_mul(..).expect(..)`, run on every
    /// vote tally) still panics, exactly as it would on a wrapped one. The control is
    /// therefore the BOUND, `setchange::MAX_VOTING_POWER`, enforced on every certificate at
    /// shape time (`check_shape`: submit, propose, commit) and on the genesis set at load
    /// (`hk-node` `HkGenesis::validator_set`, landed 2026-10-06 with the R17 review) — the
    /// two ways a power enters a running set. A snapshot image restores powers this node
    /// itself accepted through one of those two paths; a corrupt image with an absurd power
    /// halts the node that restores it (its own image, never a certificate) — no bound
    /// there, by design: a snapshot is not an input.
    pub fn total_voting_power(&self) -> VotingPower {
        self.validators
            .iter()
            .fold(0, |acc: VotingPower, v| acc.saturating_add(v.voting_power))
    }

    pub fn get_by_address(&self, address: &HkAddress) -> Option<&HkValidator> {
        self.validators.iter().find(|v| &v.address == address)
    }

    pub fn get_by_index(&self, index: usize) -> Option<&HkValidator> {
        self.validators.get(index)
    }

    /// v0.19.14: the digest of the whole set, 32 bytes. Nodes that hold the same validator
    /// set compute the same value. It covers the number of seats and, for every seat in the
    /// order the set holds them (voting power descending, then address ascending: the order
    /// the proposer is picked from), the address, the root key, the operational key, the
    /// rotation epoch and the voting power. It changes with every set change and every key
    /// rotation.
    ///
    /// The bytes: `shake256_32(DOM_VALIDATOR_SET, parts)`, which hashes the tag, one zero
    /// byte and then each part behind its length (u64 LE). The parts are the seat count
    /// (u64 LE) and then, per seat: address (20 bytes), root key, operational key, epoch
    /// (u64 LE), voting power (u64 LE).
    pub fn set_hash(&self) -> [u8; 32] {
        self.digest(DOM_VALIDATOR_SET, true)
    }

    /// v0.19.14: the digest of the seats and their powers, 32 bytes: as `set_hash`, under
    /// `DOM_VALIDATOR_SEATS`, without each seat's operational key and epoch. It changes when
    /// a seat is admitted or removed or a voting power changes, and stays the same through
    /// key rotations.
    pub fn seats_hash(&self) -> [u8; 32] {
        self.digest(DOM_VALIDATOR_SEATS, false)
    }

    /// The one walk behind both digests; `with_keys` adds each seat's operational key and
    /// epoch. The tag fixes the number of parts per seat and every part carries its length,
    /// so two different sets never give the hash the same bytes.
    fn digest(&self, domain: &str, with_keys: bool) -> [u8; 32] {
        let count = (self.validators.len() as u64).to_le_bytes();
        // every seat's two numbers as bytes, kept alive beside the fields the parts borrow
        let numbers: Vec<([u8; 8], [u8; 8])> =
            self.validators.iter().map(|v| (v.epoch.to_le_bytes(), v.voting_power.to_le_bytes())).collect();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(1 + 5 * self.validators.len());
        parts.push(&count);
        for (v, (epoch, power)) in self.validators.iter().zip(&numbers) {
            parts.push(v.address.as_bytes());
            parts.push(&v.root_pk);
            if with_keys {
                parts.push(&v.public_key.0);
                parts.push(epoch);
            }
            parts.push(power);
        }
        shake256_32(domain, &parts)
    }

    /// Return a new set with `address`'s operational (consensus) public key replaced by
    /// `new_op_pk`, preserving the validator's address and voting power. The address is the
    /// stable identity and is NOT recomputed, so a rotation never changes who's who or the
    /// set ordering. This is the validator-set side of SCMS rotation: when a root-signed
    /// `RotationCert` is accepted (see `crate::rotation`), the engine is handed the rotated
    /// set for subsequent heights and verifies that validator's votes against the new key.
    pub fn rotate_operational_key(&self, address: &HkAddress, new_op_pk: HkPub) -> HkValidatorSet {
        let validators = self
            .validators
            .iter()
            .map(|v| {
                if &v.address == address {
                    HkValidator {
                        address: v.address,
                        root_pk: v.root_pk.clone(),
                        public_key: new_op_pk.clone(),
                        epoch: v.epoch,
                        voting_power: v.voting_power,
                    }
                } else {
                    v.clone()
                }
            })
            .collect::<Vec<_>>();
        HkValidatorSet { validators: Arc::new(validators) }
    }

    /// Apply a root-signed `RotationCert`: find the validator whose registered root matches,
    /// verify the certificate (signature + identity + strictly newer epoch, and — L-2 (R17,
    /// reported 2026-10-06) — the domain and freshness window the chain's rule demands at
    /// `rules.height`, the commit height of the block carrying it), and return a new set
    /// with that validator's operational key + epoch advanced. `Err` (with the reason
    /// `hk_submitRotation` answers and commit logs) if no validator owns the cert's root or
    /// the cert is invalid/stale — the caller (commit) then ignores it.
    pub fn apply_rotation(
        &self,
        cert: &crate::rotation::RotationCert,
        rules: &crate::rotation::RotationRules<'_>,
    ) -> Result<HkValidatorSet, String> {
        let target = self
            .validators
            .iter()
            .find(|v| v.root_pk == cert.root_pk)
            .ok_or_else(|| "rotation cert: no validator with that root identity".to_string())?;
        cert.verify_against(&target.root_pk, Some(target.epoch), rules)?;
        let addr = target.address;
        let validators = self
            .validators
            .iter()
            .map(|v| {
                if v.address == addr {
                    HkValidator {
                        address: v.address,
                        root_pk: v.root_pk.clone(),
                        public_key: cert.new_op_pk.clone(),
                        epoch: cert.epoch,
                        voting_power: v.voting_power,
                    }
                } else {
                    v.clone()
                }
            })
            .collect::<Vec<_>>();
        Ok(HkValidatorSet { validators: Arc::new(validators) })
    }
}

impl malachitebft_core_types::ValidatorSet<HkContext> for HkValidatorSet {
    fn count(&self) -> usize {
        self.validators.len()
    }

    fn total_voting_power(&self) -> VotingPower {
        self.total_voting_power()
    }

    fn get_by_address(&self, address: &HkAddress) -> Option<&HkValidator> {
        self.get_by_address(address)
    }

    fn get_by_index(&self, index: usize) -> Option<&HkValidator> {
        self.validators.get(index)
    }
}

// ---------------------------------------------------------------------------
// The Context
// ---------------------------------------------------------------------------

/// HK-R6: shared validator-set history — entries of `(effective_from_height, set)`,
/// ascending. The set that verifies a commit certificate for height `h` is the last
/// entry with `effective_from <= h`. Rotations are rare (a handful per epoch-cycle),
/// so this stays tiny; the node seeds it at genesis/restore and appends on every
/// committed rotation (live AND replay).
pub type SetHistory = std::sync::Arc<std::sync::Mutex<Vec<(u64, HkValidatorSet)>>>;

#[derive(Clone, Debug, Default)]
pub struct HkContext {
    /// `None` (e.g. plain `HkContext::new()` in tests) disables per-height lookup —
    /// the engine then falls back to the current set, the pre-R6 behavior.
    set_history: Option<SetHistory>,
}

impl HkContext {
    /// HK-R6: a context that answers `validator_set_at` from the shared history.
    pub fn with_history(history: SetHistory) -> Self {
        Self { set_history: Some(history) }
    }

    pub fn new() -> Self {
        Self::default()
    }
}

impl Context for HkContext {
    type Address = HkAddress;
    type Height = HkHeight;
    type ProposalPart = HkProposalPart;
    type Proposal = HkProposal;
    type Validator = HkValidator;
    type ValidatorSet = HkValidatorSet;
    type Value = HkValue;
    type Vote = HkVote;
    type Extension = Bytes;
    type SigningScheme = HkHashScheme;

    /// HK-R6: answer per-height validator-set lookups from the shared history so
    /// the engine verifies commit certificates against the set that SIGNED them.
    /// `None` when no history is attached or the height predates the first entry
    /// (a node never needs sets older than its own restore point).
    fn validator_set_at(&self, height: HkHeight) -> Option<HkValidatorSet> {
        let hist = self.set_history.as_ref()?;
        let hist = hist.lock().unwrap_or_else(|e| e.into_inner());
        let h = height.as_u64();
        hist.iter()
            .rev()
            .find(|(from, _)| *from <= h)
            .map(|(_, set)| set.clone())
    }

    /// HK-R5.4: synced values fabricate an internal-only `SignedProposal` that nobody
    /// ever signature-verifies — upstream signs it with the node's REAL key, which for
    /// LMS/HSS burns one irreplaceable one-time leaf per synced block (a syncing
    /// non-validator spent its whole 32,768-leaf tree and wedged, in production).
    /// Hand back an empty placeholder instead: zero leaves spent, sync never depends
    /// on the local signer again.
    fn placeholder_signature(&self) -> Option<HkSig> {
        Some(HkSig(Vec::new()))
    }

    /// HK-R8: abstain-while-behind, ON by default for hash-based signers.
    /// While current-set validators holding more than one third of the voting
    /// power have sent VOTES ≥ gap heights above us whose signatures verify
    /// under their current operational keys (v0.19.10, VZ-2 — until then two
    /// unverified frames naming two public addresses were enough), we stop
    /// signing votes/proposals: they are worthless at a height the network has
    /// passed, and each would burn an irreplaceable one-time leaf (val-0's fresh
    /// 32,768-leaf tree burned to zero in ~20 h of exactly this). `HK_ABSTAIN_GAP`
    /// overrides the gap; `HK_ABSTAIN_GAP=0` disables (and then no future-height
    /// vote is ever verified early, no claim recorded). Default 20 heights (~40 s
    /// of chain time — far above any live round-lag, far below any real
    /// parked/wedged state). The residual: a vote signed with a key rotated after
    /// our height fails verification and is simply not evidence, so a seat
    /// restarted more than one rotation interval behind cannot arm R8 until it
    /// syncs past its peers' last rotation — it votes (and spends leaves on slow
    /// catch-up) instead of staying silent, which R1.b/R9 recover.
    fn abstain_threshold(&self) -> Option<u64> {
        static GAP: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
        *GAP.get_or_init(|| {
            match std::env::var("HK_ABSTAIN_GAP")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                Some(0) => None,      // explicit opt-out
                Some(n) => Some(n),   // operator override
                None => Some(20),     // default: on
            }
        })
    }

    /// Deterministic round-robin over (height, round) — same rule as the engine's
    /// reference context. Weighted/leader-lease selection is a later refinement.
    fn select_proposer<'a>(
        &self,
        validator_set: &'a Self::ValidatorSet,
        height: Self::Height,
        round: Round,
    ) -> &'a Self::Validator {
        assert!(!validator_set.is_empty());
        assert!(round != Round::Nil && round.as_i64() >= 0);

        let proposer_index = {
            let height = height.as_u64() as usize;
            let round = round.as_i64() as usize;
            (height.saturating_sub(1) + round) % validator_set.len()
        };

        validator_set.get_by_index(proposer_index).expect("proposer_index is valid")
    }

    fn new_proposal(
        &self,
        height: HkHeight,
        round: Round,
        value: HkValue,
        pol_round: Round,
        address: HkAddress,
    ) -> HkProposal {
        HkProposal::new(height, round, value, pol_round, address)
    }

    fn new_prevote(
        &self,
        height: HkHeight,
        round: Round,
        value_id: NilOrVal<HkValueId>,
        address: HkAddress,
    ) -> HkVote {
        HkVote::new_prevote(height, round, value_id, address)
    }

    fn new_precommit(
        &self,
        height: HkHeight,
        round: Round,
        value_id: NilOrVal<HkValueId>,
        address: HkAddress,
    ) -> HkVote {
        HkVote::new_precommit(height, round, value_id, address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // HK-R6: per-height validator-set lookup
    // -----------------------------------------------------------------------

    fn set_with_power(power: u64) -> HkValidatorSet {
        HkValidatorSet::new(vec![HkValidator::new(
            vec![power as u8; 48],
            HkPub(vec![power as u8; 64]),
            power,
        )])
    }

    #[test]
    fn validator_set_at_answers_from_history() {
        let history: SetHistory = Default::default();
        {
            let mut h = history.lock().unwrap();
            h.push((1, set_with_power(1))); // genesis set, heights 1..=99
            h.push((100, set_with_power(2))); // rotation committed at 99 → effective 100+
            h.push((250, set_with_power(3))); // rotation committed at 249 → effective 250+
        }
        let ctx = HkContext::with_history(history);

        let at = |h: u64| {
            ctx.validator_set_at(HkHeight::new(h))
                .expect("set expected")
                .total_voting_power()
        };
        assert_eq!(at(1), 1);
        assert_eq!(at(99), 1);
        assert_eq!(at(100), 2);
        assert_eq!(at(249), 2);
        assert_eq!(at(250), 3);
        assert_eq!(at(1_000_000), 3);
    }

    #[test]
    fn abstain_threshold_defaults_on() {
        // R8 is ON by default for hash-based signers: 20 heights (~40 s).
        // HK_ABSTAIN_GAP overrides; =0 disables. (Env is unset under cargo test.)
        assert_eq!(HkContext::new().abstain_threshold(), Some(20));
    }

    #[test]
    fn placeholder_signature_is_empty_and_free() {
        // HK-R5.4: the context supplies a dummy signature for internal-only proposals —
        // Some(empty) means the sync path spends ZERO one-time leaves.
        use malachitebft_core_types::Context as _;
        let sig = HkContext::new().placeholder_signature().expect("placeholder expected");
        assert!(sig.0.is_empty(), "placeholder must be empty bytes, spent no leaf");
    }

    #[test]
    fn validator_set_at_none_cases() {
        // No history attached (plain new): always None — engine falls back to
        // the current set, i.e. exactly the pre-R6 behavior.
        assert!(HkContext::new().validator_set_at(HkHeight::new(42)).is_none());

        // History attached but the height predates the first entry (a restored
        // node is never asked about heights below its own snapshot).
        let history: SetHistory = Default::default();
        history.lock().unwrap().push((100, set_with_power(2)));
        let ctx = HkContext::with_history(history);
        assert!(ctx.validator_set_at(HkHeight::new(50)).is_none());
        assert!(ctx.validator_set_at(HkHeight::new(100)).is_some());
    }

    #[test]
    fn value_id_is_digest_of_txs() {
        let a = HkValue::new(Bytes::from_static(b"batch-a"));
        let b = HkValue::new(Bytes::from_static(b"batch-b"));
        assert_ne!(a.id(), b.id());
        assert_eq!(a.id(), HkValue::new(Bytes::from_static(b"batch-a")).id());
    }

    #[test]
    fn vote_sign_bytes_bind_all_fields() {
        let addr = HkAddress::new([7; 20]);
        let id = HkValueId::new([1; 32]);
        let v1 = HkVote::new_prevote(HkHeight::new(5), Round::new(0), NilOrVal::Val(id), addr);
        let v2 = HkVote::new_precommit(HkHeight::new(5), Round::new(0), NilOrVal::Val(id), addr);
        let v3 = HkVote::new_prevote(HkHeight::new(6), Round::new(0), NilOrVal::Val(id), addr);
        let v4 = HkVote::new_prevote(HkHeight::new(5), Round::new(0), NilOrVal::Nil, addr);
        assert_ne!(v1.to_sign_bytes(), v2.to_sign_bytes());
        assert_ne!(v1.to_sign_bytes(), v3.to_sign_bytes());
        assert_ne!(v1.to_sign_bytes(), v4.to_sign_bytes());
    }

    #[test]
    fn validator_set_orders_by_power_then_address() {
        // Distinct pubkey bytes suffice for ordering — no (slow) LMS keygen needed.
        let v1 = HkValidator::new(vec![10u8; 48], HkPub(vec![1u8; 60]), 1);
        let v2 = HkValidator::new(vec![20u8; 48], HkPub(vec![2u8; 60]), 9);
        let set = HkValidatorSet::new(vec![v1, v2.clone()]);
        assert_eq!(set.get_by_index(0), Some(&v2)); // highest power first
        assert_eq!(set.total_voting_power(), 10);
    }

    #[test]
    fn rotate_swaps_operational_key_and_keeps_address() {
        let v1 = HkValidator::new(vec![10u8; 48], HkPub(vec![1u8; 60]), 1);
        let v2 = HkValidator::new(vec![20u8; 48], HkPub(vec![2u8; 60]), 1);
        let addr1 = v1.address;
        let set = HkValidatorSet::new(vec![v1, v2.clone()]);

        let new_op = HkPub(vec![9u8; 60]);
        let rotated = set.rotate_operational_key(&addr1, new_op.clone());

        // v1's operational key is swapped; its address (identity) is unchanged.
        let got = rotated.get_by_address(&addr1).unwrap();
        assert_eq!(got.public_key, new_op);
        assert_eq!(got.address, addr1);
        // v2 is untouched, and total power / membership are preserved.
        assert_eq!(rotated.get_by_address(&v2.address).unwrap().public_key, v2.public_key);
        assert_eq!(rotated.total_voting_power(), 2);
    }
}

/// v0.19.14: the validator set's two digests (`HkValidatorSet::set_hash`, `seats_hash`).
///
/// Run: `cargo test --offline -p hk-consensus v0_19_14_set_hash -- --nocapture`
#[cfg(test)]
mod v0_19_14_set_hash_tests {
    use super::*;

    /// A seat with made-up keys (no LMS key generation): a 48-byte root and a 60-byte
    /// operational key, both of the byte `tag`.
    fn seat(tag: u8, power: u64) -> HkValidator {
        HkValidator::new(vec![tag; 48], HkPub(vec![tag; 60]), power)
    }

    /// `set` with `change` made to its last seat and nothing else; the order is kept.
    fn with_last_seat(set: &HkValidatorSet, change: impl Fn(&mut HkValidator)) -> HkValidatorSet {
        let mut seats: Vec<HkValidator> = set.iter().cloned().collect();
        change(seats.last_mut().expect("a set has a seat"));
        HkValidatorSet { validators: Arc::new(seats) }
    }

    /// Every field a digest covers moves it. A power, an address or a root moves both
    /// digests; an operational key or an epoch moves `set_hash` and leaves `seats_hash`; a
    /// seat fewer moves both; bytes that pass from a seat's root to the key behind it move
    /// `set_hash`.
    /// Caught mutant: leave any one part out of `digest`, hash a seat's root and key as one
    /// part, or add the key and the epoch whatever `with_keys` says.
    #[test]
    fn the_digests_follow_every_field_they_cover() {
        let (a, b, c) = (seat(1, 4), seat(2, 4), seat(3, 1));
        let set = HkValidatorSet::new(vec![a.clone(), b.clone(), c.clone()]);
        let (full, seats) = (set.set_hash(), set.seats_hash());
        assert_ne!(full, seats, "two digests under two tags");
        assert_eq!((set.set_hash(), set.seats_hash()), (full, seats), "the same set, the same digests");

        // a power, an address, a root: both digests move
        for changed in [
            with_last_seat(&set, |v| v.voting_power = 2),
            with_last_seat(&set, |v| v.address = HkAddress::new([0xEE; 20])),
            with_last_seat(&set, |v| v.root_pk = vec![0xEE; 48]),
        ] {
            assert_ne!(changed.set_hash(), full);
            assert_ne!(changed.seats_hash(), seats);
        }
        // an operational key, an epoch: `set_hash` moves, `seats_hash` stays
        for changed in [
            with_last_seat(&set, |v| v.public_key = HkPub(vec![0xEE; 60])),
            with_last_seat(&set, |v| v.epoch = 1),
            set.rotate_operational_key(&c.address, HkPub(vec![0xEE; 60])),
        ] {
            assert_ne!(changed.set_hash(), full);
            assert_eq!(changed.seats_hash(), seats);
        }
        // a seat fewer: both move
        let fewer = HkValidatorSet::new(vec![a.clone(), b.clone()]);
        assert_ne!(fewer.set_hash(), full);
        assert_ne!(fewer.seats_hash(), seats);
        // the same bytes in a row, split differently between a seat's root and its key
        let shifted = with_last_seat(&set, |v| {
            v.root_pk = vec![3u8; 47];
            v.public_key = HkPub(vec![3u8; 61]);
        });
        assert_ne!(shifted.set_hash(), full);
    }

    /// A set keeps its seats in one order, so the order it was built from does not show in
    /// the digests. The digests are taken over the order the set holds: the same seats held
    /// in another order are another set, as the proposer is picked by position.
    /// Caught mutant: sort the seats inside `digest`.
    #[test]
    fn the_digests_are_taken_over_the_order_the_set_holds() {
        let (a, b, c) = (seat(1, 4), seat(2, 4), seat(3, 1));
        let set = HkValidatorSet::new(vec![a.clone(), b.clone(), c.clone()]);
        let (full, seats) = (set.set_hash(), set.seats_hash());
        for input in [vec![c.clone(), a.clone(), b.clone()], vec![b.clone(), c.clone(), a.clone()]] {
            let again = HkValidatorSet::new(input);
            assert_eq!((again.set_hash(), again.seats_hash()), (full, seats));
        }
        let mut held: Vec<HkValidator> = set.iter().cloned().collect();
        held.swap(0, 1);
        let reordered = HkValidatorSet { validators: Arc::new(held) };
        assert_ne!(reordered.set_hash(), full);
        assert_ne!(reordered.seats_hash(), seats);
    }

    /// Both digests are the bytes the RPC reference gives: the tag, then the number of seats
    /// and every seat's fields in the set's order, each part behind its length.
    /// Caught mutant: change a tag, leave the seat count out, or change the order of a seat's
    /// parts; change how the hash takes its tag or its parts and the two fixed values no
    /// longer match.
    #[test]
    fn the_digests_are_the_documented_bytes() {
        let a = seat(1, 4);
        let b = HkValidator { epoch: 7, ..seat(2, 1) };
        let two = HkValidatorSet::new(vec![b.clone(), a.clone()]);
        assert_eq!(two.get_by_index(0), Some(&a), "the higher power is held first");
        let count = 2u64.to_le_bytes();
        let (epoch_a, power_a) = (0u64.to_le_bytes(), 4u64.to_le_bytes());
        let (epoch_b, power_b) = (7u64.to_le_bytes(), 1u64.to_le_bytes());
        let full: [&[u8]; 11] = [
            &count,
            a.address.as_bytes(),
            &a.root_pk,
            &a.public_key.0,
            &epoch_a,
            &power_a,
            b.address.as_bytes(),
            &b.root_pk,
            &b.public_key.0,
            &epoch_b,
            &power_b,
        ];
        let seats: [&[u8]; 7] =
            [&count, a.address.as_bytes(), &a.root_pk, &power_a, b.address.as_bytes(), &b.root_pk, &power_b];
        assert_eq!(two.set_hash(), shake256_32("hk/v1/validator-set", &full));
        assert_eq!(two.seats_hash(), shake256_32("hk/v1/validator-seats", &seats));
        // v0.19.14: the two digests of this fixture as fixed values, in the lowercase hex the
        // RPC answers. They hold the hash function, the tags and the encoding in place: a
        // change to any of them moves a value that nodes holding the same set answer alike.
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(two.set_hash()), "11d302839ef060558ab43b8bd09be6de4bcdb64879dec3902caf0a723a3753cc");
        assert_eq!(hex(two.seats_hash()), "74716423d1f0936e63b590a8b991e76e61c9d560056b13bacc3da685e39a9897");
    }
}
