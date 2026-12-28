//! hk-state — the deterministic HashKinetics state machine (plan §7.3/§7.4).
//! This is what the consensus engine drives: given a block (time + ordered SignedTxs),
//! apply them and produce receipts + a state commitment.
//!
//! v0 modules wired: accounts (L-ratchet auth, leaf-index=nonce discipline),
//! balances (transparent skeleton — shielded pool replaces user balances in P2),
//! MandateTree (hk-mandate — consensus-enforced budgets), PayWord channels.
//!
//! Determinism rules: no clocks, no randomness, no iteration over unordered maps;
//! every rejection is a typed error; a failed tx mutates NOTHING (including the
//! account ratchet — replay of a failed tx is a mempool concern, documented).

pub mod assets;
pub mod pool;
pub mod tx;

#[cfg(test)]
mod tests;

use hk_crypto::hash::{shake256_32, DOM_ACCOUNT_ID, DOM_CHANNEL_ID, DOM_STATE_COMMIT};
use hk_crypto::{lamport, payword};
use hk_mandate::{MandateTree, SpendError};
use hk_primitives::{
    AccountId, Amount, AssetId, ChannelId, ChannelState, H256, MandateId, MandateNode, SigScheme,
    Timestamp,
};
use hk_spend_circuit::agg::{KIND_MINT, KIND_SPEND};
use hk_spend_circuit::{tx_binding_for, MintPublic, SpendPublic};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use crate::assets::{derive_asset_id, valid_symbol, AssetInfo, AssetPolicy, MAX_BURN_DESTINATION, MAX_DECIMALS};
use crate::pool::{PoolState, ProofVerifier, RejectAllVerifier};
use crate::tx::{signing_digest, SignedTx, Tx};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub auth_commit: H256,
    pub nonce: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Channel {
    pub state: ChannelState,
    pub escrow_remaining: Amount,
    pub refunded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub id: AccountId,
    pub auth_commit: H256,
}

/// U4.b: the flat envelope fee as a GENESIS fact — every node on the network derives
/// the same policy from the same bytes (the genesis digest IS the chain id), instead
/// of trusting each operator's environment to agree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GenesisFee {
    /// Micro-units of the fee asset charged per transaction envelope (0 = no fee).
    pub micro: Amount,
    /// First height at which the fee is charged (1 = from the first block).
    pub from_height: u64,
    /// X1: the asset the fee is charged in. Absent = the historical constant
    /// [`FEE_ASSET`] (testnet-1). A registered fee asset must not be pausable or
    /// freezable — checked at genesis load (`fee asset policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<AssetId>,
}

/// X1: an asset registered from block 0. `id` is free here — genesis is the trust
/// root — so a network can register its native asset under its historical id.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GenesisAsset {
    pub id: AssetId,
    pub symbol: String,
    pub decimals: u8,
    pub issuer: AccountId,
    pub policy: AssetPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Genesis {
    pub time: Timestamp,
    pub accounts: Vec<GenesisAccount>,
    pub alloc: Vec<(AccountId, AssetId, Amount)>,
    /// U4.b: genesis-bound fee policy. `None` = the node's configuration decides
    /// (pre-v0.13 networks such as staging-1 activated fees by a coordinated roll).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<GenesisFee>,
    /// X1: assets registered at genesis (absent on testnet-1 — its bytes, hence its
    /// chain id, are untouched).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<GenesisAsset>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Event {
    Transferred { from: AccountId, to: AccountId, asset: AssetId, amount: Amount },
    MandateCreated { id: MandateId },
    MandateRevoked { id: MandateId },
    MandateSpent { leaf: MandateId, to: AccountId, amount: Amount },
    ChannelOpened { id: ChannelId, escrow: Amount },
    ChannelSettled { id: ChannelId, upto_step: u32, paid: Amount },
    ChannelRefunded { id: ChannelId, amount: Amount },
    /// A commitment entered the pool, locking `value` (wallets scan these to track the tree).
    PoolMinted { commitment: H256, value: Amount },
    /// A hidden note was spent: nullifier burned, TWO output commitments admitted
    /// (pay + change), `fee` unshielded to `credit` (if any). Apart from that public `fee`/`credit` leg it
    /// names no amount and no recipient; the account that submitted it is public on the transaction.
    PoolSpent {
        nullifier: H256,
        out_commitment: H256,
        out2_commitment: H256,
        fee: Amount,
        credit: Option<AccountId>,
    },
    /// U1: a runtime account was created (and possibly funded) by `creator`.
    /// APPENDED LAST: `Receipt.result` carries `Vec<Event>` through bincode snapshots —
    /// variant tags before this one must never shift.
    AccountCreated { id: AccountId, creator: AccountId, asset: AssetId, funded: Amount },
    /// X1 (appended last, same discipline): the five issuer-asset events.
    AssetRegistered { asset: AssetId, issuer: AccountId, symbol: String },
    AssetMinted { asset: AssetId, to: AccountId, amount: Amount },
    AssetBurned {
        asset: AssetId,
        from: AccountId,
        amount: Amount,
        #[serde(with = "tx::serde_bytes_vec", default)]
        destination: Vec<u8>,
    },
    AssetFrozen { asset: AssetId, account: AccountId, frozen: bool },
    AssetPaused { asset: AssetId, paused: bool },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub index: usize,
    pub result: Result<Vec<Event>, String>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum StateError {
    #[error("unknown account")]
    UnknownAccount,
    #[error("duplicate genesis account")]
    DuplicateAccount,
    #[error("bad nonce: expected {expected}, got {got}")]
    BadNonce { expected: u64, got: u64 },
    #[error("lamport pk does not open the account auth commitment")]
    AuthMismatch,
    #[error("bad signature")]
    BadSignature,
    #[error("tx encoding failed")]
    Encode,
    #[error("insufficient balance: have {have}, need {need}")]
    InsufficientBalance { have: Amount, need: Amount },
    #[error("mandate: {0}")]
    Mandate(#[from] SpendError),
    #[error("unknown mandate")]
    UnknownMandate,
    #[error("duplicate mandate id")]
    DuplicateMandate,
    #[error("sender is not the required mandate holder")]
    NotHolder,
    /// R17 (reported 2026-10-06): a mandate authorizes spending in ITS asset only —
    /// `asset(child) = asset(parent)` at creation, and every sink re-checks the leaf
    /// against the root (and, shielded, against the pool). Gated by
    /// `State::mandate_asset_from`; one receipt string for every site so wallets and
    /// the explorer key on it.
    #[error("mandate asset mismatch: a mandate authorizes only its own asset (the tree is single-asset)")]
    MandateAssetMismatch,
    #[error("unknown channel")]
    UnknownChannel,
    #[error("duplicate channel id")]
    DuplicateChannel,
    #[error("channel id does not match derived id")]
    ChannelIdMismatch,
    #[error("channel already refunded")]
    ChannelRefunded,
    #[error("channel not yet expired")]
    NotExpired,
    #[error("invalid payword settlement proof")]
    BadSettlement,
    #[error("settle step invalid (stale, zero, or beyond max)")]
    BadStep,
    #[error("amount overflow")]
    Overflow,
    #[error("zero amount")]
    ZeroAmount,
    #[error("block height must be parent+1")]
    BadHeight,
    #[error("block time must not go backwards")]
    TimeBackwards,
    #[error("pool proof rejected (invalid, or no verifier wired)")]
    PoolProofInvalid,
    #[error("unknown pool anchor")]
    PoolUnknownAnchor,
    #[error("nullifier already spent (double spend)")]
    PoolDoubleSpend,
    #[error("pool asset mismatch")]
    PoolAssetMismatch,
    #[error("pool value exceeds u64 range")]
    PoolValueRange,
    #[error("shielded fee requires a credit account")]
    PoolFeeNeedsCredit,
    #[error("commitment tree full")]
    PoolFull,
    #[error("account already exists")]
    AccountExists,
    #[error("account id does not match H(auth_commit)")]
    AccountIdMismatch,
    /// U4: the flat protocol fee could not be paid. Charged BEFORE dispatch and
    /// refunded on refusal, so a refused tx never costs money — this error means
    /// the sender couldn't even cover the envelope fee.
    #[error("insufficient balance for the protocol fee (have {have}, need {need})")]
    InsufficientFee { have: Amount, need: Amount },
    // ---- X1 issued assets (docs/X1-ISSUED-ASSETS.md §2) — receipt strings the explorer shows ----
    #[error("unknown asset (not registered)")]
    UnknownAsset,
    #[error("asset already registered")]
    AssetExists,
    #[error("asset id does not match H(issuer, symbol)")]
    AssetIdMismatch,
    #[error("bad asset symbol (1-16 of [A-Za-z0-9._-], letter first)")]
    BadSymbol,
    #[error("bad decimals (max 18)")]
    BadDecimals,
    #[error("sender is not the asset's issuer")]
    NotIssuer,
    #[error("asset policy forbids this (not mintable / freezable / pausable)")]
    PolicyForbids,
    #[error("asset paused")]
    AssetPaused,
    #[error("frozen by issuer")]
    AccountFrozen,
    #[error("asset is not pool-eligible")]
    NotPoolEligible,
    #[error("burn destination too long (max 64 bytes)")]
    BurnDestinationTooLong,
    #[error("fee asset policy: the fee asset must not be pausable or freezable")]
    BadFeeAssetPolicy,
    #[error("duplicate genesis asset")]
    DuplicateAsset,
    /// R18 (reported 2026-10-04): one `ChannelSettle` may advance a channel by at most
    /// [`MAX_SETTLE_DELTA`] links (`step − highest_step_settled`). Decided BEFORE
    /// `verify_settlement` hashes a single link — the whole point: the refusal must be
    /// cheaper than the work it refuses. Gated by `State::payword_cap_from`; one receipt
    /// string so wallets and the explorer key on it.
    #[error("settle delta too large ({delta} links past the highest settled step, max {max} per settlement)")]
    SettleDeltaTooLarge { delta: u64, max: u64 },
    /// R18: a channel may be opened with at most [`MAX_CHANNEL_STEPS`] steps — a longer
    /// run is several channels. Structural (decided with the zero checks, before any
    /// read of the holder, the nonce or the mandate). Gated by `State::payword_cap_from`.
    #[error("channel too long ({max_steps} steps, max {max})")]
    ChannelTooLong { max_steps: u64, max: u64 },
}

/// U4: the asset the flat protocol fee is charged in (the staging USD test asset).
/// X1: the DEFAULT — a genesis may name another via `fee.asset` (`State::fee_asset`).
pub const FEE_ASSET: AssetId = H256([9u8; 32]);

// ---------------------------------------------------------------------------------------
// R18 (reported 2026-10-04 by 'secwatch-hunt'; confirmed 2026-10-08 against v0.19.6 by a
// verifier and three refuters, none refuting) — the PayWord settlement caps.
// `hk_crypto::payword::verify_settlement` hashes `step` SHAKE-256 links from the revealed
// word back to the channel's tip, with no early exit, inside `apply_block` under the chain
// lock: a settle with `step = u32::MAX` on a channel opened with `max_steps = u32::MAX`
// cost every validator ≈ 4.29 × 10⁹ hashes (30–90 CPU-minutes on an e2-standard-2) at
// commit — and the refusal was free (fee refunded, nonce not ratcheted; U4's "refusals
// are free" policy), so the identical bytes could ride every block, the mempool admitted
// them (no payload checks), the proposer copied them blind, and replay and resync paid
// again. The two caps below bound the work a settle can ask for BEFORE a link is hashed;
// both are gated by `State::payword_cap_from` (testnet-1: `R18_TESTNET1_HEIGHT`).
// ---------------------------------------------------------------------------------------

/// R18: the most links one `ChannelSettle` may advance a channel by — `step` minus the
/// highest step already settled must be ≤ this. 2¹⁶ = 65,536 links ≈ 50 ms of SHAKE-256
/// on a seat: the bound on what one settlement costs the fleet ONCE verification is
/// incremental (from the last settled word, hashing only the delta — deferred, because
/// it adds that word to `ChannelState`, i.e. to the commitment and the snapshot image).
/// With today's from-the-tip verifier the delta cap bounds how FAST `step` can climb:
/// every link above 2¹⁶ has to be paid for by an accepted settlement (fee burned, channel
/// ratcheted) — `MAX_CHANNEL_STEPS` bounds the per-settlement cost itself. The
/// whitepaper's reference, "1,000 calls settle as one tx", stays true with a 65× margin;
/// a longer run settles in several txs, each advancing ≤ 2¹⁶ (steps are cumulative:
/// the merchant reveals intermediate words, nothing is lost) — two of them on a channel
/// at `MAX_CHANNEL_STEPS`.
pub const MAX_SETTLE_DELTA: u64 = 1 << 16;

/// R18: the most steps a channel may be opened with. 2¹⁷ = 131,072: since
/// `step ≤ max_steps`, this is the hard bound on what ONE settlement can make the
/// from-the-tip verifier hash — 2¹⁷ links ≈ 0.1 s on a seat — and it EQUALS the
/// proposer's per-block link budget (`hk-node` `MAX_SETTLE_LINKS_PER_BLOCK`, pinned
/// `≥` this by a compile-time assert there), so every consensus-valid settle on a
/// channel opened from the height is one an upgraded proposer will carry: nothing a
/// node admits can be unproposable. The first cut of R18 (2026-10-08 ≈ 14:00 UTC) set
/// 2²⁴ with a 2²⁰ budget; the same-day review found the two inconsistent — the top
/// 15/16 of such a channel was escrow no upgraded node would ever settle, refunding to
/// the payer at expiry — and that 2²⁰ links per block (≈ 0.75 s, 57 % of the 1.31 s block
/// interval) was the residual a FREE refused settle (fee refunded, nonce not ratcheted;
/// U4) could make every honest proposer's block cost, sustained. 2¹⁷ sizes both for the
/// free case: a channel settles completely in two txs of `MAX_SETTLE_DELTA`, the
/// whitepaper's reference run (1,000 calls) keeps a 131× margin, the payer's word chain
/// is 4 MiB, and a longer run is several channels. A channel opened before the height
/// keeps its length: the cap is tested at open, the delta cap governs every settle from
/// the height, and an upgraded node settles such a channel only up to step
/// `MAX_SETTLE_LINKS_PER_BLOCK` (the door says so: `settle too costly to propose`).
/// Both numbers are free to rise with the incremental path (§19.17 (a)), which makes
/// the delta the whole cost.
pub const MAX_CHANNEL_STEPS: u64 = 1 << 17;

pub struct State {
    pub height: u64,
    pub time: Timestamp,
    pub accounts: BTreeMap<AccountId, Account>,
    pub balances: BTreeMap<(AccountId, AssetId), Amount>,
    pub mandates: MandateTree,
    /// Root mandate id → the account that funds every spend under that tree.
    pub root_funding: BTreeMap<MandateId, AccountId>,
    pub channels: BTreeMap<ChannelId, Channel>,
    /// The shielded pool (P2.0): commitment tree, anchors, nullifiers, conservation ledger.
    pub pool: PoolState,
    /// STARK verification, injected by the node (WS2 wires the real SP1 verifier).
    /// Default = [`RejectAllVerifier`]: an unwired node REFUSES shielded traffic.
    pub verifier: Arc<dyn ProofVerifier>,
    /// P2.3 batch-level aggregation coverage: the node verifies ONE aggregate STARK per
    /// block and injects the covered (kind, expected-publics) keys here BEFORE
    /// `apply_block`; a PROOF-LESS pool tx is valid iff its key is in this set. Cleared
    /// at every block end. TRANSIENT — not part of the state commitment (all honest
    /// nodes derive the same set from the same batch, same vks).
    pub agg_cover: std::collections::BTreeSet<[u8; 32]>,
    /// U4: flat per-envelope protocol fee in micro-units of [`FEE_ASSET`]. 0 = off.
    /// CONFIG, not state — set identically fleet-wide (consensus constant), never
    /// snapshotted (a snapshot must not smuggle in a fee policy).
    pub fee_micro: Amount,
    /// U4: first height at which the fee is charged (activation boundary — lets a
    /// rolling upgrade complete before behavior diverges). u64::MAX = never.
    pub fee_from: u64,
    /// U4: running total of burned fees — REAL state (in Σ once nonzero), snapshotted.
    pub fees_burned: Amount,
    /// X1: the asset the envelope fee is charged in — a GENESIS fact (`fee.asset`),
    /// default [`FEE_ASSET`]. Config-like: re-injected from genesis on restore.
    pub fee_asset: AssetId,
    /// X1: the issued-asset registry — REAL state, in Σ once non-empty, snapshotted (v3).
    pub assets: BTreeMap<AssetId, AssetInfo>,
    /// P6 (docs/P6-MULTI-ASSET-POOL.md): one shielded pool per ADDITIONAL asset — the
    /// legacy `pool` stays pinned to the first asset ever shielded; every other
    /// pool-eligible asset gets its own tree, anchors, nullifiers and conservation
    /// ledger here, created on its first shield. REAL state: in Σ once non-empty
    /// (tag 0xB6), snapshotted (v4). The circuit is unchanged — a note is "value units
    /// of the pool it lives in"; membership is proven against one tree, so a note can
    /// never cross pools.
    pub pools: BTreeMap<AssetId, PoolState>,
    /// P6: first height at which additional pools may be created (activation
    /// boundary, CONFIG like `fee_from` — injected by the node from the chain-id
    /// table / `HK_P6_HEIGHT`, never snapshotted). u64::MAX = never (v1 behaviour).
    pub multi_pool_from: u64,
    /// R17 (reported 2026-10-06): first height from which MandateTree authorization is
    /// asset-bound — a child must carry its parent's asset, and `MandateSpend`,
    /// `ChannelOpen` and a mandated `ShieldedSpend` refuse a leaf whose asset differs
    /// from its root's (or the pool's). Before it, the pre-R17 rule byte for byte: a
    /// child holder could hang a leaf in ANY asset under the org's envelope and every
    /// sink debited the ROOT's funder in the LEAF's asset. CONFIG like `fee_from` /
    /// `multi_pool_from` — injected by the node from the chain-id table /
    /// `HK_R17_HEIGHT`, never snapshotted. u64::MAX = never.
    pub mandate_asset_from: u64,
    /// R18 (reported 2026-10-04): first height from which the PayWord settlement caps
    /// apply — `ChannelOpen` refuses `max_steps > MAX_CHANNEL_STEPS` and `ChannelSettle`
    /// refuses a delta (`step − highest_step_settled`) above `MAX_SETTLE_DELTA`, both
    /// BEFORE any link is hashed. Before it, the pre-R18 rule byte for byte: any
    /// `max_steps` in `1..=u32::MAX`, any delta up to it, `verify_settlement` hashing
    /// every link. CONFIG like `fee_from` / `multi_pool_from` / `mandate_asset_from` —
    /// injected by the node from the chain-id table / `HK_R18_HEIGHT`, never
    /// snapshotted. u64::MAX = never. The client-side mirrors (mempool admission, the
    /// proposer's per-block link budget) do NOT read it: they refuse everywhere, at once.
    pub payword_cap_from: u64,
}

/// P6: which pool a shielded operation acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolKey {
    /// The v1 pool (`State::pool`), pinned to the first asset ever shielded.
    Legacy,
    /// An additional per-asset pool (`State::pools[asset]`).
    Asset(AssetId),
}

/// The persistent image of [`State`] (P3.0/WS-B): every field that feeds the state
/// commitment, in serde form. `MandateTree` derives whole (private map included);
/// `PoolState` carries the frontier + anchor order explicitly (the commitment covers
/// only index+root, so restore-by-commitment alone would corrupt the next append).
/// Encoding: bincode (the wire codec's format) — never JSON (tuple map keys).
#[derive(Clone, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub height: u64,
    pub time: Timestamp,
    pub accounts: BTreeMap<AccountId, Account>,
    pub balances: BTreeMap<(AccountId, AssetId), Amount>,
    pub mandates: MandateTree,
    pub root_funding: BTreeMap<MandateId, AccountId>,
    pub channels: BTreeMap<ChannelId, Channel>,
    pub pool: PoolState,
    /// U4 (snapshot format v2 — see `NodeStore`): total protocol fees burned.
    pub fees_burned: Amount,
    /// X1 (snapshot format v3 — `snapshot3.bin`): the asset registry. bincode is
    /// positional; the node keeps a v2 mirror to read older files (an absent
    /// registry restores empty).
    pub assets: BTreeMap<AssetId, AssetInfo>,
    /// P6 (snapshot format v4 — `snapshot4.bin`): the additional per-asset pools.
    /// MUST stay the last field; the node keeps a v3 mirror (pools restore empty —
    /// the recorded app_hash then disagrees on a chain that has them, and restore
    /// refuses rather than diverging).
    pub pools: BTreeMap<AssetId, PoolState>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            height: 0,
            time: 0,
            accounts: BTreeMap::new(),
            balances: BTreeMap::new(),
            mandates: MandateTree::default(),
            root_funding: BTreeMap::new(),
            channels: BTreeMap::new(),
            pool: PoolState::default(),
            verifier: Arc::new(RejectAllVerifier),
            agg_cover: std::collections::BTreeSet::new(),
            fee_micro: 0,
            fee_from: u64::MAX,
            fees_burned: 0,
            fee_asset: FEE_ASSET,
            assets: BTreeMap::new(),
            pools: BTreeMap::new(),
            multi_pool_from: u64::MAX,
            mandate_asset_from: u64::MAX,
            payword_cap_from: u64::MAX,
        }
    }
}

/// The SPEND public statement the chain expects — DERIVED from tx fields + the binding
/// rule. Single source for the per-proof verifier AND the aggregation tier (P2.3).
pub fn expected_spend_public(
    anchor: &H256, nullifier: &H256, out: &H256, out2: &H256, fee: Amount,
    credit: &Option<AccountId>,
) -> SpendPublic {
    let credit_bytes = credit.map(|a| a.0).unwrap_or([0u8; 32]);
    SpendPublic {
        merkle_root: anchor.0,
        nullifier: nullifier.0,
        out_commitment: out.0,
        out2_commitment: out2.0,
        fee: fee as u64,
        tx_binding: tx_binding_for(&credit_bytes, fee as u64),
    }
}

/// One pool's contribution to the state commitment (v1 layout, unchanged): version +
/// pinned asset + tree (index, root) + anchors + nullifiers + conservation ledger.
fn commit_pool_into(buf: &mut Vec<u8>, p: &PoolState) {
    buf.push(p.version);
    match p.asset {
        Some(a) => {
            buf.push(1);
            buf.extend_from_slice(&a.0);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&p.tree.next_index().to_le_bytes());
    buf.extend_from_slice(&p.tree.root());
    buf.extend_from_slice(&(p.anchors().count() as u64).to_le_bytes());
    for a in p.anchors() {
        buf.extend_from_slice(a);
    }
    buf.extend_from_slice(&(p.nullifiers.len() as u64).to_le_bytes());
    for nf in &p.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&p.total_shielded.to_le_bytes());
}

/// The MINT public statement the chain expects.
pub fn expected_mint_public(commitment: &H256, value: Amount) -> MintPublic {
    MintPublic { commitment: commitment.0, value: value as u64 }
}

impl State {
    pub fn from_genesis(g: &Genesis) -> Result<Self, StateError> {
        let mut s = State { height: 0, time: g.time, ..Default::default() };
        for ga in &g.accounts {
            if s.accounts.insert(ga.id, Account { auth_commit: ga.auth_commit, nonce: 0 }).is_some() {
                return Err(StateError::DuplicateAccount);
            }
        }
        // X1: genesis-registered assets come first, so allocations below can count
        // toward a registered asset's supply (conservation I5' holds from block 0).
        for ga in &g.assets {
            if !valid_symbol(&ga.symbol) {
                return Err(StateError::BadSymbol);
            }
            if ga.decimals > MAX_DECIMALS {
                return Err(StateError::BadDecimals);
            }
            let info = AssetInfo {
                symbol: ga.symbol.clone(),
                decimals: ga.decimals,
                issuer: ga.issuer,
                policy: ga.policy,
                supply: 0,
                burned: 0,
                paused: false,
                frozen: std::collections::BTreeSet::new(),
                registered_at: 0,
            };
            if s.assets.insert(ga.id, info).is_some() {
                return Err(StateError::DuplicateAsset);
            }
        }
        for (id, asset, amount) in &g.alloc {
            let e = s.balances.entry((*id, *asset)).or_insert(0);
            *e = e.saturating_add(*amount);
            if let Some(info) = s.assets.get_mut(asset) {
                info.supply = info.supply.saturating_add(*amount);
            }
        }
        // U4.b: a genesis-bound fee policy is applied here, before any config can.
        if let Some(f) = &g.fee {
            s.fee_micro = f.micro;
            s.fee_from = f.from_height;
            if let Some(a) = f.asset {
                s.fee_asset = a;
            }
        }
        // X1: an issuer key must never be able to pause the chain's fee path.
        if let Some(info) = s.assets.get(&s.fee_asset) {
            if info.policy.pausable || info.policy.freezable {
                return Err(StateError::BadFeeAssetPolicy);
            }
        }
        s.pool.seal_anchor(); // genesis anchor: the empty-tree root
        Ok(s)
    }

    pub fn balance(&self, id: &AccountId, asset: &AssetId) -> Amount {
        *self.balances.get(&(*id, *asset)).unwrap_or(&0)
    }

    /// Apply one block. Block-level violations are hard errors; per-tx failures are
    /// receipts (the "rejected by consensus" the demo shows).
    pub fn apply_block(&mut self, height: u64, time: Timestamp, txs: &[SignedTx]) -> Result<Vec<Receipt>, StateError> {
        self.apply_block_verified(height, time, txs, None)
    }

    /// HK-R5.2: `apply_block` with optional PRECOMPUTED envelope-signature verdicts
    /// (`verify_envelope`, one per tx, same order). The pure Lamport verification is
    /// the bulk of a fat transparent block's apply cost and is order-free, so the
    /// node runs it in parallel OUTSIDE the state lock and hands the verdicts in;
    /// the state-dependent checks (account, nonce, auth-commit binding) and the
    /// ratchet stay strictly ordered here. `None` = verify inline (identical to the
    /// historical behavior, and what single-tx callers and tests use).
    pub fn apply_block_verified(
        &mut self,
        height: u64,
        time: Timestamp,
        txs: &[SignedTx],
        sig_verdicts: Option<&[bool]>,
    ) -> Result<Vec<Receipt>, StateError> {
        if height != self.height + 1 {
            return Err(StateError::BadHeight);
        }
        if time < self.time {
            return Err(StateError::TimeBackwards);
        }
        if let Some(v) = sig_verdicts {
            if v.len() != txs.len() {
                return Err(StateError::BadHeight); // caller bug — refuse rather than misattribute
            }
        }
        self.height = height;
        self.time = time;
        let mut receipts = Vec::with_capacity(txs.len());
        for (i, stx) in txs.iter().enumerate() {
            let pre = sig_verdicts.map(|v| v[i]);
            let result = self.apply_tx_at(stx, pre).map_err(|e| e.to_string());
            receipts.push(Receipt { index: i, result });
        }
        // Block end: this block's pool root becomes a spendable anchor (dedup + window),
        // and any aggregation coverage expires with the block. P6: every pool seals.
        self.pool.seal_anchor();
        for p in self.pools.values_mut() {
            p.seal_anchor();
        }
        self.agg_cover.clear();
        Ok(receipts)
    }

    /// P2.3: install this block's aggregation coverage (call BEFORE `apply_block`; the
    /// node does this only after the batch's aggregate STARK verified).
    pub fn set_block_coverage(&mut self, cover: std::collections::BTreeSet<[u8; 32]>) {
        self.agg_cover = cover;
    }

    /// Verify envelope (account, nonce, auth commitment, Lamport signature), then
    /// dispatch. Ratchets the account ONLY on success.
    pub fn apply_tx(&mut self, stx: &SignedTx) -> Result<Vec<Event>, StateError> {
        self.apply_tx_at(stx, None)
    }

    /// HK-R5.2: the pure, state-free part of envelope verification — signing digest +
    /// Lamport signature over the tx's OWN fields. Safe to evaluate in parallel for a
    /// whole block; the binding of the key to the account (`auth_commit`) remains a
    /// state-dependent check inside `apply_tx_at`, so precomputing this changes no
    /// outcome, only where the CPU time is spent.
    pub fn verify_envelope(stx: &SignedTx) -> bool {
        match signing_digest(&stx.payload, &stx.sender, stx.nonce, &stx.next_auth) {
            Some(digest) => lamport::verify(&stx.lamport_pk, &digest, &stx.sig).is_ok(),
            None => false,
        }
    }

    /// `apply_tx` with an optional precomputed `verify_envelope` verdict. Check order
    /// is IDENTICAL to the historical inline path (account → nonce → auth-commit →
    /// signature), so the success set and every receipt are byte-for-byte the same
    /// whether verdicts were precomputed or not — determinism across the fleet does
    /// not depend on which path a node took.
    fn apply_tx_at(&mut self, stx: &SignedTx, pre_sig: Option<bool>) -> Result<Vec<Event>, StateError> {
        let acc = self.accounts.get(&stx.sender).ok_or(StateError::UnknownAccount)?;
        if stx.nonce != acc.nonce {
            return Err(StateError::BadNonce { expected: acc.nonce, got: stx.nonce });
        }
        if lamport::pk_commit(&stx.lamport_pk) != acc.auth_commit.0 {
            return Err(StateError::AuthMismatch);
        }
        let sig_ok = match pre_sig {
            Some(v) => v,
            None => Self::verify_envelope(stx),
        };
        if !sig_ok {
            // Preserve the historical error split: an unencodable payload was Encode,
            // a bad signature was BadSignature. `verify_envelope` folds both into
            // `false`; distinguish them again here (cheap — digest only).
            if signing_digest(&stx.payload, &stx.sender, stx.nonce, &stx.next_auth).is_none() {
                return Err(StateError::Encode);
            }
            return Err(StateError::BadSignature);
        }

        // U4: flat envelope fee — charged FIRST (so the tx's own spend sees the
        // post-fee balance), refunded in full if dispatch refuses (a refused tx
        // never moves money — the existing atomicity contract holds). Burned on
        // success: debited, never credited anywhere.
        // X1: the fee asset is a genesis fact (`fee_asset`); the fee leg is a protocol
        // movement, not an issuer-controlled one — no asset gate here (docs §2).
        let fee = if self.height >= self.fee_from { self.fee_micro } else { 0 };
        let fee_asset = self.fee_asset;
        if fee > 0 {
            let have = self.balance(&stx.sender, &fee_asset);
            if have < fee {
                return Err(StateError::InsufficientFee { have, need: fee });
            }
            self.debit(&stx.sender, &fee_asset, fee).expect("balance checked above");
        }

        let events = match self.dispatch(&stx.sender, &stx.payload) {
            Ok(ev) => ev,
            Err(e) => {
                if fee > 0 {
                    // Every dispatch arm checks before it mutates, so a refusal left
                    // the state untouched — refunding the fee restores it exactly.
                    self.credit(&stx.sender, &fee_asset, fee);
                }
                return Err(e);
            }
        };
        if fee > 0 {
            self.fees_burned = self.fees_burned.saturating_add(fee);
        }

        // Ratchet (the leaf-index=nonce discipline, plan §3.3): key consumed, next committed.
        let acc = self.accounts.get_mut(&stx.sender).expect("checked above");
        acc.auth_commit = stx.next_auth;
        acc.nonce += 1;
        Ok(events)
    }

    fn dispatch(&mut self, sender: &AccountId, tx: &Tx) -> Result<Vec<Event>, StateError> {
        match tx {
            Tx::Transfer { to, asset, amount } => self.do_transfer(sender, to, asset, *amount),
            Tx::AccountCreate { id, auth_commit, asset, amount } => {
                self.do_account_create(sender, id, auth_commit, asset, *amount)
            }
            Tx::MandateCreate { id, parent, holder, asset, rate_per_sec, buffer_max, per_tx_max, initial_buffer, expiry, tier } => {
                self.do_mandate_create(sender, *id, *parent, *holder, *asset, *rate_per_sec, *buffer_max, *per_tx_max, *initial_buffer, *expiry, *tier)
            }
            Tx::MandateSpend { leaf, to, amount } => self.do_mandate_spend(sender, leaf, to, *amount),
            Tx::MandateRevoke { target } => self.do_mandate_revoke(sender, target),
            Tx::ChannelOpen { id, mandate, payee, asset, tip, unit_price, max_steps, expiry } => {
                self.do_channel_open(sender, *id, *mandate, *payee, *asset, *tip, *unit_price, *max_steps, *expiry)
            }
            Tx::ChannelSettle { id, word, step } => self.do_channel_settle(id, word, *step),
            Tx::ChannelRefund { id } => self.do_channel_refund(sender, id),
            Tx::MintToPool { asset, value, commitment, proof, .. } => {
                self.do_mint_to_pool(sender, asset, *value, commitment, proof)
            }
            Tx::ShieldedSpend {
                anchor, nullifier, out_commitment, out2_commitment, fee, credit, mandate,
                proof, ..
            } => self.do_shielded_spend(
                sender, anchor, nullifier, out_commitment, out2_commitment, *fee, credit,
                mandate, proof,
            ),
            Tx::AssetRegister { asset, symbol, decimals, policy } => {
                self.do_asset_register(sender, asset, symbol, *decimals, policy)
            }
            Tx::AssetMint { asset, to, amount } => self.do_asset_mint(sender, asset, to, *amount),
            Tx::AssetBurn { asset, amount, destination } => {
                self.do_asset_burn(sender, asset, *amount, destination)
            }
            Tx::AssetFreeze { asset, account, frozen } => {
                self.do_asset_freeze(sender, asset, account, *frozen)
            }
            Tx::AssetPause { asset, paused } => self.do_asset_pause(sender, asset, *paused),
        }
    }

    // ---- X1: the asset gate (docs/X1-ISSUED-ASSETS.md §2) ----

    /// The one check every movement of a REGISTERED asset passes: refused while the
    /// asset is paused, refused when the account the money leaves or the account it
    /// reaches is frozen. Unregistered assets have no issuer and pass untouched —
    /// the pre-X1 behaviour, byte for byte.
    fn asset_gate(
        &self,
        asset: &AssetId,
        from: Option<&AccountId>,
        to: Option<&AccountId>,
    ) -> Result<(), StateError> {
        if let Some(info) = self.assets.get(asset) {
            if info.paused {
                return Err(StateError::AssetPaused);
            }
            if from.is_some_and(|a| info.frozen.contains(a)) || to.is_some_and(|a| info.frozen.contains(a)) {
                return Err(StateError::AccountFrozen);
            }
        }
        Ok(())
    }

    /// The registered entry an ISSUER-ONLY verb acts on: known asset, sender is the
    /// issuer, the policy allows the verb. (Pause/freeze are allowed while paused —
    /// an issuer must be able to unpause.)
    fn issuer_entry(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        allowed: impl Fn(&AssetPolicy) -> bool,
    ) -> Result<&mut AssetInfo, StateError> {
        let info = self.assets.get_mut(asset).ok_or(StateError::UnknownAsset)?;
        if info.issuer != *sender {
            return Err(StateError::NotIssuer);
        }
        if !allowed(&info.policy) {
            return Err(StateError::PolicyForbids);
        }
        Ok(info)
    }

    fn do_asset_register(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        symbol: &str,
        decimals: u8,
        policy: &AssetPolicy,
    ) -> Result<Vec<Event>, StateError> {
        if !valid_symbol(symbol) {
            return Err(StateError::BadSymbol);
        }
        if decimals > MAX_DECIMALS {
            return Err(StateError::BadDecimals);
        }
        if *asset != derive_asset_id(sender, symbol) {
            return Err(StateError::AssetIdMismatch);
        }
        if self.assets.contains_key(asset) {
            return Err(StateError::AssetExists);
        }
        // A runtime registration can never claim the fee asset (its id has no
        // (issuer, symbol) preimage), so BadFeeAssetPolicy is a genesis-only check.
        // Pre-existing balances under this id are impossible for the same reason.
        self.assets.insert(
            *asset,
            AssetInfo {
                symbol: symbol.to_string(),
                decimals,
                issuer: *sender,
                policy: *policy,
                supply: 0,
                burned: 0,
                paused: false,
                frozen: std::collections::BTreeSet::new(),
                registered_at: self.height,
            },
        );
        Ok(vec![Event::AssetRegistered { asset: *asset, issuer: *sender, symbol: symbol.to_string() }])
    }

    fn do_asset_mint(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        to: &AccountId,
        amount: Amount,
    ) -> Result<Vec<Event>, StateError> {
        if amount == 0 {
            return Err(StateError::ZeroAmount);
        }
        {
            let info = self.issuer_entry(sender, asset, |p| p.mintable)?;
            info.supply.checked_add(amount).ok_or(StateError::Overflow)?;
        }
        self.asset_gate(asset, None, Some(to))?;
        let info = self.assets.get_mut(asset).expect("checked above");
        info.supply += amount;
        self.credit(to, asset, amount);
        Ok(vec![Event::AssetMinted { asset: *asset, to: *to, amount }])
    }

    fn do_asset_burn(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        amount: Amount,
        destination: &[u8],
    ) -> Result<Vec<Event>, StateError> {
        if amount == 0 {
            return Err(StateError::ZeroAmount);
        }
        if destination.len() > MAX_BURN_DESTINATION {
            return Err(StateError::BurnDestinationTooLong);
        }
        if !self.assets.contains_key(asset) {
            return Err(StateError::UnknownAsset);
        }
        self.asset_gate(asset, Some(sender), None)?;
        self.debit(sender, asset, amount)?;
        let info = self.assets.get_mut(asset).expect("checked above");
        info.burned = info.burned.saturating_add(amount);
        Ok(vec![Event::AssetBurned {
            asset: *asset,
            from: *sender,
            amount,
            destination: destination.to_vec(),
        }])
    }

    fn do_asset_freeze(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        account: &AccountId,
        frozen: bool,
    ) -> Result<Vec<Event>, StateError> {
        let info = self.issuer_entry(sender, asset, |p| p.freezable)?;
        if frozen {
            info.frozen.insert(*account);
        } else {
            info.frozen.remove(account);
        }
        Ok(vec![Event::AssetFrozen { asset: *asset, account: *account, frozen }])
    }

    fn do_asset_pause(
        &mut self,
        sender: &AccountId,
        asset: &AssetId,
        paused: bool,
    ) -> Result<Vec<Event>, StateError> {
        let info = self.issuer_entry(sender, asset, |p| p.pausable)?;
        info.paused = paused;
        Ok(vec![Event::AssetPaused { asset: *asset, paused }])
    }

    // ---- balances ----

    fn debit(&mut self, id: &AccountId, asset: &AssetId, amount: Amount) -> Result<(), StateError> {
        let have = self.balance(id, asset);
        if have < amount {
            return Err(StateError::InsufficientBalance { have, need: amount });
        }
        self.balances.insert((*id, *asset), have - amount);
        Ok(())
    }

    fn credit(&mut self, id: &AccountId, asset: &AssetId, amount: Amount) {
        let e = self.balances.entry((*id, *asset)).or_insert(0);
        *e = e.saturating_add(amount);
    }

    fn do_transfer(&mut self, from: &AccountId, to: &AccountId, asset: &AssetId, amount: Amount) -> Result<Vec<Event>, StateError> {
        if amount == 0 {
            return Err(StateError::ZeroAmount);
        }
        self.asset_gate(asset, Some(from), Some(to))?; // X1
        self.debit(from, asset, amount)?;
        self.credit(to, asset, amount);
        Ok(vec![Event::Transferred { from: *from, to: *to, asset: *asset, amount }])
    }

    /// U1: runtime account creation. The id is DERIVED from the auth commitment
    /// (`H(DOM_ACCOUNT_ID ‖ auth_commit)`) — permissionless, squat-proof: only whoever
    /// holds the key material behind `auth_commit` can produce a matching id, and an
    /// existing account (genesis-named or derived) can never be overwritten. The SENDER
    /// pays the opening balance from its own funds (`amount` may be 0); check order
    /// mirrors the rest of the state machine — structural refusals before money moves,
    /// so a failed create never debits.
    fn do_account_create(
        &mut self,
        sender: &AccountId,
        id: &AccountId,
        auth_commit: &H256,
        asset: &AssetId,
        amount: Amount,
    ) -> Result<Vec<Event>, StateError> {
        let derived = H256(shake256_32(DOM_ACCOUNT_ID, &[&auth_commit.0]));
        if *id != derived {
            return Err(StateError::AccountIdMismatch);
        }
        if self.accounts.contains_key(id) {
            return Err(StateError::AccountExists);
        }
        if amount > 0 {
            self.asset_gate(asset, Some(sender), Some(id))?; // X1: the funding leg moves money
            self.debit(sender, asset, amount)?;
        }
        self.accounts.insert(*id, Account { auth_commit: *auth_commit, nonce: 0 });
        if amount > 0 {
            self.credit(id, asset, amount);
        }
        Ok(vec![Event::AccountCreated { id: *id, creator: *sender, asset: *asset, funded: amount }])
    }

    // ---- mandates ----

    fn holder_of(&self, id: &MandateId) -> Result<AccountId, StateError> {
        let node = self.mandates.get(id).ok_or(StateError::UnknownMandate)?;
        let bytes: [u8; 32] = node.holder_key.as_slice().try_into().map_err(|_| StateError::UnknownMandate)?;
        Ok(H256(bytes))
    }

    /// R17 (reported 2026-10-06): the sink-side half of the asset rule — `leaf` MUST
    /// denominate the same asset as `root`, the node whose holder funds the tree
    /// (`root_funding`). The create rule makes this true by construction from the
    /// activation height on; the sinks re-check it so a cross-asset tree built BEFORE
    /// the height (accepted then, replayed forever) can no longer draw on the funder.
    /// Read-only, ungated: every caller tests `self.height >= self.mandate_asset_from`
    /// in the open, as the other activation reads do.
    fn check_mandate_asset_bound(&self, leaf: &MandateId, root: &MandateId) -> Result<(), StateError> {
        let leaf_asset = self.mandates.get(leaf).ok_or(StateError::UnknownMandate)?.asset;
        let root_asset = self.mandates.get(root).ok_or(StateError::UnknownMandate)?.asset;
        if leaf_asset != root_asset {
            return Err(StateError::MandateAssetMismatch);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn do_mandate_create(
        &mut self, sender: &AccountId, id: MandateId, parent: Option<MandateId>, holder: AccountId,
        asset: AssetId, rate_per_sec: Amount, buffer_max: Amount, per_tx_max: Amount,
        initial_buffer: Amount, expiry: Timestamp, tier: u8,
    ) -> Result<Vec<Event>, StateError> {
        if self.mandates.get(&id).is_some() {
            return Err(StateError::DuplicateMandate);
        }
        // R17: from `mandate_asset_from` the tree is single-asset by construction.
        // `self.height` is the block being applied (as `fee_from` reads it).
        let asset_bound = self.height >= self.mandate_asset_from;
        if let Some(p) = parent {
            // Child creation is a PARENT-holder act (delegation, plan §5.1).
            if self.holder_of(&p)? != *sender {
                return Err(StateError::NotHolder);
            }
            // R17 (reported 2026-10-06): the child MUST carry the parent's asset. The
            // typed refusal is decided HERE so the receipt is `MandateAssetMismatch`;
            // `insert_asset_bound` below re-states the same rule as the tree crate's
            // reference semantics (it cannot newly fail after this check).
            if asset_bound && self.mandates.get(&p).ok_or(StateError::UnknownMandate)?.asset != asset {
                return Err(StateError::MandateAssetMismatch);
            }
        }
        let node = MandateNode {
            id,
            parent,
            holder_key: holder.0.to_vec(),
            scheme: SigScheme::LamportRatchetV0,
            asset,
            rate_per_sec,
            buffer_max,
            per_tx_max,
            expiry,
            revoked: false,
            buffer: initial_buffer.min(buffer_max),
            last_accrual: self.time,
            tier,
        };
        // Attenuation (expiry/per_tx narrowing); from the R17 height also the asset rule.
        // Two entry points, not a flag: pre-activation replay runs the pre-R17 bytes.
        if asset_bound {
            self.mandates.insert_asset_bound(node)?;
        } else {
            self.mandates.insert(node)?;
        }
        if parent.is_none() {
            // Root: the creator is the funding account for the whole tree, and `holder` is
            // whatever the payload named — the two are not checked against each other
            // (HR-5). A root held by another account is authorized by that holder alone;
            // the funder has no verb over it until a funder-side revoke lands as a
            // consensus change. `hk_getMandate` shows both.
            self.root_funding.insert(id, *sender);
        }
        Ok(vec![Event::MandateCreated { id }])
    }

    fn do_mandate_spend(&mut self, sender: &AccountId, leaf: &MandateId, to: &AccountId, amount: Amount) -> Result<Vec<Event>, StateError> {
        if amount == 0 {
            return Err(StateError::ZeroAmount);
        }
        if self.holder_of(leaf)? != *sender {
            return Err(StateError::NotHolder);
        }
        let asset = self.mandates.get(leaf).ok_or(StateError::UnknownMandate)?.asset;
        let root = self.mandates.root_of(leaf)?;
        let funder = *self.root_funding.get(&root).ok_or(StateError::UnknownMandate)?;
        // R17 (reported 2026-10-06), belt and braces at the sink: the funder is debited
        // in the LEAF's asset, so the leaf's asset MUST be the root's — the one the
        // funder actually delegated. Catches a cross-asset tree built before the
        // activation height, which the create rule above never saw.
        if self.height >= self.mandate_asset_from {
            self.check_mandate_asset_bound(leaf, &root)?;
        }
        // Ordering: mandate AUTHORIZATION verdict first (read-only check), then the
        // settlement-layer checks (X1 asset gate — the ROOT funder is the payer —
        // then balance), then the mutating spend + fund movement.
        self.mandates.check(leaf, amount, self.time)?;
        self.asset_gate(&asset, Some(&funder), Some(to))?;
        let have = self.balance(&funder, &asset);
        if have < amount {
            return Err(StateError::InsufficientBalance { have, need: amount });
        }
        self.mandates.spend(leaf, amount, self.time)?;
        self.debit(&funder, &asset, amount).expect("balance checked above");
        self.credit(to, &asset, amount);
        Ok(vec![Event::MandateSpent { leaf: *leaf, to: *to, amount }])
    }

    fn do_mandate_revoke(&mut self, sender: &AccountId, target: &MandateId) -> Result<Vec<Event>, StateError> {
        let node = self.mandates.get(target).ok_or(StateError::UnknownMandate)?;
        let authorizer = match node.parent {
            Some(p) => self.holder_of(&p)?, // parent holder kills a child
            None => self.holder_of(target)?, // root holder kills the whole tree
        };
        if authorizer != *sender {
            return Err(StateError::NotHolder);
        }
        self.mandates.revoke(target)?;
        Ok(vec![Event::MandateRevoked { id: *target }])
    }

    // ---- channels ----

    pub fn derive_channel_id(payer: &AccountId, payee: &AccountId, tip: &H256, nonce: u64) -> ChannelId {
        H256(shake256_32(DOM_CHANNEL_ID, &[&payer.0, &payee.0, &tip.0, &nonce.to_le_bytes()]))
    }

    #[allow(clippy::too_many_arguments)]
    fn do_channel_open(
        &mut self, sender: &AccountId, id: ChannelId, mandate: MandateId, payee: AccountId,
        asset: AssetId, tip: H256, unit_price: Amount, max_steps: u32, expiry: Timestamp,
    ) -> Result<Vec<Event>, StateError> {
        if self.channels.contains_key(&id) {
            return Err(StateError::DuplicateChannel);
        }
        if unit_price == 0 || max_steps == 0 {
            return Err(StateError::ZeroAmount);
        }
        // R18 (reported 2026-10-04): from `payword_cap_from` a channel is at most
        // `MAX_CHANNEL_STEPS` long. Structural, so it sits with the zero check — before
        // the holder, nonce and mandate reads, before any money moves. `self.height` is
        // the block being applied (as `fee_from` reads it); below the height the branch
        // is never taken and the bytes are v0.19.6's.
        if self.height >= self.payword_cap_from && max_steps as u64 > MAX_CHANNEL_STEPS {
            return Err(StateError::ChannelTooLong { max_steps: max_steps as u64, max: MAX_CHANNEL_STEPS });
        }
        if self.holder_of(&mandate)? != *sender {
            return Err(StateError::NotHolder);
        }
        let nonce = self.accounts.get(sender).ok_or(StateError::UnknownAccount)?.nonce;
        if Self::derive_channel_id(sender, &payee, &tip, nonce) != id {
            return Err(StateError::ChannelIdMismatch);
        }
        let deposit = unit_price.checked_mul(max_steps as Amount).ok_or(StateError::Overflow)?;
        let m_asset = self.mandates.get(&mandate).ok_or(StateError::UnknownMandate)?.asset;
        if m_asset != asset {
            return Err(StateError::UnknownMandate);
        }
        let root = self.mandates.root_of(&mandate)?;
        let funder = *self.root_funding.get(&root).ok_or(StateError::UnknownMandate)?;
        // R17: the escrow leaves the ROOT's funder in the channel's asset (= the leaf's,
        // checked just above), so the leaf's asset MUST be the root's — same sink rule
        // as MandateSpend.
        if self.height >= self.mandate_asset_from {
            self.check_mandate_asset_bound(&mandate, &root)?;
        }
        // Same ordering as MandateSpend: authorization before settlement.
        self.mandates.check(&mandate, deposit, self.time)?;
        self.asset_gate(&asset, Some(&funder), None)?; // X1: escrow leaves the funder
        let have = self.balance(&funder, &asset);
        if have < deposit {
            return Err(StateError::InsufficientBalance { have, need: deposit });
        }
        // The mandate ancestor walk happens HERE, once, at funding (plan §6).
        self.mandates.spend(&mandate, deposit, self.time)?;
        self.debit(&funder, &asset, deposit).expect("balance checked above");
        self.channels.insert(id, Channel {
            state: ChannelState {
                id,
                payer: *sender,
                payee,
                asset,
                mandate,
                tip,
                unit_price,
                max_steps: max_steps as u64,
                highest_step_settled: 0,
                expiry,
            },
            escrow_remaining: deposit,
            refunded: false,
        });
        Ok(vec![Event::ChannelOpened { id, escrow: deposit }])
    }

    fn do_channel_settle(&mut self, id: &ChannelId, word: &H256, step: u32) -> Result<Vec<Event>, StateError> {
        // Read-only checks first (X1: the gate needs `&self` while the channel is
        // borrowed immutably), then the mutation under a fresh borrow.
        let (paid, payee, asset) = {
            let ch = self.channels.get(id).ok_or(StateError::UnknownChannel)?;
            if ch.refunded {
                return Err(StateError::ChannelRefunded);
            }
            let prev = ch.state.highest_step_settled;
            if step as u64 <= prev || step as u64 > ch.state.max_steps {
                return Err(StateError::BadStep);
            }
            let newly = step as u64 - prev;
            // R18 (reported 2026-10-04): from `payword_cap_from` the delta is capped, and
            // the refusal is decided HERE — before `verify_settlement` hashes a single
            // link (a garbage word with an over-cap delta is refused as
            // `SettleDeltaTooLarge`, never as `BadSettlement`: the tests prove the
            // order). `newly` is the number `State::settle_delta` hands the client-side
            // mirrors, so admission, proposing and consensus agree on it. Below the
            // height the branch is never taken; computing `newly` first is pure
            // arithmetic, so the bytes are v0.19.6's.
            if self.height >= self.payword_cap_from && newly > MAX_SETTLE_DELTA {
                return Err(StateError::SettleDeltaTooLarge { delta: newly, max: MAX_SETTLE_DELTA });
            }
            if !payword::verify_settlement(ch.state.tip.0, word.0, step) {
                return Err(StateError::BadSettlement);
            }
            let paid = ch.state.unit_price.checked_mul(newly as Amount).ok_or(StateError::Overflow)?;
            (paid, ch.state.payee, ch.state.asset)
        };
        self.asset_gate(&asset, None, Some(&payee))?; // X1: escrow reaches the payee
        // Escrow always covers: deposit = unit_price × max_steps and step ≤ max_steps.
        let ch = self.channels.get_mut(id).expect("checked above");
        ch.state.highest_step_settled = step as u64;
        ch.escrow_remaining -= paid;
        self.credit(&payee, &asset, paid);
        Ok(vec![Event::ChannelSettled { id: *id, upto_step: step, paid }])
    }

    /// R18: the delta a `ChannelSettle { id, step }` would claim if it were applied to
    /// THIS state — `step − highest_step_settled` when the channel is open and
    /// `highest < step ≤ max_steps` (the `prev` arithmetic of `do_channel_settle`, the
    /// number `MAX_SETTLE_DELTA` bounds from `payword_cap_from`); `None` when the handler
    /// would refuse before hashing anything (unknown or refunded channel, a stale or
    /// over-max step). The client-side mirror of the CAP reads it — the mempool's
    /// admission check (`hk-node/src/mempool.rs`) — so it and consensus agree on the
    /// number; apply itself never consults it. Read-only, ungated: it answers on both
    /// sides of the height, because a client refuses by it everywhere, at once. For the
    /// COST of a settle (what the verifier hashes) see [`State::settle_links`].
    pub fn settle_delta(&self, id: &ChannelId, step: u32) -> Option<u64> {
        let ch = self.channels.get(id)?;
        if ch.refunded {
            return None;
        }
        let prev = ch.state.highest_step_settled;
        if step as u64 <= prev || step as u64 > ch.state.max_steps {
            return None;
        }
        Some(step as u64 - prev)
    }

    /// R18: the SHAKE-256 links `do_channel_settle` would make the chain hash for a
    /// `ChannelSettle { id, step }` applied to THIS state — with today's from-the-tip
    /// verifier that is `step` itself whenever [`settle_delta`](Self::settle_delta) is
    /// `Some` (a stale, over-max, unknown or refunded settle costs nothing: it is refused
    /// first; from `payword_cap_from` so is an over-cap delta). The proposer's per-block
    /// link budget (`hk-node/src/state.rs`) sums this, not the delta: the delta is what
    /// consensus caps, the links are what the fleet pays. When the incremental path lands
    /// (verify from the last settled word) this collapses to the delta and the budget
    /// follows without a client change.
    pub fn settle_links(&self, id: &ChannelId, step: u32) -> Option<u64> {
        self.settle_delta(id, step).map(|_| step as u64)
    }

    fn do_channel_refund(&mut self, sender: &AccountId, id: &ChannelId) -> Result<Vec<Event>, StateError> {
        let (amount, payer, asset) = {
            let ch = self.channels.get(id).ok_or(StateError::UnknownChannel)?;
            if ch.refunded {
                return Err(StateError::ChannelRefunded);
            }
            if ch.state.payer != *sender {
                return Err(StateError::NotHolder);
            }
            if self.time < ch.state.expiry {
                return Err(StateError::NotExpired);
            }
            (ch.escrow_remaining, ch.state.payer, ch.state.asset)
        };
        self.asset_gate(&asset, None, Some(&payer))?; // X1: escrow returns to the payer
        let ch = self.channels.get_mut(id).expect("checked above");
        ch.escrow_remaining = 0;
        ch.refunded = true;
        self.credit(&payer, &asset, amount);
        Ok(vec![Event::ChannelRefunded { id: *id, amount }])
    }

    // ---- shielded pool (P2.0 — docs/P2-BUILD-PLAN.md WS1) ----

    /// P6: the pool a SHIELD of `asset` goes to. The legacy pool takes its pinned asset
    /// (or the first asset ever, when unpinned) — v1 behaviour byte for byte. Any other
    /// asset gets its own pool from `multi_pool_from` on; before that the v1 refusal.
    /// Pure routing — eligibility (registered + `pool_eligible`) is checked by the caller.
    pub fn pool_key_of_asset(&self, asset: &AssetId) -> Result<PoolKey, StateError> {
        match self.pool.asset {
            None => Ok(PoolKey::Legacy),
            Some(a) if a == *asset => Ok(PoolKey::Legacy),
            Some(_) => {
                // `self.height` is the block being applied (as `fee_from` reads it).
                if self.height >= self.multi_pool_from || self.pools.contains_key(asset) {
                    Ok(PoolKey::Asset(*asset))
                } else {
                    Err(StateError::PoolAssetMismatch)
                }
            }
        }
    }

    /// P6: the pool a SPEND under `anchor` acts on — the one whose recent anchors carry
    /// it. Non-empty roots are unique across pools (every commitment carries note
    /// randomness) and an empty tree has nothing to spend, so this is unambiguous.
    pub fn pool_key_of_anchor(&self, anchor: &H256) -> Option<PoolKey> {
        if self.pool.is_recent_anchor(&anchor.0) {
            return Some(PoolKey::Legacy);
        }
        self.pools
            .iter()
            .find(|(_, p)| p.is_recent_anchor(&anchor.0))
            .map(|(a, _)| PoolKey::Asset(*a))
    }

    /// The pool behind a key (`None` only for an `Asset` key with no pool yet).
    pub fn pool_ref(&self, key: PoolKey) -> Option<&PoolState> {
        match key {
            PoolKey::Legacy => Some(&self.pool),
            PoolKey::Asset(a) => self.pools.get(&a),
        }
    }

    /// The asset a pool's notes denominate: the legacy pool's pinned asset (None until
    /// the first shield), or the per-asset pool's asset.
    pub fn pool_asset(&self, key: PoolKey) -> Option<AssetId> {
        match key {
            PoolKey::Legacy => self.pool.asset,
            PoolKey::Asset(a) => Some(a),
        }
    }

    /// Every pool: the legacy one first, then per asset (BTree order).
    pub fn pools_iter(&self) -> impl Iterator<Item = (PoolKey, &PoolState)> {
        std::iter::once((PoolKey::Legacy, &self.pool))
            .chain(self.pools.iter().map(|(a, p)| (PoolKey::Asset(*a), p)))
    }

    /// Σ shielded of `asset` across every pool that denominates it.
    pub fn shielded_of(&self, asset: &AssetId) -> Amount {
        let mut total: Amount = 0;
        if self.pool.asset == Some(*asset) {
            total = total.saturating_add(self.pool.total_shielded);
        }
        if let Some(p) = self.pools.get(asset) {
            total = total.saturating_add(p.total_shielded);
        }
        total
    }

    /// SHIELD: debit `value` transparently, admit `commitment` to the tree. The mint proof
    /// guarantees the commitment opens to exactly `value` (inflation guard) — owner, rho,
    /// rcm never touch the chain.
    fn do_mint_to_pool(
        &mut self, sender: &AccountId, asset: &AssetId, value: Amount, commitment: &H256, proof: &[u8],
    ) -> Result<Vec<Event>, StateError> {
        if value == 0 {
            return Err(StateError::ZeroAmount);
        }
        if value > u64::MAX as Amount {
            return Err(StateError::PoolValueRange); // note values are u64 in-circuit
        }
        // X1/X5: a registered asset enters a pool only if its issuer allowed it
        // (a note is unreachable by freeze — that is the point), and never while
        // paused or from a frozen account. P6: the pool is chosen by asset below.
        if let Some(info) = self.assets.get(asset) {
            if !info.policy.pool_eligible {
                return Err(StateError::NotPoolEligible);
            }
        }
        self.asset_gate(asset, Some(sender), None)?;
        // P6: which pool. A per-asset pool exists only for a registered, pool-eligible
        // asset (X5); the legacy pool keeps its v1 rules below.
        let key = self.pool_key_of_asset(asset)?;
        if let PoolKey::Asset(_) = key {
            match self.assets.get(asset) {
                Some(info) if info.policy.pool_eligible => {}
                _ => return Err(StateError::NotPoolEligible),
            }
        }
        if self.pool_ref(key).is_some_and(|p| p.tree.is_full()) {
            return Err(StateError::PoolFull);
        }
        let expected = expected_mint_public(commitment, value);
        // P2.3: a PROOF-LESS tx rides on the block's verified aggregate (coverage);
        // otherwise the per-proof path verifies as always (the legal fallback).
        let ok = if proof.is_empty() {
            let pb = bincode::serialize(&expected).unwrap_or_default();
            self.agg_cover.contains(&pool::cover_key(KIND_MINT, &pb))
        } else {
            self.verifier.verify_mint(proof, &expected)
        };
        if !ok {
            return Err(StateError::PoolProofInvalid);
        }
        self.debit(sender, asset, value)?; // last fallible step — a failed tx mutates nothing
        let version = self.pool.version;
        let pool = match key {
            PoolKey::Legacy => &mut self.pool,
            PoolKey::Asset(a) => self.pools.entry(a).or_insert_with(|| {
                // A new per-asset pool starts on the current circuit version with its
                // empty root sealed as the first anchor (as the legacy pool does at genesis).
                let mut p = PoolState::default();
                p.version = version;
                p.asset = Some(a);
                p.seal_anchor();
                p
            }),
        };
        pool.asset.get_or_insert(*asset);
        pool.tree.append(commitment.0).expect("capacity checked above");
        pool.total_shielded = pool.total_shielded.saturating_add(value);
        Ok(vec![Event::PoolMinted { commitment: *commitment, value }])
    }

    /// SHIELDED SPEND: the envelope's sender is just the RELAYER — authority comes from
    /// the proof (membership under `anchor`, fresh `nullifier`, value conservation) and
    /// the in-proof tx_binding pins the transparent effects (credit, fee) against
    /// malleability — and only those: see `Tx::ShieldedSpend` for what the owner's signature
    /// does not cover (M-1). Verified against the public inputs THE CHAIN derives, never the tx's
    /// claim of them.
    #[allow(clippy::too_many_arguments)]
    fn do_shielded_spend(
        &mut self, sender: &AccountId, anchor: &H256, nullifier: &H256, out_commitment: &H256,
        out2_commitment: &H256, fee: Amount, credit: &Option<AccountId>,
        mandate: &Option<MandateId>, proof: &[u8],
    ) -> Result<Vec<Event>, StateError> {
        if fee > u64::MAX as Amount {
            return Err(StateError::PoolValueRange);
        }
        if fee > 0 && credit.is_none() {
            return Err(StateError::PoolFeeNeedsCredit);
        }
        // P2.4 public skeleton: a mandate-bound spend is an UNSHIELD whose public amount
        // (the fee) clears the whole MandateTree ancestor chain. Authorization is the
        // ENVELOPE (the relayer must be the leaf holder) — the proof still carries the
        // note authority; the mandate adds the org's consensus-enforced cap on top.
        if let Some(m) = mandate {
            if fee == 0 {
                return Err(StateError::ZeroAmount); // the mandate must govern something
            }
            if self.holder_of(m)? != *sender {
                return Err(StateError::NotHolder);
            }
            self.mandates.check(m, fee, self.time)?; // read-only; the iconic receipt
        }
        // P6: the pool is the one whose recent anchors carry `anchor` (the legacy pool
        // first — v1 behaviour); no pool knows it → unknown anchor, as before.
        let key = self.pool_key_of_anchor(anchor).ok_or(StateError::PoolUnknownAnchor)?;
        // A fee pays out in the pool's asset (no asset → nothing was ever minted).
        let asset = match (fee > 0, self.pool_asset(key)) {
            (true, None) => return Err(StateError::PoolAssetMismatch),
            (_, a) => a,
        };
        // R17 (reported 2026-10-06): the mandate caps the fee in ITS asset, so the
        // leaf, its root and the pool the note lives in MUST all denominate the same
        // asset — otherwise a USDC envelope was being drawn down in HKT units (no
        // funder debit here: this sink is cap accounting only, and it still has to be
        // in the right unit). Checked BEFORE the proof: a refusal is cheap and read-only.
        if let Some(m) = mandate {
            if self.height >= self.mandate_asset_from {
                let root = self.mandates.root_of(m)?;
                self.check_mandate_asset_bound(m, &root)?;
                let m_asset = self.mandates.get(m).ok_or(StateError::UnknownMandate)?.asset;
                if asset != Some(m_asset) {
                    return Err(StateError::MandateAssetMismatch);
                }
            }
        }
        // X1: the unshield credit is a transparent movement of the pool's asset —
        // gated like any other (a fully shielded transfer, fee = 0, is not).
        if fee > 0 {
            self.asset_gate(&asset.expect("checked above"), None, credit.as_ref())?;
        }
        {
            let pool = self.pool_ref(key).expect("resolved by anchor");
            if pool.nullifiers.contains(&nullifier.0) {
                return Err(StateError::PoolDoubleSpend);
            }
            if !pool.tree.has_capacity(2) {
                return Err(StateError::PoolFull);
            }
        }
        let expected =
            expected_spend_public(anchor, nullifier, out_commitment, out2_commitment, fee, credit);
        // P2.3: proof-less ⇒ must be covered by the block's verified aggregate;
        // otherwise per-proof verification (the legal fallback).
        let ok = if proof.is_empty() {
            let pb = bincode::serialize(&expected).unwrap_or_default();
            self.agg_cover.contains(&pool::cover_key(KIND_SPEND, &pb))
        } else {
            self.verifier.verify_spend(proof, &expected)
        };
        if !ok {
            return Err(StateError::PoolProofInvalid);
        }
        // Effects. The mandate spend runs FIRST (its checks passed above — same-args
        // re-run cannot newly fail within one tx), so a rejection never half-mutates.
        if let Some(m) = mandate {
            self.mandates.spend(m, fee, self.time)?;
        }
        // Infallible from here. BOTH outputs enter the tree, in order.
        {
            let pool = match key {
                PoolKey::Legacy => &mut self.pool,
                PoolKey::Asset(a) => self.pools.get_mut(&a).expect("resolved by anchor"),
            };
            pool.nullifiers.insert(nullifier.0);
            pool.tree.append(out_commitment.0).expect("capacity checked above");
            pool.tree.append(out2_commitment.0).expect("capacity checked above");
            if fee > 0 {
                pool.total_shielded = pool.total_shielded.saturating_sub(fee);
            }
        }
        if fee > 0 {
            let to = credit.expect("checked above");
            self.credit(&to, &asset.expect("checked above"), fee);
        }
        Ok(vec![Event::PoolSpent {
            nullifier: *nullifier,
            out_commitment: *out_commitment,
            out2_commitment: *out2_commitment,
            fee,
            credit: *credit,
        }])
    }

    // ---- persistence (P3.0 / WS-B) ----

    /// Export everything persistent. Excluded BY DESIGN: `verifier` (injected by the
    /// node at startup — a snapshot must never smuggle in a proof policy) and
    /// `agg_cover` (transient, cleared every block, excluded from the commitment).
    pub fn to_snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            height: self.height,
            time: self.time,
            accounts: self.accounts.clone(),
            balances: self.balances.clone(),
            mandates: self.mandates.clone(),
            root_funding: self.root_funding.clone(),
            channels: self.channels.clone(),
            pool: self.pool.clone(),
            fees_burned: self.fees_burned,
            assets: self.assets.clone(),
            pools: self.pools.clone(),
        }
    }

    /// A scratch copy of this state: a second `State` that applies a block exactly as this
    /// one would, and whose changes never reach this one. A node tries the transactions it
    /// is about to propose on such a copy.
    ///
    /// Every field is named here, with no `..`: a field added to `State` later does not
    /// compile until it is named below, so the copy can never silently lack one. The
    /// persistent fields are cloned; the configuration values (`fee_micro`, `fee_from`,
    /// `fee_asset`, `multi_pool_from`, `mandate_asset_from`, `payword_cap_from`) are copied,
    /// where a copy through `to_snapshot` / `from_snapshot` would reset them; the block's
    /// aggregation coverage is cloned as it stands; the verifier is SHARED (the same `Arc`),
    /// so the copy asks the very verifier this state asks.
    ///
    /// The copy has the same `state_commitment()` as this state. Nothing here is a rule of
    /// block validity, and `apply_block` is not touched.
    pub fn scratch(&self) -> State {
        State {
            height: self.height,
            time: self.time,
            accounts: self.accounts.clone(),
            balances: self.balances.clone(),
            mandates: self.mandates.clone(),
            root_funding: self.root_funding.clone(),
            channels: self.channels.clone(),
            pool: self.pool.clone(),
            verifier: Arc::clone(&self.verifier),
            agg_cover: self.agg_cover.clone(),
            fee_micro: self.fee_micro,
            fee_from: self.fee_from,
            fees_burned: self.fees_burned,
            fee_asset: self.fee_asset,
            assets: self.assets.clone(),
            pools: self.pools.clone(),
            multi_pool_from: self.multi_pool_from,
            mandate_asset_from: self.mandate_asset_from,
            payword_cap_from: self.payword_cap_from,
        }
    }

    /// Rebuild a `State` from a snapshot. The verifier is the REJECT-ALL default —
    /// the node injects the real one exactly as it does after `from_genesis`. Callers
    /// MUST check `state_commitment()` against the recorded app_hash and refuse to
    /// run on mismatch (same refuse-on-mismatch posture as the vk pins).
    pub fn from_snapshot(s: StateSnapshot) -> Self {
        State {
            height: s.height,
            time: s.time,
            accounts: s.accounts,
            balances: s.balances,
            mandates: s.mandates,
            root_funding: s.root_funding,
            channels: s.channels,
            pool: s.pool,
            verifier: Arc::new(RejectAllVerifier),
            agg_cover: std::collections::BTreeSet::new(),
            fee_micro: 0,
            fee_from: u64::MAX,
            fees_burned: s.fees_burned,
            fee_asset: FEE_ASSET, // config-like: the node re-injects genesis.fee.asset
            assets: s.assets,
            pools: s.pools,
            multi_pool_from: u64::MAX, // config-like: the node re-injects the activation
            mandate_asset_from: u64::MAX, // R17: likewise re-injected, never from the image
            payword_cap_from: u64::MAX, // R18: likewise re-injected, never from the image
        }
    }

    // ---- commitment ----

    /// v0 state commitment: SHAKE-256 over a deterministic serialization of all state.
    /// TODO(P1): merkleized commitments (per-module roots) for light clients.
    pub fn state_commitment(&self) -> H256 {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.time.to_le_bytes());
        for (id, acc) in &self.accounts {
            buf.extend_from_slice(&id.0);
            buf.extend_from_slice(&acc.auth_commit.0);
            buf.extend_from_slice(&acc.nonce.to_le_bytes());
        }
        for ((id, asset), amt) in &self.balances {
            buf.extend_from_slice(&id.0);
            buf.extend_from_slice(&asset.0);
            buf.extend_from_slice(&amt.to_le_bytes());
        }
        for (id, node) in self.mandates.iter() {
            buf.extend_from_slice(&id.0);
            // MandateNode contains no maps — JSON encoding cannot fail and is
            // deterministic (fixed struct field order).
            buf.extend_from_slice(&serde_json::to_vec(node).expect("MandateNode is JSON-safe"));
        }
        for (id, ch) in &self.channels {
            buf.extend_from_slice(&id.0);
            buf.extend_from_slice(&serde_json::to_vec(ch).expect("Channel is JSON-safe"));
        }
        for (root, funder) in &self.root_funding {
            buf.extend_from_slice(&root.0);
            buf.extend_from_slice(&funder.0);
        }
        // Shielded pool: version + asset + tree (index, root) + anchors + nullifiers +
        // conservation ledger. All BTree/VecDeque iteration — deterministic.
        commit_pool_into(&mut buf, &self.pool);
        // U4: fees enter the commitment ONLY once nonzero. A zero counter keeps the
        // buffer byte-identical to the pre-fee layout, so upgraded and pre-upgrade
        // nodes agree on every block until the activation height actually burns a
        // fee — a rolling fleet upgrade cannot fork before activation.
        if self.fees_burned > 0 {
            buf.push(0xFE); // fee-section tag (cannot collide: the buffer is length-structured)
            buf.extend_from_slice(&self.fees_burned.to_le_bytes());
        }
        // X1: the asset registry enters the commitment ONLY once non-empty — same
        // trick: v0.14 and v0.15 nodes agree on every block until the first
        // registration commits, so the upgrade roll cannot fork (docs §3).
        if !self.assets.is_empty() {
            buf.push(0xA5); // asset-section tag
            buf.extend_from_slice(&(self.assets.len() as u64).to_le_bytes());
            for (id, info) in &self.assets {
                buf.extend_from_slice(&id.0);
                info.commit_into(&mut buf);
            }
        }
        // P6: the additional per-asset pools enter the commitment ONLY once one exists —
        // the same trick again: pre-P6 and P6 nodes agree on every block until the first
        // second-asset shield commits (which only a P6 node accepts, after the height).
        if !self.pools.is_empty() {
            buf.push(0xB6); // pools-section tag
            buf.extend_from_slice(&(self.pools.len() as u64).to_le_bytes());
            for (asset, p) in &self.pools {
                buf.extend_from_slice(&asset.0);
                commit_pool_into(&mut buf, p);
            }
        }
        H256(shake256_32(DOM_STATE_COMMIT, &[&buf]))
    }

    // ---- X1 views ----

    /// Registered-asset conservation (invariant I5', docs §2): the amount the state
    /// machine can still account for. `None` for an unregistered asset.
    /// `Σ balances + Σ open escrow + pool (if pinned) == supply − burned − fees_burned (fee asset)`
    pub fn asset_conservation(&self, asset: &AssetId) -> Option<(Amount, Amount)> {
        let info = self.assets.get(asset)?;
        let mut held: Amount = 0;
        for ((_, a), amt) in &self.balances {
            if a == asset {
                held = held.saturating_add(*amt);
            }
        }
        for ch in self.channels.values() {
            if ch.state.asset == *asset {
                held = held.saturating_add(ch.escrow_remaining);
            }
        }
        if self.pool.asset == Some(*asset) {
            held = held.saturating_add(self.pool.total_shielded);
        }
        if let Some(p) = self.pools.get(asset) {
            held = held.saturating_add(p.total_shielded);
        }
        let mut issued = info.supply.saturating_sub(info.burned);
        if *asset == self.fee_asset {
            issued = issued.saturating_sub(self.fees_burned);
        }
        Some((held, issued))
    }

    /// HR-4 (v0.19.12): [`asset_conservation`](Self::asset_conservation) for EVERY registered
    /// asset in one pass — one walk of `balances`, one walk of `channels`, then the pool and
    /// supply terms per asset — so a registry read costs O(assets + balances + channels)
    /// instead of O(assets × (balances + channels)). Each pair is byte-identical to the
    /// per-asset view: the same terms in the same order, the same saturating arithmetic,
    /// unregistered ids skipped exactly as `asset_conservation` returns `None` for them. A
    /// read-only view — nothing here enters the commitment or the snapshot.
    pub fn asset_conservation_all(&self) -> BTreeMap<AssetId, (Amount, Amount)> {
        let mut out: BTreeMap<AssetId, (Amount, Amount)> = self.assets.keys().map(|id| (*id, (0, 0))).collect();
        for ((_, a), amt) in &self.balances {
            if let Some((held, _)) = out.get_mut(a) {
                *held = held.saturating_add(*amt);
            }
        }
        for ch in self.channels.values() {
            if let Some((held, _)) = out.get_mut(&ch.state.asset) {
                *held = held.saturating_add(ch.escrow_remaining);
            }
        }
        for (id, (held, issued)) in out.iter_mut() {
            if self.pool.asset == Some(*id) {
                *held = held.saturating_add(self.pool.total_shielded);
            }
            if let Some(p) = self.pools.get(id) {
                *held = held.saturating_add(p.total_shielded);
            }
            if let Some(info) = self.assets.get(id) {
                let mut iss = info.supply.saturating_sub(info.burned);
                if *id == self.fee_asset {
                    iss = iss.saturating_sub(self.fees_burned);
                }
                *issued = iss;
            }
        }
        out
    }

    /// The registry entry for an asset, by (issuer, symbol) — the runtime id rule.
    pub fn asset_by_symbol(&self, issuer: &AccountId, symbol: &str) -> Option<(AssetId, &AssetInfo)> {
        let id = derive_asset_id(issuer, symbol);
        self.assets.get(&id).map(|i| (id, i))
    }
}
