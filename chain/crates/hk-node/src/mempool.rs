//! Indexed mempool (C2.1 + C2.2 + M-2) — admission pre-checks at the door, O(1)
//! membership, O(included) prune at commit.
//!
//! C1 filed two findings against the v0 mempool (a bare `VecDeque`):
//!   1. junk admission — `hk_submitTx` accepted anything that parsed; duplicates and
//!      stale-nonce txs sat in the pool, were proposed, and died at apply with a
//!      "rejected" receipt — each one burning a block slot;
//!   2. quadratic prune — commit removed included txs with
//!      `retain(|t| included.any(..))`, O(mempool × included).
//!
//! This module fixes both with one structure: the FIFO queue keeps proposal order
//! (nonce order per sender = submission order, which apply's strict nonce equality
//! requires), and three side-indexes make admission and prune cheap:
//!   - `ids`        — txids present (duplicate detection, O(1));
//!   - `keys`       — (sender, nonce) → that tx's `next_auth` (same-slot double-submit,
//!                    O(1); and the commitment the NEXT nonce's key must open — M-2);
//!   - `nullifiers` — nullifiers of PENDING ShieldedSpends (mempool-level double-spend
//!                    refusal before the chain ever sees it).
//!
//! Admission mirrors apply's own preconditions — it refuses what apply would certainly
//! refuse NOW (unknown sender, past nonce, spent/pending nullifier, expired anchor) AND,
//! since M-2 (R17, reported 2026-10-06, fixed 2026-10-06), the whole account envelope:
//! key/signature lengths, the key→account binding (`pk_commit(lamport_pk)` must open
//! the account's `auth_commit`, or — for a tx queued ahead of the chain — the
//! `next_auth` of the pending tx one nonce below it, walking the L-ratchet exactly as
//! apply will when the block lands), and the Lamport signature itself, through the
//! SAME `hk_state::State::verify_envelope` the commit path uses, so admission and
//! apply can never disagree on a signature. Before M-2 nothing here looked at the
//! signature: an UNSIGNED tx was indexed, fdatasync'd into the WAL and gossiped to every
//! peer, and — because `DuplicateSlot` refuses a second tx at a pending (sender, nonce)
//! — anyone could park an unsigned frame at a victim's next nonce and censor the
//! victim's real tx for free, on every node, until a proposer burned a slot on it.
//! Now a slot can only be held by a tx the account's own key signed.
//!
//! Admission cannot create false rejections apply would have accepted, with three
//! deliberate exceptions: `NONCE_WINDOW` bounds how far ahead of the account's current
//! nonce a tx may queue (gap txs apply fine in-block; an unbounded future is a spam
//! vector); a tx more than one nonce ahead of the chain needs its predecessor
//! PENDING here (`NonceGap`) — without it the key binding cannot be checked, and an
//! unbound slot is exactly the parking spot M-2 closes; and the two R18 PayWord caps
//! (next paragraph) are enforced here UNGATED, i.e. also before the height at which
//! consensus starts enforcing them, and against the chain's settled step rather than a
//! pending settle's. Honest clients sign and submit in nonce order (the wallet, the
//! faucet, the storm's home-node rule) and gossip is a FIFO single hop, so order
//! survives; a hole could only come from a lost push, after which the successor could
//! not have applied on that node anyway.
//!
//! R18 (reported 2026-10-04 by `secwatch-hunt`, confirmed 2026-10-08, fixed 2026-10-08):
//! a `ChannelSettle` costs apply `step` SHAKE-256 links — every link from the revealed word
//! back to the channel's tip (`hk_crypto::payword::verify_settlement`, no early exit; the
//! delta `step − highest_step_settled` is what consensus caps from R18, the climb, not
//! today's cost — hk-state `MAX_SETTLE_DELTA`), synchronously, under the chain mutex — and
//! a refusal is free (fee refunded, nonce not ratcheted) and the identical bytes replay
//! every block. Before R18 nothing bounded `step` but the channel's `max_steps`, and
//! nothing bounded `max_steps` but `!= 0`, so ONE settle at `step = u32::MAX` on a channel
//! opened at `max_steps = u32::MAX` was ≈ 4.29e9 hashes per validator per block it was
//! proposed in — and this door admitted it (no payload checks), the proposer copied it
//! blind, replay and resync paid it again. Consensus now caps both — `hk_state::MAX_SETTLE_DELTA`
//! links of climb per settle, `hk_state::MAX_CHANNEL_STEPS` per channel, height-gated by
//! `State::payword_cap_from` — and this door mirrors the two caps with NO gate, plus a
//! third refusal that keeps the door and the proposer in agreement (the same-day review):
//!   * a `ChannelOpen` whose `max_steps` exceeds `MAX_CHANNEL_STEPS` is refused by its own
//!     bytes (`ChannelTooLong`) inside [`Mempool::envelope_verdict`], next to the M-2
//!     lengths check, so neither the RPC nor the WAL loop ever hashes it;
//!   * a `ChannelSettle` more than `MAX_SETTLE_DELTA` links past the channel's
//!     `highest_step_settled` ON THIS NODE'S CHAIN (`hk_state::State::settle_delta`, the
//!     number apply caps) is refused under the lock (`SettleDeltaTooLarge`) — and so is a
//!     settle on a channel this chain does NOT know whose `step` exceeds the cap: if its
//!     open is pending ahead of it the delta IS `step`, and if the open never lands apply
//!     refuses it in O(1) either way, so the refusal is exact, not conservative;
//!   * a `ChannelSettle` the proposer would never carry — [`crate::state::settle_cost`]
//!     above [`crate::state::MAX_SETTLE_LINKS_PER_BLOCK`], the per-block budget
//!     `select_batch_txs` holds by — is refused as `SettleTooCostly`. The first cut of
//!     R18 admitted such a tx (a settle at `step` past the budget on a channel opened
//!     before the height, or any `None` the proposer then costed as `step`) and
//!     `select_batch_txs` held it in EVERY block: nothing ever pruned it (`remove_included`
//!     fires only for txs that rode a block), it held its sender's later txs with it, the
//!     WAL and every snapshot carried it across restarts, gossip spread it — so 128
//!     faucet-funded accounts × `NONCE_WINDOW` such frames filled `DEFAULT_CAP` on every
//!     upgraded node for the price of a signature, and every honest `hk_submitTx` then
//!     answered `mempool full`. The invariant now, pinned by
//!     `what_the_door_admits_the_proposer_picks`: a tx this door admits is one
//!     `select_batch_txs` picks on an empty block of the same chain.
//!   The two settle checks are two BTreeMap lookups, no hash, placed right after the
//!   three map checks — before the account, nonce and key walk, and in `try_admit` before
//!   the envelope hashes. The RPC's hoisted hashes (no lock held, ≈ 0.3 ms on the worker)
//!   are spent as for any other state-dependent refusal; the locked cost is the lookups.
//! The first two reasons are hk-state's own receipt wording (`StateError`'s Display), as
//! the M-2 ones are, so a wallet keys on one string at the door and in a receipt; the
//! third is admission wording (like `NonceGap`) because no receipt ever carries it — a
//! consensus-valid settle past the budget is refused HERE, honestly, rather than parked.
//! What the door does NOT judge: a refunded channel and a step at or below the settled one
//! or past `max_steps` on a channel the chain knows — `settle_delta` answers `None` for all
//! three, apply refuses each in O(1) before hashing a link, and the proposer costs them 0
//! — and a settle PENDING here for the same channel: the delta is taken against the chain,
//! so a second settle more than a cap past the chain's step waits for the first to land
//! (honest payees settle a channel once; the conservative refusal costs them a resubmit,
//! never a coin). The numbers live in hk-state and `state.rs` only — they are not repeated
//! here.
//!
//! Check order is cheap-first: cap, duplicates, the R18 settle cap + cost (two channel
//! lookups), lengths and the R18 open cap, account/nonce, pool lookups, then the key
//! commitment (one SHAKE over 16 KiB), then the signature (256 SHAKEs) — a flood of junk
//! is refused before it costs a hash. Nothing is indexed, and nothing reaches the WAL or
//! gossip, until every check has passed.
//!
//! The hashes are STATE-FREE (R17 review, 2026-10-06): `pk_commit` and `verify_envelope`
//! read only the tx's own bytes, so [`Mempool::envelope_verdict`] computes both with no
//! lock held and [`Mempool::try_admit_verified`] applies them at exactly the positions
//! `try_admit` would — the same split hk-state makes for the commit path (`apply_tx_at`'s
//! precomputed `pre_sig`). The first cut of M-2 ran both hashes inside `try_admit`, i.e.
//! under the chain lock AND the mempool lock that `rpc::admit_one` holds together: an
//! unauthenticated, unrate-limited `hk_submitTx` / `hk_gossipTxs` flood of right-length
//! junk then held the lock the commit path needs for ≈ 0.3 ms per request, 256 workers
//! deep (the L-6 shape, in the mempool). The RPC now hashes first, locks second; the
//! verdict set and its precedence are unchanged (pinned by
//! `hoisted_verdict_and_try_admit_agree`), and `try_admit` keeps the cheap-first order for
//! the WAL replay loop, where a cap-full or duplicate frame should still cost no hash.
//!
//! HR-1 (mr-hrydarie, reported 2026-11-04, confirmed 2026-11-08; v0.19.11, client-side, no gate)
//! touches this module in three places:
//!   * [`MAX_STEALTH_CT_BYTES`] — a pool tx's stealth ciphertext is bounded by its own bytes
//!     inside [`Mempool::envelope_verdict`], beside the R18 open cap (`StealthTooLarge`);
//!     `rpc::bundle_shape_verdict` applies the same number through [`stealth_ct_over_cap`];
//!   * [`Mempool::remove_refused`] — the commit prune is receipt-aware (state.rs
//!     `commit_prune_sets`, run by `apply_batch_to_chain`): an APPLIED tx consumed its nonce,
//!     so every pending tx at its (sender, nonce) is dead (`remove_included`, as before); a
//!     REFUSED tx consumed nothing, so only an identical pending copy (same txid) is dead and
//!     a different pending tx at that slot may still apply — before this, a refused bundle tx
//!     naming a victim's pending (account, nonce) evicted the victim's honest tx fleet-wide;
//!   * [`EnvelopeVerdict::hash_free_refusal`] — `rpc::submit_bundle` dry-runs a bundle's txs
//!     through `envelope_verdict` (no lock held) and [`Mempool::try_admit_verified`] on a
//!     SCRATCH pool under the chain lock, so a bundle queues only if every tx would apply;
//!     the live pool never sees a bundle tx (nothing from a bundle is WAL'd, gossiped or
//!     indexed here), and a bundle's sequential nonces pass because the scratch pool indexes
//!     as it goes.
//!
//! v0.19.12 (client-side, no gate) adds the field and size rules a tx is judged by from
//! its own bytes, inside [`Mempool::envelope_verdict`] after the stealth cap
//! ([`Mempool::field_bounds`]):
//!   * an `AssetRegister` whose `symbol` fails `hk_state::assets::valid_symbol` (`BadSymbol`)
//!     and an `AssetBurn` whose `destination` is longer than
//!     `hk_state::assets::MAX_BURN_DESTINATION` (`BurnDestinationTooLong`) — hk-state's own rule
//!     and bound, called rather than copied, so admission applies the same field bounds as
//!     apply;
//!   * a tx whose block encoding ([`tx_encoded_len`]) is larger than [`MAX_TX_BYTES`]
//!     (`TxTooLarge`) — the per-tx bound that covers proofs too (apply verifies a proof; this
//!     bound sizes it).
//! The pool holds a byte cap beside its count cap — [`MAX_POOL_BYTES`] in all and
//! [`MAX_SENDER_PENDING_BYTES`] per sender, refused with "retry later" (`PoolBytesFull`,
//! `SenderBytesFull`) — and keeps each pending tx's txid and encoded size beside it, so a running
//! total follows every admission, prune and restore.
//! The restore at start drops a pending tx these rules or caps refuse
//! ([`Mempool::restore_admitted`]), and the proposer ends a block at
//! `crate::batch::MAX_BATCH_TX_BYTES` (state.rs `select_batch_txs_sized`).
//! Where every variable-length field of a `SignedTx` (hk-state `tx.rs`) is bounded:
//!   * `lamport_pk` / `sig` — exactly `PK_LEN` / `SIG_LEN` (M-2, here; apply's verify agrees);
//!   * `MintToPool.stealth_ct`, `ShieldedSpend.stealth_ct` / `stealth_ct2` — at most
//!     [`MAX_STEALTH_CT_BYTES`] (HR-1, here and at the bundle door; consensus does not bound
//!     the advisory field);
//!   * `MintToPool.proof`, `ShieldedSpend.proof` — no field bound of their own: [`MAX_TX_BYTES`]
//!     (here) bounds the whole tx, apply verifies the proof (or the block's aggregate
//!     covers a proof-less one), and the RPC refuses a proof-less one outside a bundle
//!     (rpc.rs `refuse_proof_less_pool_tx`);
//!   * `AssetRegister.symbol` — `valid_symbol`: 1..=`MAX_SYMBOL_LEN` (16) bytes of
//!     `[A-Za-z0-9._-]`, a letter first (apply and here);
//!   * `AssetBurn.destination` — at most `MAX_BURN_DESTINATION` (64) bytes (apply and
//!     here);
//!   * every other field of every variant is fixed-size: 32-byte ids, integers, bools, an
//!     `Option` of an id, the four-flag `AssetPolicy`.
//!
//! v0.19.13 (client-side, no gate) adds what this node keeps of a block's refusals, a share of
//! a block per sender in what it proposes, and checks at the door. None of these rules charges
//! an account for something another account sent:
//!   * A transaction that a block refused after the envelope checks — one its sender's own key
//!     signed ([`refused_after_the_envelope`]) — is not admitted and not proposed again for
//!     [`REFUSED_TXID_BLOCKS`] blocks. Its txid is remembered (at most [`REFUSED_TXID_CAP`]
//!     txids; fed by the live commit, a block another node proposed like this node's own), and
//!     the door names the height from which the same signed bytes are admitted again
//!     (`RefusedRecently`). Nothing follows for the sender, whoever sends those bytes meanwhile.
//!   * At that commit the sender's pending transactions at higher nonces leave the pool: they
//!     cannot apply before a transaction at the refused nonce does; they can be submitted
//!     again after it ([`Mempool::note_block`]).
//!   * The view the proposer selects from ([`Mempool::selectable`]) offers at most
//!     [`SENDER_TXS_PER_BLOCK`] transactions and [`SENDER_BYTES_PER_BLOCK`] bytes of one sender
//!     per block; the rest stay pending for later blocks. This bounds what one sender puts into
//!     one block that this node proposes (16 transactions, 4 MiB), and nothing more.
//!   * The door refuses a `Transfer` or a `MintToPool` of amount zero by its own bytes
//!     (`ZeroAmount`, at any nonce). For the sender's next transaction — the one at the
//!     account's current nonce, and only that one — it refuses a transaction whose sender
//!     cannot pay the envelope fee apply charges at the next height (`InsufficientFee`) and a
//!     `Transfer` or `MintToPool` whose amount the balance, after that fee, does not cover
//!     (`InsufficientBalance`): hk-state's own arithmetic and receipt wording. At a higher
//!     nonce the sender's own pending transactions can still change the balance, so nothing
//!     is refused there.
//!   * A pool transaction that carries a proof enters the pool verified or under a quota. When
//!     the node has a verifier ([`Mempool::proof_verifier`]) the RPC door verifies the proof
//!     against the transaction's own public values, after the checks above (rpc.rs
//!     `door_proof_check`). A proof that does not verify is refused, and its txid is
//!     remembered ([`FAILED_PROOF_TXID_CAP`] txids): the same bytes are answered at once from
//!     then on, without another verification and with no further effect. The sender's
//!     transactions that carry a pool proof — only those — then wait:
//!     [`PROOF_WAIT_FIRST_BLOCKS`] blocks, twice as long with each further transaction of that
//!     sender whose proof fails, up to [`PROOF_WAIT_MAX_BLOCKS`], and from the start again once
//!     a pool transaction of that sender applies (`ProofWait`). A remembered txid never counts
//!     again. A verification that gives no answer refuses the transaction and counts the wait,
//!     and its txid is not remembered. Without a verifier, and for every pool
//!     transaction a restart puts back (the restore at start verifies no proof), the pool holds
//!     one such transaction per sender and [`MAX_UNCHECKED_PROOF_BYTES`] of them in all ("retry
//!     later" beyond that), and a new one that a block refuses starts or lengthens the same
//!     wait.
//! The two memories and the proof waits are this node's own, live in memory and are empty
//! after a restart. Like the nonce window they are admission rules: apply knows none of them,
//! and none changes what a block does.
//!
//! Three more rules of this node's own (client-side, no gate; apply knows none of them):
//!   * A pending transaction that this node's proposer left out of a block it built, because
//!     a dry run on a copy of the chain refused it (state.rs
//!     `HkApp::leave_out_what_the_chain_would_refuse`), leaves the pool as a refusal that a
//!     committed block carried does: the identical pending transaction is taken out
//!     ([`Mempool::remove_refused`]); one refused after the envelope checks is not admitted
//!     and not proposed again for [`REFUSED_TXID_BLOCKS`] blocks, and its sender's pending
//!     transactions at higher nonces leave with it ([`Mempool::note_left_out`]). Nothing
//!     follows for the sender. A node that does not stand at the chain's tip treats nothing.
//!   * Every transaction in the pool has passed this version's door against the chain the
//!     node holds, also after a start. At a start the pool is filled only after the stored
//!     blocks are applied, and only through [`Mempool::restore_admitted`]: first the pending
//!     list of the snapshot, then the frames of the mempool log, each judged as a submission
//!     is (the envelope with its signature, the key's binding along the sender's nonces, the
//!     settle caps and the budget below, the fee and the amount). What the door refuses is
//!     left out and counted; a start is never refused for anything in the pool. The door of
//!     a start is this module's checks: two rules of a submission are the RPC door's alone
//!     and are not applied at a start — the refusal of a pool transaction that carries no
//!     proof outside a bundle (rpc.rs `refuse_proof_less_pool_tx`) and the verification of
//!     a carried pool proof (rpc.rs `door_proof_check`). And where the list holds two
//!     transactions at one (sender, nonce), the later one takes the place when it passes the
//!     checks with that place free, and the earlier one is counted: the list is in the order
//!     the door admitted.
//!   * The pool holds at most [`MAX_PENDING_SETTLE_LINKS`] links of pending settlements, eight
//!     times what one block carries. Each pending transaction keeps the link cost the door
//!     computed for it (`crate::state::settle_cost`; 0 for everything that is not a settle
//!     with a cost), one counter follows every way into and out of the pool, and a settle
//!     that would take the counter past the budget is answered "send this one again in a few
//!     blocks" (`SettleBudgetFull`) at every entry point, right after the settle caps. A cost
//!     only falls after admission (to 0, when the chain's settled step passes the settle's),
//!     so the counter never counts less than the pending settles cost. Pending settlements
//!     therefore take a bounded share of the pool, and all of them together fit the link
//!     budgets of eight blocks. No pending transaction leaves the pool by age, and none is put
//!     out to make room.
//!
//! Lock discipline: callers that need both locks take `chain` BEFORE `mempool`
//! (the commit path in state.rs already does; rpc.rs follows the same order).

use std::collections::{HashMap, HashSet, VecDeque};

use hk_crypto::lamport::{self, PK_LEN, SIG_LEN};
use hk_primitives::{AccountId, H256};
use hk_state::assets::{valid_symbol, MAX_BURN_DESTINATION, MAX_SYMBOL_LEN};
use hk_state::tx::{signing_digest, SignedTx, Tx};
use hk_state::{MAX_CHANNEL_STEPS, MAX_SETTLE_DELTA};

use crate::batch::txid;
use crate::state::{settle_cost, MAX_SETTLE_LINKS_PER_BLOCK};

/// Max txs held; admissions beyond this are refused loudly. Override for storm
/// experiments with `HK_MEMPOOL_CAP`.
pub const DEFAULT_CAP: usize = 8192;

/// How far ahead of the account's current nonce a tx may queue (default).
/// Override with `HK_NONCE_WINDOW` — the window bounds the whole pipeline at
/// senders × window pending txs, so saturating big blocks in the storm harness
/// needs a wider window (measured C2.4: 5 genesis senders × 64 = 320 pending
/// could never fill a 1024-cap block).
pub const NONCE_WINDOW: u64 = 64;

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the most bytes a pool tx's stealth
/// ciphertext (`MintToPool.stealth_ct`, `ShieldedSpend.stealth_ct` / `stealth_ct2`) may carry
/// through either door — `envelope_verdict` here (hk_submitTx / hk_gossipTxs) and
/// `rpc::bundle_shape_verdict` (hk_submitBundle), one number for both. The legitimate size
/// is fixed by `hk_wallet::seal_note`: the ML-KEM-768 ciphertext (`hk_crypto::mlkem::CT_LEN`
/// = 1,088 B) ‖ `noteenc::seal`(value 8 B ‖ rho 32 B ‖ rcm 32 B ‖ memo) ‖ its 32-byte tag =
/// **1,192 B + the memo**; the demos' and the wallets' memos are a few bytes (`b"shield"`,
/// `b"change"`, `b"agg-out"`, a user memo). 4,096 B is ≥ 2× the memo-less note (2,384 B) and
/// leaves a memo up to 2,904 B — the field is advisory (consensus stores and gossips it,
/// scanners read it), so before this cap a tx could carry megabytes of it into every node's
/// block log and pool-note index for the price of one envelope.
pub const MAX_STEALTH_CT_BYTES: usize = 4096;

/// v0.19.12: the most bytes one transaction may take in the block encoding
/// ([`tx_encoded_len`]: bincode with the byte fields raw, exactly what the tx adds to
/// `Batch::encode`), checked by the tx's own bytes in [`Mempool::envelope_verdict`] beside the
/// field rules, and at the restore at start. It is the bound that sizes proofs, which apply
/// verifies.
///
/// Why 4 MiB: no larger tx reaches a node through a JSON door today. `hk_submitTx` and
/// `hk_gossipTxs` read at most 8,388,608 bytes of request (rpc.rs `handle_conn`, the header
/// bytes counted too), and every byte field travels there as hex — two characters per byte,
/// the Lamport key and signature (24,576 B) included — and a 32-byte id as a JSON array of at
/// least 65 characters. The shortest `MintToPool` request is 49,583 characters plus two per
/// proof byte, and the same tx is 24,764 B plus one per proof byte in the block encoding: at
/// most 4,194,276 B, under this cap (`tests::byte_bounds_nest_under_the_proposal_frame`
/// recomputes it from the serializers). So the cap refuses nothing those doors can carry
/// within the field rules, which run first. The largest honest field in the tree is
/// a pool tx's core-mode
/// STARK, ≈ 2.7 MB (codec.rs, the p2p template in main.rs, hk-state `tx.rs`; a compressed or
/// aggregate proof is ≈ 1.24 MB, rpc.rs `MAX_BUNDLE_AGG_BYTES`), so an honest pool tx is about
/// 2.73 MB here — ≈ 1.5× headroom. Below `crate::batch::MAX_BATCH_TX_BYTES` (checked at
/// compile time below), so every admitted tx fits an empty block's byte budget.
pub const MAX_TX_BYTES: usize = 4 * 1024 * 1024;

/// v0.19.12: the most encoded bytes ([`tx_encoded_len`]) the pool holds at once, beside
/// its count cap (`DEFAULT_CAP`): the pool lives in memory and in the node's store, so
/// its bytes are bounded as well as its txs. 256 MiB holds a full count
/// of transparent txs (8,192 × ≈ 24.7 KB ≈ 203 MB) and about 90 pool txs carrying a core-mode
/// proof. Override with `HK_MEMPOOL_BYTES`, as `HK_MEMPOOL_CAP` overrides the count. A tx past
/// it is refused with "retry later" (`PoolBytesFull`): the pool drains as blocks commit.
pub const MAX_POOL_BYTES: usize = 256 * 1024 * 1024;

/// v0.19.12: the most encoded bytes one sender may have pending — four txs at
/// [`MAX_TX_BYTES`]; a full `NONCE_WINDOW` of transparent txs (64 × ≈ 24.7 KB) takes ≈ 1.6 MB.
/// A sender past it waits until some of its pending txs are included (`SenderBytesFull`, "retry
/// later"), so no one account holds the pool's bytes.
pub const MAX_SENDER_PENDING_BYTES: usize = 4 * MAX_TX_BYTES;

// v0.19.12: every admissible tx fits an empty sender quota, and every quota an empty pool.
const _: () = assert!(MAX_TX_BYTES <= MAX_SENDER_PENDING_BYTES && MAX_SENDER_PENDING_BYTES <= MAX_POOL_BYTES);

// v0.19.12: the byte bounds nest. Every tx the door admits fits an empty block's byte
// budget (so nothing admitted waits for ever), and a block at that budget plus the largest
// aggregate the bundle door takes leaves the proposal frame `PROPOSAL_HEADROOM` for its
// rotations, set changes and framing.
const _: () = assert!(MAX_TX_BYTES < crate::batch::MAX_BATCH_TX_BYTES);
const _: () = assert!(
    crate::batch::MAX_BATCH_TX_BYTES + crate::rpc::MAX_BUNDLE_AGG_BYTES + crate::batch::PROPOSAL_HEADROOM
        <= crate::state::MAX_PROPOSAL_BYTES
);

/// v0.19.13: for how many blocks a transaction that a block refused after the envelope checks
/// is not admitted and not proposed again ([`Mempool::note_block`]): refused in block h, the
/// same signed bytes are admitted again once the chain is at height h + 16.
pub const REFUSED_TXID_BLOCKS: u64 = 16;

/// v0.19.13: the most refused txids remembered at once; the oldest make room.
pub const REFUSED_TXID_CAP: usize = 65_536;

/// v0.19.13: the most txids of pool transactions remembered as already judged — one whose proof
/// did not verify at this door, or (on a node without a verifier) an unverified one that a
/// block refused. A repeat of one of them is answered at once and changes nothing for its
/// sender. The oldest make room.
pub const FAILED_PROOF_TXID_CAP: usize = 4_096;

/// v0.19.13: at most this many transactions of one sender are offered to one block this node
/// builds ([`Mempool::selectable`]); the rest stay pending for later blocks.
pub const SENDER_TXS_PER_BLOCK: usize = 16;

/// v0.19.13: at most this many encoded bytes ([`tx_encoded_len`]) of one sender are offered to
/// one block this node builds — one transaction at [`MAX_TX_BYTES`]. With
/// [`SENDER_TXS_PER_BLOCK`] it bounds what one sender puts into one block that this node
/// proposes (16 transactions, 4 MiB), and nothing more.
pub const SENDER_BYTES_PER_BLOCK: usize = 4 * 1024 * 1024;

/// v0.19.13: how many blocks a sender's transactions that carry a pool proof wait after the
/// first new transaction of that sender whose proof did not verify.
pub const PROOF_WAIT_FIRST_BLOCKS: u64 = 2;

/// v0.19.13: the longest proof wait. Each further new transaction of the sender whose proof
/// does not verify doubles the wait — 2, 4, 8, … — up to this many blocks.
pub const PROOF_WAIT_MAX_BLOCKS: u64 = 1_024;

/// v0.19.13: a sender whose last such transaction is this many blocks behind the chain is
/// forgotten: its next one starts at [`PROOF_WAIT_FIRST_BLOCKS`] again. Longer than the
/// longest wait (checked at compile time below), so no sender is forgotten while it waits.
pub const PROOF_WAIT_FORGET_BLOCKS: u64 = 2_048;

/// v0.19.13: the most senders the proof-wait table holds. When it is full, the entry whose
/// wait ends first makes room for a new one.
pub const PROOF_WAIT_TABLE_CAP: usize = 65_536;

/// v0.19.13: how often, in blocks, the proof-wait table drops the entries it has forgotten.
/// The rule itself is exact at every height (`ProofWait::forgotten_at`); the sweep frees the
/// memory.
const PROOF_WAIT_SWEEP_BLOCKS: u64 = 256;

/// v0.19.13: the most encoded bytes ([`tx_encoded_len`]) of pool transactions whose proof
/// nothing has verified that the pool holds at once, beside one such transaction per sender:
/// two transactions at [`MAX_TX_BYTES`] (an honest pool transaction is about 2.73 MB). A pool
/// transaction past the quota is refused with "retry later" (`UncheckedProofPending`,
/// `UncheckedProofBytesFull`).
pub const MAX_UNCHECKED_PROOF_BYTES: usize = 8 * 1024 * 1024;

// v0.19.13: no sender is forgotten while it waits; every admissible pool tx fits an empty
// quota; and every admissible tx fits one sender's share of an empty block.
const _: () = assert!(
    PROOF_WAIT_FIRST_BLOCKS <= PROOF_WAIT_MAX_BLOCKS && PROOF_WAIT_MAX_BLOCKS < PROOF_WAIT_FORGET_BLOCKS
);
const _: () = assert!(MAX_TX_BYTES <= MAX_UNCHECKED_PROOF_BYTES);
const _: () = assert!(MAX_TX_BYTES <= SENDER_BYTES_PER_BLOCK && SENDER_TXS_PER_BLOCK >= 1);

/// The most links of pending settlements the pool holds at once: eight times the link budget
/// of one block this node builds (`crate::state::MAX_SETTLE_LINKS_PER_BLOCK`; the number lives
/// there). The unit is the cost the door computes for a `ChannelSettle`
/// (`crate::state::settle_cost`), the one the proposer's budget counts. A settle that would
/// take the pending links past this is refused for now, not for good (`SettleBudgetFull`):
/// the links come back as pending settles are included or leave the pool. Every settle the
/// settle caps admit costs at most one block's budget, so an empty budget takes any of them.
pub const MAX_PENDING_SETTLE_LINKS: u64 = 8 * MAX_SETTLE_LINKS_PER_BLOCK;

/// v0.19.13: the verifier the door checks a pool transaction's proof with — the one the state
/// machine applies by (`hk_state::State::verifier`).
pub type DoorProofVerifier = std::sync::Arc<dyn hk_state::pool::ProofVerifier>;

fn nonce_window() -> u64 {
    static W: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *W.get_or_init(|| {
        std::env::var("HK_NONCE_WINDOW")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n: &u64| *n > 0)
            .unwrap_or(NONCE_WINDOW)
    })
}

/// Why a tx was refused at the door. `as_str` is the wire reason (stable, lowercase).
/// The three envelope refusals (M-2) carry hk-state's own wording, so a wallet reads
/// the same reason at the door that it would have read in a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitError {
    Full,
    DuplicateTx,
    DuplicateSlot { pending_nonce: u64 },
    UnknownSender,
    StaleNonce { expected: u64, got: u64 },
    FutureNonce { current: u64, got: u64 },
    /// M-2: the tx is ahead of the chain and the nonce below it is not pending here,
    /// so there is no commitment to bind its key to. `missing` = `got - 1`.
    NonceGap { got: u64, missing: u64 },
    NullifierSpent,
    NullifierPending,
    UnknownAnchor,
    /// M-2: `lamport_pk` / `sig` are not `PK_LEN` / `SIG_LEN` bytes (or the payload
    /// cannot be encoded into a signing digest) — structurally never valid.
    BadEnvelope,
    /// M-2: `pk_commit(lamport_pk)` opens neither the account's `auth_commit` nor the
    /// `next_auth` of the pending predecessor — a key that is not this account's.
    AuthMismatch,
    /// M-2: the key is the account's, the Lamport signature over the signing digest
    /// is not.
    BadSignature,
    /// R18: a `ChannelOpen` asking for more than `hk_state::MAX_CHANNEL_STEPS` links —
    /// past the activation it can never open, and before it it is the setup for the
    /// unbounded settle. Refused by the tx's own bytes, before any hash.
    ChannelTooLong { max_steps: u32 },
    /// R18: a `ChannelSettle` whose `delta` (`hk_state::State::settle_delta`: `step` minus
    /// the channel's `highest_step_settled` on this node's chain; `step` itself on a
    /// channel the chain does not know) exceeds `hk_state::MAX_SETTLE_DELTA` — the chain
    /// would hash every link from that word to the tip under the chain mutex before apply
    /// could say yes or no (the delta is what the rule caps; the proposer budgets the
    /// links — `state.rs`). One lookup here, no hash.
    SettleDeltaTooLarge { delta: u64 },
    /// R18 review (2026-10-08): a `ChannelSettle` whose links from the tip
    /// (`crate::state::settle_cost` — what `verify_settlement` hashes today) exceed the
    /// proposer's per-block budget `crate::state::MAX_SETTLE_LINKS_PER_BLOCK`, so no block
    /// this node builds could ever carry it: refused here rather than parked forever (the
    /// pool-exhaustion vector the module doc describes). Reachable only on a channel opened
    /// before the height — the consensus cap keeps a post-height channel inside the budget.
    SettleTooCostly { links: u64 },
    /// HR-1 (v0.19.11): a `MintToPool` / `ShieldedSpend` whose stealth ciphertext exceeds
    /// [`MAX_STEALTH_CT_BYTES`] — refused by the tx's own bytes, before any hash, like
    /// `ChannelTooLong`. `len` is the offending field's length.
    StealthTooLarge { len: usize },
    /// HR-2 (v0.19.12): a `ShieldedSpend` whose two output commitments are the same note.
    /// The chain appends both leaves under one nullifier, so the second is unspendable for
    /// good; this node's pool and proposals refuse the shape (the state machine does not —
    /// a consensus rule for it is planned for a later consensus release).
    DuplicateOutput,
    /// v0.19.12: an `AssetRegister` whose `symbol` fails `hk_state::assets::valid_symbol`
    /// — the rule apply refuses it by (`BadSymbol`) — refused by the tx's own bytes, before any
    /// hash. `len` is the symbol's length in bytes.
    BadSymbol { len: usize },
    /// v0.19.12: an `AssetBurn` whose `destination` is longer than
    /// `hk_state::assets::MAX_BURN_DESTINATION` — apply's `BurnDestinationTooLong` — refused by
    /// the tx's own bytes, before any hash. `len` is the destination's length.
    BurnDestinationTooLong { len: usize },
    /// v0.19.12: a tx whose block encoding ([`tx_encoded_len`]) is larger than
    /// [`MAX_TX_BYTES`], refused by its own bytes before any hash. `len` is that size.
    TxTooLarge { len: usize },
    /// v0.19.12: the pool's pending bytes plus this tx's would pass its byte cap
    /// ([`MAX_POOL_BYTES`] unless overridden) — refused for now, not for good: the pool drains as
    /// blocks commit.
    PoolBytesFull { pending: usize, size: usize, max: usize },
    /// v0.19.12: this sender's pending bytes plus this tx's would pass its quota
    /// ([`MAX_SENDER_PENDING_BYTES`]) — refused until some of its pending txs are included.
    SenderBytesFull { pending: usize, size: usize, max: usize },
    /// v0.19.13: a block refused this very transaction after the envelope checks and its txid
    /// is still remembered — refused for now, not for good: `until` is the chain height from
    /// which the same signed bytes are admitted again. Nothing follows for the sender.
    RefusedRecently { until: u64 },
    /// v0.19.13: a pool transaction of this sender was refused — its proof did not verify at the
    /// door, or, on a node without a verifier, a block refused it — and its proof wait is not
    /// over. It concerns only the sender's transactions that carry a pool proof; `until` is the
    /// chain height from which those are admitted again.
    ProofWait { until: u64 },
    /// v0.19.13: the sender cannot pay the envelope fee apply charges at the next height —
    /// apply's `InsufficientFee`, by the same arithmetic.
    InsufficientFee { have: hk_primitives::Amount, need: hk_primitives::Amount },
    /// v0.19.13: a `Transfer` whose amount the sender's balance, after the envelope fee, does
    /// not cover — apply's `InsufficientBalance`, by the same arithmetic.
    InsufficientBalance { have: hk_primitives::Amount, need: hk_primitives::Amount },
    /// v0.19.13: a `Transfer` of amount zero or a `MintToPool` of value zero — apply's
    /// `ZeroAmount` — refused by the tx's own bytes, before any hash, at any nonce.
    ZeroAmount,
    /// v0.19.13: the door verified this pool tx's proof against the tx's own public values and
    /// it does not verify, or the verification gave no answer (rpc.rs `door_proof_check`) —
    /// now, or on an earlier try whose txid the pool remembers. The sender's next transactions
    /// that carry a pool proof wait (`ProofWait`); a repeat of remembered bytes changes nothing.
    PoolProofRejected,
    /// v0.19.13: the door's proof-verification slot is taken (rpc.rs `POOL_PROOF_VERIFY_SLOTS`,
    /// one) — answered at once, nothing queued.
    ProofVerifyBusy,
    /// v0.19.13: this sender already has a pool tx pending whose proof nothing has verified
    /// (one per sender) — refused until that one is included.
    UncheckedProofPending,
    /// v0.19.13: the pending pool txs whose proof nothing has verified, plus this one, would
    /// pass [`MAX_UNCHECKED_PROOF_BYTES`] — refused for now: the pool drains as blocks commit.
    UncheckedProofBytesFull { pending: usize, size: usize, max: usize },
    /// The links of the settlements pending in the pool, plus this settle's
    /// (`crate::state::settle_cost`), would pass [`MAX_PENDING_SETTLE_LINKS`] — refused for
    /// now: the links come back as pending settles are included or leave the pool. It
    /// concerns a `ChannelSettle` with a cost and no other transaction. The answer carries no
    /// number: it reads the same at every entry point, whatever is pending.
    SettleBudgetFull,
}

impl AdmitError {
    pub fn as_str(&self) -> String {
        match self {
            AdmitError::Full => "mempool full".into(),
            AdmitError::DuplicateTx => "duplicate: tx already in mempool".into(),
            AdmitError::DuplicateSlot { pending_nonce } => {
                format!("duplicate: a tx for this sender at nonce {pending_nonce} is already pending (replacement not supported)")
            }
            AdmitError::UnknownSender => "unknown sender account".into(),
            AdmitError::StaleNonce { expected, got } => {
                format!("stale nonce: account is at {expected}, tx has {got}")
            }
            AdmitError::FutureNonce { current, got } => {
                format!("nonce too far ahead: account is at {current}, tx has {got} (window {NONCE_WINDOW})")
            }
            AdmitError::NonceGap { got, missing } => {
                format!("nonce gap: tx has {got} but no tx at nonce {missing} is pending for this sender (submit in nonce order)")
            }
            AdmitError::NullifierSpent => "nullifier already spent on-chain".into(),
            AdmitError::NullifierPending => {
                "nullifier already pending in the mempool".into()
            }
            AdmitError::UnknownAnchor => "unknown or expired pool anchor".into(),
            AdmitError::BadEnvelope => {
                format!("malformed envelope: lamport_pk must be {PK_LEN} bytes and sig {SIG_LEN} bytes")
            }
            AdmitError::AuthMismatch => "lamport pk does not open the account auth commitment".into(),
            AdmitError::BadSignature => "bad signature".into(),
            // R18: hk-state's receipt wording, byte for byte (its Display) — the two
            // refusals read the same at the door and in a receipt, and the numbers are
            // hk-state's, not repeated here.
            AdmitError::ChannelTooLong { max_steps } => {
                hk_state::StateError::ChannelTooLong { max_steps: u64::from(*max_steps), max: MAX_CHANNEL_STEPS }.to_string()
            }
            AdmitError::SettleDeltaTooLarge { delta } => {
                hk_state::StateError::SettleDeltaTooLarge { delta: *delta, max: MAX_SETTLE_DELTA }.to_string()
            }
            // R18 review: admission wording (no receipt ever says this — the tx never
            // rides), like `NonceGap`; the number is the proposer's budget.
            AdmitError::SettleTooCostly { links } => {
                format!("settle too costly to propose ({links} links from the tip, max {MAX_SETTLE_LINKS_PER_BLOCK} per block until verification is incremental — settle in pieces)")
            }
            // HR-1: admission wording — no receipt ever says this; the number is the cap.
            AdmitError::StealthTooLarge { len } => {
                format!("stealth ciphertext too large ({len} B, max {MAX_STEALTH_CT_BYTES})")
            }
            // HR-2: admission wording — the chain accepts the shape, this node does not carry it.
            AdmitError::DuplicateOutput => {
                "duplicate output commitment: both outputs of this spend are the same note — the second would be unspendable".into()
            }
            // Admission wording that opens as hk-state's receipt does ("bad asset symbol",
            // "burn destination too long") and names the length and the bound; the bounds are
            // hk-state's constants, not repeated here.
            AdmitError::BadSymbol { len } => {
                format!("bad asset symbol ({len} B; 1-{MAX_SYMBOL_LEN} of [A-Za-z0-9._-], letter first)")
            }
            AdmitError::BurnDestinationTooLong { len } => {
                format!("burn destination too long ({len} B, max {MAX_BURN_DESTINATION})")
            }
            AdmitError::TxTooLarge { len } => {
                format!("transaction too large ({len} B encoded, max {MAX_TX_BYTES})")
            }
            // Capacity, not the tx's fault — "retry later".
            AdmitError::PoolBytesFull { pending, size, max } => {
                format!("mempool full ({pending} B pending + {size} B, max {max} B) — retry later")
            }
            AdmitError::SenderBytesFull { pending, size, max } => {
                format!("too many bytes pending for this sender ({pending} B pending + {size} B, max {max} B) — retry later, once some are included")
            }
            // v0.19.13: admission wording — no receipt says these; the height is the chain
            // height from which the door admits again what it names.
            AdmitError::RefusedRecently { until } => {
                format!("this transaction was refused in a block — the same signed bytes are admitted again once the chain is at height {until}")
            }
            AdmitError::ProofWait { until } => {
                format!("a pool transaction of this sender was refused — its transactions that carry a pool proof are admitted again once the chain is at height {until}")
            }
            // v0.19.13: hk-state's receipt wording, byte for byte (its Display) — the two
            // refusals read the same at the door and in a receipt.
            AdmitError::InsufficientFee { have, need } => {
                hk_state::StateError::InsufficientFee { have: *have, need: *need }.to_string()
            }
            AdmitError::InsufficientBalance { have, need } => {
                hk_state::StateError::InsufficientBalance { have: *have, need: *need }.to_string()
            }
            AdmitError::ZeroAmount => hk_state::StateError::ZeroAmount.to_string(),
            // v0.19.13: the door's own verdict on a proof — it opens as the receipt does.
            AdmitError::PoolProofRejected => "pool proof rejected (it does not verify)".into(),
            // Capacity, not the tx's fault — "retry later".
            AdmitError::ProofVerifyBusy => "busy: the node is verifying another pool proof — retry later".into(),
            AdmitError::UncheckedProofPending => {
                "an unverified pool transaction of this sender is already pending — retry later, once it is included".into()
            }
            AdmitError::UncheckedProofBytesFull { pending, size, max } => {
                format!("too many bytes of unverified pool transactions pending ({pending} B pending + {size} B, max {max} B) — retry later")
            }
            // Capacity, not the tx's fault: the pending settlements take the whole budget
            // ([`MAX_PENDING_SETTLE_LINKS`], eight blocks' worth of links).
            AdmitError::SettleBudgetFull => {
                "the pool holds as many settlements as eight blocks carry: send this one again in a few blocks".into()
            }
        }
    }

    /// v0.19.12: a refusal by the pool's capacity — its count cap, its byte cap or the
    /// sender's pending bytes — rather than by anything in the tx itself. v0.19.13: the quota
    /// of pool txs with an unverified proof and the door's verification slot are capacity too.
    /// So is the budget of pending settlement links. (Kept in every build; the tests of the
    /// doors read it.)
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_capacity(&self) -> bool {
        matches!(
            self,
            AdmitError::Full
                | AdmitError::PoolBytesFull { .. }
                | AdmitError::SenderBytesFull { .. }
                | AdmitError::ProofVerifyBusy
                | AdmitError::UncheckedProofPending
                | AdmitError::UncheckedProofBytesFull { .. }
                | AdmitError::SettleBudgetFull
        )
    }

    /// A refusal the restore at start meets as a matter of course
    /// ([`Mempool::restore_admitted`]) and does not count: the transaction is in the pool
    /// already, because the snapshot's list and the mempool log both hold it (`DuplicateTx`);
    /// or the chain has passed its nonce (`StaleNonce`). Every other refusal is a rule or a cap
    /// that keeps the transaction out now, and is counted. A transaction at a nonce that an
    /// earlier one of the list holds (`DuplicateSlot`) is not counted by that answer: the
    /// restore judges it once more with the place free, and counts by the second answer.
    fn routine_at_restore(&self) -> bool {
        matches!(self, AdmitError::DuplicateTx | AdmitError::DuplicateSlot { .. } | AdmitError::StaleNonce { .. })
    }
}

/// What the state-free half of admission said about one envelope (R17 review, 2026-10-06):
/// the two hashes of M-2, computed by [`Mempool::envelope_verdict`] with no lock held and
/// consumed by [`Mempool::try_admit_verified`] under the locks. Carries verdicts, not
/// decisions, so the consumer applies them at the same positions `try_admit` does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeVerdict {
    /// `lamport::pk_commit(&tx.lamport_pk)` — `None` when the frame was refused before any
    /// hash: wrong lengths (M-2 (a)), an over-cap `ChannelOpen` (R18), an over-cap stealth
    /// ciphertext (HR-1) or a field or size rule; `signature` then carries which, and
    /// the consumer refuses exactly as `try_admit` does.
    pk_commit: Option<[u8; 32]>,
    /// M-2 (b): `Ok` when `State::verify_envelope` accepted the signature over the tx's own
    /// bytes; `BadSignature`, or `BadEnvelope` when the signing digest cannot form. With
    /// `pk_commit == None`: `BadEnvelope`, `ChannelTooLong`, (HR-1) `StealthTooLarge` or
    /// `BadSymbol` / `BurnDestinationTooLong` / `TxTooLarge`, the hash-free refusal.
    signature: Result<(), AdmitError>,
}

impl EnvelopeVerdict {
    /// HR-1 (v0.19.11): the refusal this verdict reached BEFORE any hash — wrong lengths
    /// (`BadEnvelope`), an over-cap `ChannelOpen` (`ChannelTooLong`), an over-cap stealth
    /// ciphertext (`StealthTooLarge`) or, since v0.19.12, a field or size rule
    /// (`BadSymbol`, `BurnDestinationTooLong`, `TxTooLarge`) — or `None` when the two hashes
    /// ran. A `BadSignature`
    /// is deliberately not reported here: `try_admit_verified` judges it at its own position,
    /// after the account, nonce and key checks, so the bundle door (`rpc::submit_bundle`,
    /// which fails fast on this before taking the chain lock) keeps the one precedence of
    /// reasons `hoisted_verdict_and_try_admit_agree` pins. The fields stay private.
    pub fn hash_free_refusal(&self) -> Option<AdmitError> {
        if self.pk_commit.is_none() {
            self.signature.clone().err()
        } else {
            None
        }
    }
}

/// v0.19.12: one pending tx and what the pool keeps beside it — its txid, computed at admission
/// or restore (the prunes and `hk_getMempool` read it), and its encoded size
/// ([`tx_encoded_len`]), the unit of the byte caps.
struct Pending {
    tx: SignedTx,
    id: [u8; 32],
    size: usize,
    /// v0.19.13: a pool tx that carries a proof nothing verified before it entered the pool
    /// — counted in the pool's quota of such txs while it is pending.
    unchecked_proof: bool,
    /// The link cost the door computed for it when it entered the pool
    /// (`crate::state::settle_cost` against the chain of that moment): 0 for everything but a
    /// `ChannelSettle` with a cost. Counted in the pool's pending settlement links while it is
    /// pending, and given back by this very number when it leaves.
    links: u64,
}

/// v0.19.13: a refused block tx as the pool's commit rules read it ([`Mempool::note_block`]).
/// state.rs `commit_prune_sets` lists the block's txs that were refused after the envelope
/// checks ([`refused_after_the_envelope`]) — the ones their sender's own key signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusedTx {
    pub sender: AccountId,
    pub nonce: u64,
    pub id: [u8; 32],
    /// The tx is a `MintToPool` / `ShieldedSpend` that carries a proof of its own.
    pub pool_proof: bool,
}

/// v0.19.13: a bounded memory of txids, each kept until the chain reaches a height. This
/// node's own, in memory only. `order` holds the entries as they were put — the heights never
/// fall — so the oldest is found without a pass over the map.
struct TxidMemory {
    until: HashMap<[u8; 32], u64>,
    order: VecDeque<([u8; 32], u64)>,
    cap: usize,
}

impl TxidMemory {
    fn new(cap: usize) -> Self {
        Self { until: HashMap::new(), order: VecDeque::new(), cap: cap.max(1) }
    }

    /// While `id` is remembered with the chain at `height`: the height from which it is not.
    fn until(&self, id: &[u8; 32], height: u64) -> Option<u64> {
        self.until.get(id).copied().filter(|until| *until > height)
    }

    /// `id` was put and is still held, whatever the chain's height.
    fn holds(&self, id: &[u8; 32]) -> bool {
        self.until.contains_key(id)
    }

    /// Remember `id` until the chain is at `until` (a later call for the same txid renews
    /// it). In a full memory the oldest entries make room.
    fn remember(&mut self, id: [u8; 32], until: u64) {
        if self.until.insert(id, until) == Some(until) {
            return; // remembered until that very height already: `order` has the entry
        }
        self.order.push_back((id, until));
        while self.until.len() > self.cap || self.order.len() > 2 * self.cap {
            if !self.forget_oldest() {
                break;
            }
        }
    }

    /// Drop the oldest entry of `order`, and its txid unless a later entry renewed it.
    fn forget_oldest(&mut self) -> bool {
        let Some((id, until)) = self.order.pop_front() else {
            return false;
        };
        if self.until.get(&id) == Some(&until) {
            self.until.remove(&id);
        }
        true
    }

    /// Forget every txid whose height the chain, at `height`, has reached.
    fn expire(&mut self, height: u64) {
        while self.order.front().is_some_and(|(_, until)| *until <= height) {
            self.forget_oldest();
        }
    }
}

/// v0.19.13: one sender's entry in the proof-wait table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProofWait {
    /// The wait, in blocks, that the sender's last counted transaction gave it.
    blocks: u64,
    /// The chain height from which the sender's proof-carrying txs are admitted and proposed
    /// again.
    until: u64,
    /// The chain height at which that transaction was counted.
    refused_at: u64,
}

impl ProofWait {
    /// The wait is over and the sender's last counted transaction is
    /// [`PROOF_WAIT_FORGET_BLOCKS`] or more behind `height`: the sender starts again.
    fn forgotten_at(&self, height: u64) -> bool {
        self.until <= height && height.saturating_sub(self.refused_at) >= PROOF_WAIT_FORGET_BLOCKS
    }
}

/// v0.19.13: the senders whose transactions that carry a pool proof wait, after a proof of
/// their own that did not verify — this node's own table, in memory only (a restarted node
/// starts with none), at most `cap` senders. `by_end` orders the same entries by the height
/// their wait ends at, so the entry whose wait ends first is found without a pass over the
/// table; every change goes through `refused` or `forget`, which keep the two in step.
struct ProofWaits {
    by_sender: HashMap<AccountId, ProofWait>,
    by_end: std::collections::BTreeSet<(u64, AccountId)>,
    cap: usize,
    /// The height from which the next commit drops the forgotten entries.
    next_sweep: u64,
}

impl ProofWaits {
    fn new(cap: usize) -> Self {
        Self { by_sender: HashMap::new(), by_end: Default::default(), cap: cap.max(1), next_sweep: 0 }
    }

    /// While `sender`'s proof wait lasts at chain height `height`: the height from which its
    /// proof-carrying txs are admitted and proposed again.
    fn until(&self, sender: &AccountId, height: u64) -> Option<u64> {
        self.by_sender.get(sender).map(|w| w.until).filter(|until| *until > height)
    }

    /// With the chain at `height`, a new transaction of `sender` that carries a pool proof
    /// was counted (its proof did not verify at the door, or — on a node without a verifier —
    /// a block refused it): the wait is [`PROOF_WAIT_FIRST_BLOCKS`] blocks, or twice the
    /// sender's last wait up to [`PROOF_WAIT_MAX_BLOCKS`] when the table still knows it.
    /// A new sender in a full table takes the place of the entry whose wait ends first.
    /// Returns the height from which the sender's proof-carrying txs are admitted again.
    fn refused(&mut self, sender: AccountId, height: u64) -> u64 {
        let blocks = match self.by_sender.get(&sender) {
            Some(w) if !w.forgotten_at(height) => w.blocks.saturating_mul(2).min(PROOF_WAIT_MAX_BLOCKS),
            _ => PROOF_WAIT_FIRST_BLOCKS,
        };
        let wait = ProofWait { blocks, until: height.saturating_add(blocks), refused_at: height };
        match self.by_sender.insert(sender, wait) {
            Some(old) => {
                self.by_end.remove(&(old.until, sender));
            }
            None => {
                // `by_end` does not hold the new entry yet: it is never the one that makes room
                while self.by_sender.len() > self.cap {
                    let Some(first) = self.by_end.iter().next().copied() else {
                        break;
                    };
                    self.by_end.remove(&first);
                    self.by_sender.remove(&first.1);
                }
            }
        }
        self.by_end.insert((wait.until, sender));
        wait.until
    }

    /// `sender` leaves the table: a pool transaction of its own applied, or the entry is
    /// forgotten.
    fn forget(&mut self, sender: &AccountId) {
        if let Some(old) = self.by_sender.remove(sender) {
            self.by_end.remove(&(old.until, *sender));
        }
    }

    /// Every [`PROOF_WAIT_SWEEP_BLOCKS`] blocks: drop the entries forgotten at `height`.
    fn sweep(&mut self, height: u64) {
        if height < self.next_sweep {
            return;
        }
        self.next_sweep = height.saturating_add(PROOF_WAIT_SWEEP_BLOCKS);
        let gone: Vec<AccountId> =
            self.by_sender.iter().filter(|(_, w)| w.forgotten_at(height)).map(|(sender, _)| *sender).collect();
        for sender in gone {
            self.forget(&sender);
        }
    }
}

pub struct Mempool {
    q: VecDeque<Pending>,
    ids: HashSet<[u8; 32]>,
    /// (sender, nonce) → that pending tx's `next_auth`: the commitment the tx at
    /// nonce + 1 must open (M-2 binding walk). Membership alone is `DuplicateSlot`.
    keys: HashMap<(AccountId, u64), H256>,
    nullifiers: HashSet<[u8; 32]>,
    /// Σ `size` over `q`, and the same per sender (an entry only while it has a tx pending).
    bytes: usize,
    sender_bytes: HashMap<AccountId, usize>,
    cap: usize,
    /// The pool's byte cap ([`MAX_POOL_BYTES`] or `HK_MEMPOOL_BYTES`) and one sender's
    /// ([`MAX_SENDER_PENDING_BYTES`]).
    byte_cap: usize,
    sender_cap: usize,
    /// v0.19.13: the txids a block refused after the envelope checks, each for
    /// [`REFUSED_TXID_BLOCKS`] blocks ([`Mempool::note_block`]): not admitted, not proposed.
    refused: TxidMemory,
    /// v0.19.13: the txids of pool txs already judged — a proof that did not verify at the
    /// door, or (without a verifier) an unverified pool tx a block refused. A repeat of one is
    /// answered at once and counts for nothing ([`FAILED_PROOF_TXID_CAP`]).
    failed_proofs: TxidMemory,
    /// v0.19.13: the senders whose transactions that carry a pool proof wait
    /// ([`Mempool::note_refused_proof`], [`Mempool::note_block`]).
    proof_waits: ProofWaits,
    /// v0.19.13: Σ `size` over the pending pool txs whose proof nothing has verified, and
    /// their senders — one such tx per sender, [`MAX_UNCHECKED_PROOF_BYTES`] in all.
    unchecked_proof_bytes: usize,
    unchecked_proof_senders: HashSet<AccountId>,
    /// Σ `links` over `q`: the links of the pending settlements, each as the door costed it
    /// when it entered — at most [`MAX_PENDING_SETTLE_LINKS`]. It rises only where a tx is
    /// indexed (`push`) and falls only where one is unindexed (`unindex`).
    settle_links_pending: u64,
    /// v0.19.13: the verifier the RPC door checks a pool tx's proof with before the tx enters
    /// the pool; `None` when the node has none (`HkApp::new` sets it beside the chain's).
    proof_verifier: Option<DoorProofVerifier>,
}

impl Default for Mempool {
    fn default() -> Self {
        let cap = std::env::var("HK_MEMPOOL_CAP")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n: &usize| *n > 0)
            .unwrap_or(DEFAULT_CAP);
        let byte_cap = std::env::var("HK_MEMPOOL_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n: &usize| *n > 0)
            .unwrap_or(MAX_POOL_BYTES);
        Self::with_caps(cap, byte_cap, MAX_SENDER_PENDING_BYTES)
    }
}

impl Mempool {
    pub fn new(cap: usize) -> Self {
        Self::with_caps(cap, MAX_POOL_BYTES, MAX_SENDER_PENDING_BYTES)
    }

    /// v0.19.12: a pool with explicit byte caps — the pool's and one sender's.
    pub fn with_caps(cap: usize, byte_cap: usize, sender_cap: usize) -> Self {
        Self {
            q: VecDeque::new(),
            ids: HashSet::new(),
            keys: HashMap::new(),
            nullifiers: HashSet::new(),
            bytes: 0,
            sender_bytes: HashMap::new(),
            cap,
            byte_cap,
            sender_cap,
            refused: TxidMemory::new(REFUSED_TXID_CAP),
            failed_proofs: TxidMemory::new(FAILED_PROOF_TXID_CAP),
            proof_waits: ProofWaits::new(PROOF_WAIT_TABLE_CAP),
            unchecked_proof_bytes: 0,
            unchecked_proof_senders: HashSet::new(),
            settle_links_pending: 0,
            proof_verifier: None,
        }
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    /// The links of the settlements pending in the pool, as the door costed each when it
    /// entered: the number the budget of [`MAX_PENDING_SETTLE_LINKS`] is held against. (Kept in
    /// every build; the tests of the restore at start read it.)
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn settle_links_pending(&self) -> u64 {
        self.settle_links_pending
    }

    #[allow(dead_code)] // API completeness next to len()
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// FIFO view — proposal building (`take(room)`), snapshots and the WAL rewrite.
    pub fn iter(&self) -> impl Iterator<Item = &SignedTx> {
        self.q.iter().map(|p| &p.tx)
    }

    /// v0.19.12: the pending txs' txids in FIFO order, as stored at admission or restore
    /// — `hk_getMempool` reads them.
    pub fn pending_ids(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.q.iter().map(|p| &p.id)
    }

    /// v0.19.13: the FIFO view the proposer selects from (state.rs `build_batch`), with the
    /// chain at `chain_height`. It leaves out, each together with its sender's later txs (a
    /// sender's txs apply in nonce order, so those wait behind it):
    ///   * a tx that a block refused and that is still remembered ([`REFUSED_TXID_BLOCKS`]);
    ///   * a tx that carries a pool proof while its sender's proof wait lasts;
    ///   * what passes one sender's share of a block — [`SENDER_TXS_PER_BLOCK`] txs and
    ///     [`SENDER_BYTES_PER_BLOCK`] bytes. The share bounds what one sender puts into one block
    ///     that this node proposes (16 txs, 4 MiB), and nothing more.
    /// Everything left out stays in the pool, in order, for a later block.
    pub fn selectable(&self, chain_height: u64) -> impl Iterator<Item = &SignedTx> {
        let mut offered: HashMap<AccountId, (usize, usize)> = HashMap::new();
        let mut behind: HashSet<AccountId> = HashSet::new();
        self.q
            .iter()
            .filter(move |p| {
                let sender = p.tx.sender;
                if behind.contains(&sender) {
                    return false;
                }
                let (txs, bytes) = offered.get(&sender).copied().unwrap_or((0, 0));
                let left_out = self.refused.until(&p.id, chain_height).is_some()
                    || (carries_pool_proof(&p.tx) && self.proof_waits.until(&sender, chain_height).is_some())
                    || txs >= SENDER_TXS_PER_BLOCK
                    || bytes.saturating_add(p.size) > SENDER_BYTES_PER_BLOCK;
                if left_out {
                    behind.insert(sender);
                    return false;
                }
                offered.insert(sender, (txs + 1, bytes.saturating_add(p.size)));
                true
            })
            .map(|p| &p.tx)
    }

    /// v0.19.13: while `sender`'s proof wait lasts with the chain at `chain_height`, the chain
    /// height from which its txs that carry a pool proof are admitted and proposed again.
    #[cfg(test)]
    pub fn proof_wait_until(&self, sender: &AccountId, chain_height: u64) -> Option<u64> {
        self.proof_waits.until(sender, chain_height)
    }

    /// v0.19.13: while the txid `id` is remembered as refused in a block, with the chain at
    /// `chain_height`: the chain height from which the same signed bytes are admitted again.
    #[cfg(test)]
    pub fn refused_until(&self, id: &[u8; 32], chain_height: u64) -> Option<u64> {
        self.refused.until(id, chain_height)
    }

    /// v0.19.13: what the block committed at `height` leaves in the pool's memory (the live
    /// commit, after the two prunes: state.rs `CommitPrune::note_pool`; a block another node
    /// proposed counts like this node's own). `chain` is the chain after the block; `refused`
    /// lists the block's txs refused after the envelope checks; `applied_pool` names the sender
    /// of each applied pool tx (`MintToPool`, `ShieldedSpend`).
    ///   * Each refused txid is remembered for [`REFUSED_TXID_BLOCKS`] blocks: not admitted and
    ///     not proposed until the chain is at `height` + that many. Nothing follows for its
    ///     sender, however often and by whomever the same bytes are sent.
    ///   * The refused sender's pending txs at higher nonces leave the pool: they cannot apply
    ///     before a tx at the refused nonce does. They stay when the block applied another tx
    ///     at that nonce, or when the pool still holds a tx there (they follow that one).
    ///   * On a node without a verifier, a refused tx that carries a pool proof and was not
    ///     counted before starts or doubles its sender's proof wait — once per block and
    ///     sender, and once per txid: a repeat of the same bytes counts for nothing. A sender
    ///     with an applied pool tx and no such refusal in the block starts again.
    /// Returns how many pending txs left the pool.
    pub fn note_block(
        &mut self,
        height: u64,
        chain: &hk_state::State,
        refused: &[RefusedTx],
        applied_pool: &[AccountId],
    ) -> usize {
        self.refused.expire(height);
        let until = height.saturating_add(REFUSED_TXID_BLOCKS);
        for tx in refused {
            self.refused.remember(tx.id, until);
        }
        let mut counted: HashSet<AccountId> = HashSet::new();
        if self.proof_verifier.is_none() {
            for tx in refused.iter().filter(|tx| tx.pool_proof) {
                if !self.failed_proofs.holds(&tx.id) {
                    self.failed_proofs.remember(tx.id, u64::MAX);
                    if counted.insert(tx.sender) {
                        self.proof_waits.refused(tx.sender, height);
                    }
                }
            }
        }
        for sender in applied_pool {
            if !counted.contains(sender) {
                self.proof_waits.forget(sender);
            }
        }
        self.proof_waits.sweep(height);
        let mut behind: HashMap<AccountId, u64> = HashMap::new();
        for tx in refused {
            let still_next = chain.accounts.get(&tx.sender).is_some_and(|acc| acc.nonce == tx.nonce);
            if still_next && !self.keys.contains_key(&(tx.sender, tx.nonce)) {
                behind.insert(tx.sender, tx.nonce);
            }
        }
        self.drop_runs(&behind)
    }

    /// What a build of this node leaves in the pool's memory for the pending transactions its
    /// dry run left out of the block at `height` (state.rs
    /// `HkApp::leave_out_what_the_chain_would_refuse`, right after [`Mempool::remove_refused`]
    /// took the identical pending transactions out). `left_out` lists the ones refused after
    /// the envelope checks ([`refused_after_the_envelope`]: their sender's own key signed
    /// them); `after` is the dry run's own copy of the chain as the block being built leaves
    /// it. They are treated as a refusal that a committed block carried, [`Mempool::note_block`]:
    ///   * Each txid is remembered for [`REFUSED_TXID_BLOCKS`] blocks counted from `height`,
    ///     the height the block is built for: not admitted and not proposed until the chain
    ///     is at `height` + that many.
    ///   * The sender's pending txs at higher nonces leave the pool when the left-out tx
    ///     stands at the sender's next nonce in `after` and the pool holds no other tx at
    ///     that place: they cannot apply before a tx at that nonce does. `after` is read, not
    ///     the chain the build started from, so this also holds for a tx that was left out
    ///     behind a kept tx of the same sender: in the block being built the kept one takes
    ///     its nonce, and the left-out one stands next.
    /// Nothing follows for a sender: no proof wait starts or grows here, and no txid enters
    /// the memory of judged proofs. Returns how many pending txs left the pool.
    pub fn note_left_out(&mut self, height: u64, after: &hk_state::State, left_out: &[RefusedTx]) -> usize {
        let until = height.saturating_add(REFUSED_TXID_BLOCKS);
        for tx in left_out {
            self.refused.remember(tx.id, until);
        }
        let mut behind: HashMap<AccountId, u64> = HashMap::new();
        for tx in left_out {
            let stands_next = after.accounts.get(&tx.sender).is_some_and(|acc| acc.nonce == tx.nonce);
            if stands_next && !self.keys.contains_key(&(tx.sender, tx.nonce)) {
                behind.insert(tx.sender, tx.nonce);
            }
        }
        self.drop_runs(&behind)
    }

    /// The txids of `txs` as the pool stored them at the door, in the order of `txs`: one
    /// pass over the pool and no hash. Each of `txs` is taken to be the pending transaction
    /// at its (sender, nonce): the caller read `txs` from this pool under the lock it still
    /// holds (state.rs `build_batch`, for its selection). A place the pool does not hold gets
    /// the txid computed from the transaction itself.
    pub fn ids_of(&self, txs: &[SignedTx]) -> Vec<[u8; 32]> {
        let place: HashMap<(AccountId, u64), usize> =
            txs.iter().enumerate().map(|(i, tx)| ((tx.sender, tx.nonce), i)).collect();
        let mut ids: Vec<Option<[u8; 32]>> = vec![None; txs.len()];
        for p in &self.q {
            if let Some(i) = place.get(&(p.tx.sender, p.tx.nonce)) {
                ids[*i] = Some(p.id);
            }
        }
        ids.into_iter().zip(txs).map(|(id, tx)| id.unwrap_or_else(|| txid(tx))).collect()
    }

    /// Drop, for each sender in `from`, its pending txs above the nonce given. One pass;
    /// returns how many left the pool.
    fn drop_runs(&mut self, from: &HashMap<AccountId, u64>) -> usize {
        if from.is_empty() {
            return 0;
        }
        let before = self.q.len();
        let mut kept = VecDeque::with_capacity(before);
        for p in std::mem::take(&mut self.q) {
            let gone = from.get(&p.tx.sender).is_some_and(|nonce| p.tx.nonce > *nonce);
            if gone {
                self.unindex(&p);
            } else {
                kept.push_back(p);
            }
        }
        self.q = kept;
        before - self.q.len()
    }

    /// v0.19.13: the door verified the proof of `sender`'s pool tx `id` and it does not verify
    /// (rpc.rs `door_proof_check`), with the chain at `chain_height`. The sender's proof wait
    /// starts or doubles, and — when `verdict` is true, the verifier's own answer — the txid
    /// is remembered, so that the same bytes are answered at once from now on and never
    /// counted again. (`verdict` false: the verification gave no answer; the txid is not
    /// remembered.)
    /// Returns the chain height from which the sender's proof-carrying txs are admitted again.
    pub fn note_refused_proof(&mut self, sender: AccountId, id: [u8; 32], verdict: bool, chain_height: u64) -> u64 {
        if verdict {
            self.failed_proofs.remember(id, u64::MAX);
        }
        self.proof_waits.refused(sender, chain_height)
    }

    /// v0.19.13: give the door the node's proof verifier (`HkApp::new`, beside the chain's).
    pub fn set_proof_verifier(&mut self, verifier: DoorProofVerifier) {
        self.proof_verifier = Some(verifier);
    }

    /// v0.19.13: the verifier the door checks a pool tx's proof with, when the node has one.
    pub fn proof_verifier(&self) -> Option<DoorProofVerifier> {
        self.proof_verifier.clone()
    }

    /// C2.1 + M-2: the admission pre-check. Refuses what apply would certainly refuse
    /// now — including, since M-2, anything the account's key did not sign — admits
    /// everything else and maintains the indexes. Returns the txid on success.
    ///
    /// The envelope checks reproduce `hk_state::State::apply_tx_at` one for one:
    /// account → nonce → auth-commit binding (`lamport::pk_commit`) → signature
    /// (`State::verify_envelope`, the very function the commit path hands its verdicts
    /// from). The only admission-specific rules are the nonce window and the
    /// predecessor-must-be-pending walk, both documented at the top of the module.
    ///
    /// Tests only — no build of the node holds this function. The node's doors hand in the
    /// envelope's verdict and the txid
    /// ([`try_admit_verified_with_id`](Self::try_admit_verified_with_id),
    /// [`try_admit_proof_checked_with_id`](Self::try_admit_proof_checked_with_id)), and the
    /// restore at start judges by [`try_admit_checks`](Self::try_admit_checks), which is
    /// every check of this function.
    #[cfg(test)]
    pub fn try_admit(
        &mut self,
        tx: SignedTx,
        chain: &hk_state::State,
    ) -> Result<[u8; 32], AdmitError> {
        let (id, size, links) = self.try_admit_checks(&tx, chain)?;
        Ok(self.index_admitted(tx, id, size, links, false))
    }

    /// Every check of `try_admit` (the tests' plain admission), in its order, with nothing
    /// indexed: the map checks, the settle caps and the budget of pending settlement links,
    /// the envelope's two hashes, then everything [`check_gated`](Self::check_gated) asks.
    /// Returns the txid, the encoded size and the link cost the tx is indexed with.
    /// `try_admit` indexes what passes; the restore at start
    /// ([`restore_admitted`](Self::restore_admitted)) judges every pending tx it is handed by
    /// this same function and keeps a refused one in hand to read its txid.
    fn try_admit_checks(&self, tx: &SignedTx, chain: &hk_state::State) -> Result<([u8; 32], usize, u64), AdmitError> {
        // Cheap-first: a cap-full pool, a duplicate, or (R18) a settle too far past the
        // chain's step costs no hash (the restore at start and the tests come through here).
        let (id, size) = self.gate(tx)?;
        let links = self.settle_gate(tx, chain)?;
        let verdict = Self::envelope_verdict(tx);
        self.check_gated(tx, &id, size, chain, &verdict, false)?;
        Ok((id, size, links))
    }

    /// The map checks every admission starts with — the count cap, the pool's byte cap, the
    /// exact duplicate, the pending slot and the sender's pending bytes — O(1), no hash
    /// beyond the txid. Returns the txid and the tx's encoded size. The count cap is read before
    /// any work and the byte cap before the hash (the size is a walk, not a hash): a full pool
    /// costs the WAL replay loop no hash.
    fn gate(&self, tx: &SignedTx) -> Result<([u8; 32], usize), AdmitError> {
        if self.q.len() >= self.cap {
            return Err(AdmitError::Full);
        }
        let size = tx_encoded_len(tx);
        self.byte_room(size)?;
        let id = txid(tx);
        self.gate_with_id(tx, &id, size)?;
        Ok((id, size))
    }

    /// HR-1 (v0.19.11, review item S1): the same checks on a txid the caller already holds —
    /// `rpc::submit_bundle` hashes every bundle tx with no lock held, so nothing is hashed
    /// here. `size` is the tx's encoded size ([`tx_encoded_len`]).
    fn gate_with_id(&self, tx: &SignedTx, id: &[u8; 32], size: usize) -> Result<(), AdmitError> {
        if self.q.len() >= self.cap {
            return Err(AdmitError::Full);
        }
        self.byte_room(size)?;
        if self.ids.contains(id) {
            return Err(AdmitError::DuplicateTx);
        }
        if self.keys.contains_key(&(tx.sender, tx.nonce)) {
            return Err(AdmitError::DuplicateSlot { pending_nonce: tx.nonce });
        }
        self.sender_room(&tx.sender, size)
    }

    /// v0.19.12: the pool's byte cap, for a tx of `size` encoded bytes.
    fn byte_room(&self, size: usize) -> Result<(), AdmitError> {
        if self.bytes.saturating_add(size) > self.byte_cap {
            return Err(AdmitError::PoolBytesFull { pending: self.bytes, size, max: self.byte_cap });
        }
        Ok(())
    }

    /// v0.19.12: `sender`'s pending-bytes quota, for a tx of `size` encoded bytes.
    fn sender_room(&self, sender: &AccountId, size: usize) -> Result<(), AdmitError> {
        let pending = self.sender_bytes.get(sender).copied().unwrap_or(0);
        if pending.saturating_add(size) > self.sender_cap {
            return Err(AdmitError::SenderBytesFull { pending, size, max: self.sender_cap });
        }
        Ok(())
    }

    /// The state-free half of admission (R17 review, 2026-10-06): the M-2 lengths check,
    /// the key commitment (one SHAKE over 16 KiB) and the Lamport signature (256 SHAKEs)
    /// over the tx's OWN bytes — nothing here reads the chain or the pool, so
    /// `rpc::admit_one` runs it BEFORE taking the chain and mempool locks and hands the
    /// result to [`try_admit_verified`](Self::try_admit_verified). Same function as the
    /// commit path (`hk_state::State::verify_envelope`), so a verdict computed here is the
    /// one apply would reach.
    pub fn envelope_verdict(tx: &SignedTx) -> EnvelopeVerdict {
        // M-2 (a): structural envelope check, before any hashing — `lamport::verify`
        // refuses these lengths too, but refusing them here names the reason and costs
        // nothing. An empty pk/sig (the pre-M-2 parking frame) stops right here.
        if tx.lamport_pk.len() != PK_LEN || tx.sig.len() != SIG_LEN {
            return EnvelopeVerdict { pk_commit: None, signature: Err(AdmitError::BadEnvelope) };
        }
        // R18: a ChannelOpen past MAX_CHANNEL_STEPS is refused by its own bytes — state-free
        // and O(1), so it sits here with the lengths check and never reaches a hash on
        // either path (the RPC computes this verdict with no lock held).
        if let Err(e) = Self::channel_open_cap(tx) {
            return EnvelopeVerdict { pk_commit: None, signature: Err(e) };
        }
        // HR-1: an over-cap stealth ciphertext is refused by its own bytes too — the same
        // place, the same cost (one length compare per field), the same `None`.
        if let Some(len) = stealth_ct_over_cap(tx) {
            return EnvelopeVerdict { pk_commit: None, signature: Err(AdmitError::StealthTooLarge { len }) };
        }
        // The asset field rules and the per-tx byte cap, by the tx's own bytes as well —
        // the same place, the same `None` (a few length compares and one size walk, no hash).
        if let Err(e) = Self::field_bounds(tx) {
            return EnvelopeVerdict { pk_commit: None, signature: Err(e) };
        }
        let pk_commit = lamport::pk_commit(&tx.lamport_pk);
        let signature = if hk_state::State::verify_envelope(tx) {
            Ok(())
        } else if signing_digest(&tx.payload, &tx.sender, tx.nonce, &tx.next_auth).is_none() {
            // `verify_envelope` folds "payload would not encode" into `false`; apply
            // splits it back out as `Encode` — do the same (digest only, cheap).
            Err(AdmitError::BadEnvelope)
        } else {
            Err(AdmitError::BadSignature)
        };
        EnvelopeVerdict { pk_commit: Some(pk_commit), signature }
    }

    /// R18, the state-free cap: a `ChannelOpen` may not ask for more than
    /// `hk_state::MAX_CHANNEL_STEPS` links. Reads the payload only; `envelope_verdict`
    /// runs it before the hashes.
    fn channel_open_cap(tx: &SignedTx) -> Result<(), AdmitError> {
        match &tx.payload {
            Tx::ChannelOpen { max_steps, .. } if u64::from(*max_steps) > MAX_CHANNEL_STEPS => {
                Err(AdmitError::ChannelTooLong { max_steps: *max_steps })
            }
            _ => Ok(()),
        }
    }

    /// v0.19.12, the state-free field and size rules: an `AssetRegister` whose `symbol`
    /// fails `hk_state::assets::valid_symbol`, an `AssetBurn` whose `destination` is longer than
    /// `hk_state::assets::MAX_BURN_DESTINATION`, and any tx whose block encoding is larger than
    /// [`MAX_TX_BYTES`]. The two field rules are hk-state's own function and constant — the ones
    /// `do_asset_register` / `do_asset_burn` refuse by — so admission applies the same field
    /// bounds as apply.
    /// Reads the tx only (the symbol rule stops at the length bound first; the size is
    /// [`tx_encoded_len`], a walk that counts a byte field by its length), no hash.
    /// `envelope_verdict` runs it after the stealth cap; the restore at start runs it on every
    /// pending tx it is handed ([`restore_admitted`](Self::restore_admitted)). v0.19.13: a
    /// `Transfer` or a `MintToPool` of amount zero is one more of these rules (`ZeroAmount`,
    /// apply's own refusal and wording).
    pub fn field_bounds(tx: &SignedTx) -> Result<(), AdmitError> {
        match &tx.payload {
            Tx::AssetRegister { symbol, .. } if !valid_symbol(symbol) => {
                return Err(AdmitError::BadSymbol { len: symbol.len() });
            }
            Tx::AssetBurn { destination, .. } if destination.len() > MAX_BURN_DESTINATION => {
                return Err(AdmitError::BurnDestinationTooLong { len: destination.len() });
            }
            // v0.19.13: an amount of zero — apply's `do_transfer` and `do_mint_to_pool` refuse
            // it by the payload alone, so it is refused here at any nonce and, for a pool tx,
            // before its proof is looked at.
            Tx::Transfer { amount, .. } if *amount == 0 => return Err(AdmitError::ZeroAmount),
            Tx::MintToPool { value, .. } if *value == 0 => return Err(AdmitError::ZeroAmount),
            _ => {}
        }
        let len = tx_encoded_len(tx);
        if len > MAX_TX_BYTES {
            return Err(AdmitError::TxTooLarge { len });
        }
        Ok(())
    }

    /// R18, the state-dependent checks: a `ChannelSettle` may not advance its channel by
    /// more than `hk_state::MAX_SETTLE_DELTA` links past the highest step the chain has
    /// settled — `State::settle_delta`, the very number apply caps, so the door and the
    /// receipt can never disagree on it — nor, on a channel the chain does not know, ask
    /// for more than the cap as its `step` (its open pending ahead of it would make the
    /// delta exactly `step`; without the open apply refuses it in O(1) anyway); and (R18
    /// review, 2026-10-08) it may not cost more links than one block this node builds may
    /// carry — `crate::state::settle_cost`, the proposer's own cost function, against
    /// `MAX_SETTLE_LINKS_PER_BLOCK` — because `select_batch_txs` would hold it in every
    /// block and nothing else ever removes it (module doc). Two BTreeMap lookups, no hash,
    /// run right after the three map checks on both entry points. A refunded channel and a
    /// stale or over-max step on a known channel are not the door's call — apply refuses
    /// each in O(1) before hashing and the proposer costs them 0 — and the delta is taken
    /// against the CHAIN, not against a settle pending here (module doc, "What the door
    /// does NOT judge").
    /// Returns the link cost it computed — `settle_cost`, at most one block's budget — and 0
    /// for a tx that is not a `ChannelSettle`: the number the pool's budget of pending
    /// settlement links is asked with ([`settle_room`](Self::settle_room)) and the tx is
    /// indexed with.
    fn channel_settle_cap(tx: &SignedTx, chain: &hk_state::State) -> Result<u64, AdmitError> {
        let Tx::ChannelSettle { id, step, .. } = &tx.payload else {
            return Ok(0);
        };
        match chain.settle_delta(id, *step) {
            Some(delta) if delta > MAX_SETTLE_DELTA => return Err(AdmitError::SettleDeltaTooLarge { delta }),
            None if !chain.channels.contains_key(id) && u64::from(*step) > MAX_SETTLE_DELTA => {
                return Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(*step) });
            }
            _ => {}
        }
        let links = settle_cost(chain, id, *step);
        if links > MAX_SETTLE_LINKS_PER_BLOCK {
            return Err(AdmitError::SettleTooCostly { links });
        }
        Ok(links)
    }

    /// Room in the pool's budget of pending settlement links for a tx that costs `links`:
    /// the pending links plus these may not pass [`MAX_PENDING_SETTLE_LINKS`]. A tx that
    /// costs nothing — every tx that is not a settle, and a settle apply refuses before it
    /// hashes a link — always has room, also in a full budget. One compare, no hash.
    fn settle_room(&self, links: u64) -> Result<(), AdmitError> {
        if links > 0 && self.settle_links_pending.saturating_add(links) > MAX_PENDING_SETTLE_LINKS {
            return Err(AdmitError::SettleBudgetFull);
        }
        Ok(())
    }

    /// What every entry point asks about a settle, right after its map checks and before the
    /// account, nonce and key walk: the settle caps
    /// ([`channel_settle_cap`](Self::channel_settle_cap)), then the room in the budget of
    /// pending settlement links ([`settle_room`](Self::settle_room)). One function for the
    /// plain admission, both forms that take a txid and the precheck, so the four give one
    /// answer. Returns the link cost the tx is indexed with.
    fn settle_gate(&self, tx: &SignedTx, chain: &hk_state::State) -> Result<u64, AdmitError> {
        let links = Self::channel_settle_cap(tx, chain)?;
        self.settle_room(links)?;
        Ok(links)
    }

    /// The state-dependent half of admission, under the locks: cap / duplicate / slot,
    /// the R18 settle cap, account and nonce window, pool lookups, the pending-ratchet
    /// binding of `verdict.pk_commit`, then `verdict.signature` — each refusal at the
    /// position `try_admit` gives it, so the two entry points can never disagree on a
    /// reason. `verdict` must have been computed from THIS `tx` (`envelope_verdict`); the
    /// RPC computes it with no lock held. (The RPC door uses
    /// `try_admit_verified_with_id`, which takes a txid computed outside the locks; this
    /// entry point serves the tests that compare the two doors.)
    #[cfg(test)]
    pub fn try_admit_verified(
        &mut self,
        tx: SignedTx,
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
    ) -> Result<[u8; 32], AdmitError> {
        let (id, size) = self.gate(&tx)?;
        let links = self.settle_gate(&tx, chain)?;
        self.admit_gated(tx, id, size, links, chain, verdict, false)
    }

    /// HR-1 (v0.19.11, review item S1): `try_admit_verified` on a txid the caller already
    /// computed — `id` MUST be `txid(&tx)` — so the bundle door's dry run (`rpc::submit_bundle`),
    /// which hashes with no lock held, hashes nothing under the chain lock in a release build (a
    /// debug build re-hashes here, as the guard). Same checks, same order, same reasons as
    /// `try_admit`.
    pub fn try_admit_verified_with_id(
        &mut self,
        tx: SignedTx,
        id: [u8; 32],
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
    ) -> Result<[u8; 32], AdmitError> {
        debug_assert_eq!(id, txid(&tx), "try_admit_verified_with_id: `id` is not this tx's txid");
        let size = tx_encoded_len(&tx);
        self.gate_with_id(&tx, &id, size)?;
        let links = self.settle_gate(&tx, chain)?;
        self.admit_gated(tx, id, size, links, chain, verdict, false)
    }

    /// v0.19.13: `try_admit_verified_with_id` for a pool tx whose proof the caller verified
    /// against the tx's own public values (rpc.rs `door_proof_check`, on a node that has a
    /// verifier) — the same checks, order and reasons, and the tx is not held to the quota of
    /// pool txs with an unverified proof. `id` MUST be `txid(&tx)`.
    pub fn try_admit_proof_checked_with_id(
        &mut self,
        tx: SignedTx,
        id: [u8; 32],
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
    ) -> Result<[u8; 32], AdmitError> {
        debug_assert_eq!(id, txid(&tx), "try_admit_proof_checked_with_id: `id` is not this tx's txid");
        let size = tx_encoded_len(&tx);
        self.gate_with_id(&tx, &id, size)?;
        let links = self.settle_gate(&tx, chain)?;
        self.admit_gated(tx, id, size, links, chain, verdict, true)
    }

    /// v0.19.13: what the door asks before it verifies a pool tx's proof, under the locks and
    /// with nothing indexed. First the memory of proofs that did not verify here: a repeat of
    /// such a txid is answered `PoolProofRejected` at once — no slot, no verification, nothing
    /// counted. Then every check `try_admit_proof_checked_with_id` makes, so a frame the pool
    /// would refuse anyway (not the account's key, a bad signature, a stale nonce, a value the
    /// balance does not cover, the sender's proof wait, a full pool) costs no verification.
    /// `id` MUST be `txid(tx)`.
    pub fn precheck_with_id(
        &self,
        tx: &SignedTx,
        id: &[u8; 32],
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
    ) -> Result<(), AdmitError> {
        if self.failed_proofs.holds(id) {
            return Err(AdmitError::PoolProofRejected);
        }
        let size = tx_encoded_len(tx);
        self.gate_with_id(tx, id, size)?;
        self.settle_gate(tx, chain)?;
        self.check_gated(tx, id, size, chain, verdict, true)
    }

    /// Everything after the gate and the settle gate, for the entry points that are handed
    /// the envelope's verdict (each runs the two cheap steps exactly once, in the same order):
    /// the checks ([`check_gated`](Self::check_gated)), then the push. `links` is what the
    /// settle gate returned for this tx. `proof_checked`: the caller verified this pool tx's
    /// proof (v0.19.13); a pool tx that carries a proof nothing verified is held to the quota
    /// and counted in it while it is pending.
    #[allow(clippy::too_many_arguments)]
    fn admit_gated(
        &mut self,
        tx: SignedTx,
        id: [u8; 32],
        size: usize,
        links: u64,
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
        proof_checked: bool,
    ) -> Result<[u8; 32], AdmitError> {
        self.check_gated(&tx, &id, size, chain, verdict, proof_checked)?;
        Ok(self.index_admitted(tx, id, size, links, proof_checked))
    }

    /// Index a tx that passed every check of its entry point, with its txid, its encoded size
    /// and the link cost the settle gate returned for it; a pool tx that carries a proof
    /// nothing verified (`proof_checked` false) enters the quota of such txs. Every entry point
    /// and the restore at start put a tx into the pool through here. Returns the txid.
    fn index_admitted(&mut self, tx: SignedTx, id: [u8; 32], size: usize, links: u64, proof_checked: bool) -> [u8; 32] {
        let unchecked_proof = !proof_checked && carries_pool_proof(&tx);
        self.push(tx, id, size, links, unchecked_proof);
        id
    }

    /// The checks of [`admit_gated`](Self::admit_gated), with nothing indexed: the envelope's
    /// hash-free refusal, the account and the nonce window, then (v0.19.13) the memory of
    /// refused txids and the sender's proof wait, the pool lookups, the key binding, the
    /// signature, then (v0.19.13) the fee and the amount at the account's current nonce and
    /// the quota of pool txs with an unverified proof. `id` is the tx's txid.
    fn check_gated(
        &self,
        tx: &SignedTx,
        id: &[u8; 32],
        size: usize,
        chain: &hk_state::State,
        verdict: &EnvelopeVerdict,
        proof_checked: bool,
    ) -> Result<(), AdmitError> {
        // M-2 (a) / R18: refused before any hash was computed — wrong lengths
        // (`BadEnvelope`) or an over-cap ChannelOpen (`ChannelTooLong`); the verdict says which.
        let Some(pk_commit) = verdict.pk_commit else {
            return Err(verdict.signature.clone().err().unwrap_or(AdmitError::BadEnvelope));
        };
        // Envelope preconditions (every tx, shielded relays included, is account-signed).
        let acc = match chain.accounts.get(&tx.sender) {
            Some(acc) => acc,
            None => return Err(AdmitError::UnknownSender),
        };
        let current = acc.nonce;
        if tx.nonce < current {
            return Err(AdmitError::StaleNonce { expected: current, got: tx.nonce });
        }
        if tx.nonce >= current + nonce_window() {
            return Err(AdmitError::FutureNonce { current, got: tx.nonce });
        }
        // v0.19.13: a tx that a block refused is not admitted again while its txid is
        // remembered — refused for now, with the height from which the same bytes are admitted
        // again, whoever sends them (one map lookup; an unknown sender and a nonce outside the
        // window keep their own reasons, just above).
        if let Some(until) = self.refused.until(id, chain.height) {
            return Err(AdmitError::RefusedRecently { until });
        }
        // v0.19.13: the proof wait holds the sender's txs that carry a pool proof, and no
        // other tx of that sender.
        if carries_pool_proof(tx) {
            if let Some(until) = self.proof_waits.until(&tx.sender, chain.height) {
                return Err(AdmitError::ProofWait { until });
            }
        }
        // Pool preconditions (set lookups — still cheap, so still before the hashes).
        if let Tx::ShieldedSpend { anchor, nullifier, out_commitment, out2_commitment, .. } = &tx.payload {
            // HR-2 (v0.19.12, this node's pool and proposals only — the chain still accepts
            // the shape): two identical output commitments are two leaves under ONE
            // nullifier, so the second can never be spent; an honest wallet never builds
            // it, and this node will not carry it. One compare, before the lookups.
            if out_commitment == out2_commitment {
                return Err(AdmitError::DuplicateOutput);
            }
            // P6: the pool is the one whose recent anchors carry `anchor` (the state
            // machine routes the same way); no pool knows it → unknown anchor.
            let pool = match chain.pool_key_of_anchor(anchor).and_then(|k| chain.pool_ref(k)) {
                Some(p) => p,
                None => return Err(AdmitError::UnknownAnchor),
            };
            if pool.nullifiers.contains(&nullifier.0) {
                return Err(AdmitError::NullifierSpent);
            }
            if self.nullifiers.contains(&nullifier.0) {
                return Err(AdmitError::NullifierPending);
            }
        }
        // M-2 (c): the key→account binding, as apply checks it. At the chain's nonce the
        // key must open the account's `auth_commit`; one or more nonces ahead it must
        // open the `next_auth` the pending predecessor committed to — the ratchet apply
        // will have advanced to by the time this tx is reached in the block. Without a
        // pending predecessor there is nothing to bind to, and an unbound slot is the
        // parking spot the attack used: refuse rather than guess.
        let expected = if tx.nonce == current {
            acc.auth_commit
        } else {
            match self.keys.get(&(tx.sender, tx.nonce - 1)) {
                Some(next_auth) => *next_auth,
                None => return Err(AdmitError::NonceGap { got: tx.nonce, missing: tx.nonce - 1 }),
            }
        };
        if pk_commit != expected.0 {
            return Err(AdmitError::AuthMismatch);
        }
        // M-2 (b): the signature — the single most expensive check, so the last one.
        // Same function as the commit path (state.rs `par_bools(.., verify_envelope)`),
        // so a tx admitted here cannot fail the signature at apply, and vice versa.
        verdict.signature.clone()?;
        // v0.19.13: after the envelope, as apply orders them — the fee, then the amount — and
        // only for the sender's next tx: at a higher nonce the sender's own pending txs can
        // still change the balance, so the refusal would not be certain.
        if tx.nonce == current {
            Self::fee_and_amount_cover(tx, chain)?;
        }
        // v0.19.13: last, for a tx that passed everything else — the quota of pool txs
        // whose proof nothing has verified ("retry later").
        if !proof_checked && carries_pool_proof(tx) {
            self.unchecked_proof_room(&tx.sender, size)?;
        }
        Ok(())
    }

    /// v0.19.13: the money checks of apply that cost the door one balance read each
    /// (`State::apply_tx_at`, `do_transfer`, `do_mint_to_pool`), for a tx at its account's
    /// current nonce (the callers ask for no other): the envelope fee apply charges at the next
    /// height — `fee_micro` of `fee_asset` from `fee_from` on — and, for a `Transfer` or a
    /// `MintToPool`, the amount against the balance of its asset, less that fee when the asset
    /// is the fee asset. hk-state's arithmetic, numbers and wording. Every other refusal of the
    /// payload stays apply's.
    fn fee_and_amount_cover(tx: &SignedTx, chain: &hk_state::State) -> Result<(), AdmitError> {
        let fee = if chain.height.saturating_add(1) >= chain.fee_from { chain.fee_micro } else { 0 };
        if fee > 0 {
            let have = chain.balance(&tx.sender, &chain.fee_asset);
            if have < fee {
                return Err(AdmitError::InsufficientFee { have, need: fee });
            }
        }
        let (asset, amount) = match &tx.payload {
            Tx::Transfer { asset, amount, .. } => (asset, *amount),
            Tx::MintToPool { asset, value, .. } => (asset, *value),
            _ => return Ok(()),
        };
        let mut have = chain.balance(&tx.sender, asset);
        if *asset == chain.fee_asset {
            // apply debits the fee first: the amount is taken from the balance it leaves
            have = have.saturating_sub(fee);
        }
        if have < amount {
            return Err(AdmitError::InsufficientBalance { have, need: amount });
        }
        Ok(())
    }

    /// v0.19.13: room in the quota of pool txs whose proof nothing has verified, for one more
    /// of `size` encoded bytes from `sender`: one per sender, [`MAX_UNCHECKED_PROOF_BYTES`] in
    /// all.
    fn unchecked_proof_room(&self, sender: &AccountId, size: usize) -> Result<(), AdmitError> {
        if self.unchecked_proof_senders.contains(sender) {
            return Err(AdmitError::UncheckedProofPending);
        }
        if self.unchecked_proof_bytes.saturating_add(size) > MAX_UNCHECKED_PROOF_BYTES {
            return Err(AdmitError::UncheckedProofBytesFull {
                pending: self.unchecked_proof_bytes,
                size,
                max: MAX_UNCHECKED_PROOF_BYTES,
            });
        }
        Ok(())
    }

    /// Tests only: [`insert_restored`](Self::insert_restored) as a yes/no — false if suppressed
    /// (a duplicate) or refused by a cap.
    #[cfg(test)]
    pub fn insert_unchecked(&mut self, tx: SignedTx) -> bool {
        matches!(self.insert_restored(tx), Ok(true))
    }

    /// Tests only — no build of the node holds this function: put a tx into the pool WITHOUT
    /// the door's chain checks but WITH index maintenance, duplicate suppression and the caps
    /// admission applies (the count, the pool's bytes, the sender's pending bytes, the quota of
    /// pool txs with an unverified proof). The tests use it to build a pool content the door
    /// would not admit — frames without a signature, a tx whose txid the pool remembers — and
    /// then watch the indexes, the proposer's view and the RPC's answers on it. `Ok(true)`
    /// inserted, `Ok(false)` a duplicate (suppressed), `Err` the cap that refused it. A tx put
    /// in this way is indexed with a link cost of 0: no chain is read here.
    #[cfg(test)]
    fn insert_restored(&mut self, tx: SignedTx) -> Result<bool, AdmitError> {
        if self.q.len() >= self.cap {
            return Err(AdmitError::Full);
        }
        let size = tx_encoded_len(&tx);
        self.byte_room(size)?;
        let id = txid(&tx);
        if self.ids.contains(&id) {
            return Ok(false);
        }
        self.sender_room(&tx.sender, size)?;
        // a pool tx's proof is unverified here — held to the quota, and counted in it
        let unchecked_proof = carries_pool_proof(&tx);
        if unchecked_proof {
            self.unchecked_proof_room(&tx.sender, size)?;
        }
        self.push(tx, id, size, 0, unchecked_proof);
        Ok(true)
    }

    /// Tests only — no build of the node holds this function; the node fills its pool at
    /// start through [`restore_admitted`](Self::restore_admitted) alone. Each tx goes through
    /// [`insert_restored`](Self::insert_restored) — no chain checks — unless
    /// [`field_bounds`](Self::field_bounds) refuses it or one of admission's caps does. Returns
    /// (inserted, dropped by those rules and caps); a suppressed duplicate counts as neither.
    #[cfg(test)]
    pub fn restore_unchecked(&mut self, txs: impl IntoIterator<Item = SignedTx>) -> (usize, usize) {
        let (mut restored, mut dropped) = (0usize, 0usize);
        for tx in txs {
            if Self::field_bounds(&tx).is_err() {
                dropped += 1;
                continue;
            }
            match self.insert_restored(tx) {
                Ok(true) => restored += 1,
                Ok(false) => {}
                Err(_) => dropped += 1,
            }
        }
        (restored, dropped)
    }

    /// The pool at start (state.rs `restore_from_store`, after the stored blocks are applied):
    /// the one way a pending tx comes back into the pool. The caller hands the pending list of
    /// the snapshot FIRST and the frames of the mempool log after it; a sender's txs then
    /// arrive in nonce order, so the walk along its pending nonces finds each predecessor.
    /// Each tx is judged against the restored chain by [`field_bounds`](Self::field_bounds) and
    /// then by every check of the plain admission, `try_admit`
    /// ([`try_admit_checks`](Self::try_admit_checks), the same function): the map checks, the
    /// settle caps and the budget of pending settlement links, the envelope with its
    /// signature, the account, the nonce and the key's binding, the fee and the amount at the
    /// account's current nonce. The two txid memories and the proof waits are empty right
    /// after a start: they are memory.
    ///
    /// These are the pool's checks. Two rules of a submission are the RPC door's alone
    /// (rpc.rs `admit_one`) and are not applied here:
    ///   * the refusal of a `MintToPool` / `ShieldedSpend` that carries no proof outside a
    ///     bundle (rpc.rs `refuse_proof_less_pool_tx`): one that the list holds comes back,
    ///     and no quota holds it;
    ///   * the verification of the proof a pool tx carries (rpc.rs `door_proof_check`): no
    ///     proof is verified here, so a restored pool tx that carries one is held to the quota
    ///     of pool txs with an unverified proof, also on a node that has a verifier.
    /// Neither changes what a block does: apply judges every pool tx a block carries.
    ///
    /// A tx at a (sender, nonce) that an earlier tx of the list holds is judged once more with
    /// that place free. When it passes every check it takes the place — in the queue too, so
    /// the sender's txs stay in nonce order — and the earlier tx leaves the pool: the list is
    /// in the order the door admitted, so the later tx is the one the door admitted when the
    /// place had become free again. When it does not pass, the earlier tx stands as it stood.
    /// The sender's txs at higher nonces are not touched either way.
    ///
    /// Returns `(restored, refused)`:
    ///   * `restored` — the txs the pool gained: each tx that entered a free place. A tx that
    ///     takes the place of an earlier one adds nothing to it;
    ///   * `refused` — the txs a rule or a cap of this version keeps out now: a signature that
    ///     does not verify, a key that does not open the account's commitment, a settle the
    ///     settle caps or the budget refuse, a nonce with no pending predecessor (the one
    ///     before it was refused), a field or size rule, a fee or an amount the chain does not
    ///     cover, the pool's caps and quotas — also when the tx stands at a nonce that an
    ///     earlier one holds — and the txs that a later one at their nonce put out of the
    ///     pool. Each such tx counts once, however often the two sources hold it, and not at
    ///     all when a later place in the list brings it in;
    ///   * counted as neither ([`AdmitError::routine_at_restore`]): a tx the pool already
    ///     holds, because both sources carry it; a nonce the chain has passed.
    /// Nothing here fails: a tx that is refused is left out, and the start goes on.
    pub fn restore_admitted(
        &mut self,
        txs: impl IntoIterator<Item = SignedTx>,
        chain: &hk_state::State,
    ) -> (usize, usize) {
        let mut restored = 0usize;
        // the txids the rules and caps refused, or a later tx put out, and that did not enter
        // the pool later in the list: one tx is counted once
        let mut refused: HashSet<[u8; 32]> = HashSet::new();
        for tx in txs {
            let judged = match Self::field_bounds(&tx) {
                Ok(()) => self.try_admit_checks(&tx, chain),
                Err(e) => Err(e),
            };
            match judged {
                Ok((id, size, links)) => {
                    // refused at its first place in the list and admitted at a later one (its
                    // predecessor came in between): it is in the pool, so it is not counted
                    refused.remove(&id);
                    self.index_admitted(tx, id, size, links, false);
                    restored += 1;
                }
                Err(AdmitError::DuplicateSlot { .. }) => {
                    // an earlier tx of the list holds this tx's nonce: take that one out of
                    // the pool and judge this one with the place free
                    let Some(place) = self.place_of(&tx.sender, tx.nonce) else {
                        continue;
                    };
                    let Some(earlier) = self.take_at(place) else {
                        continue;
                    };
                    let with_the_place_free = self.try_admit_checks(&tx, chain);
                    match with_the_place_free {
                        Ok((later_id, size, links)) => {
                            // it passes: it stands where the earlier one stood, and the
                            // earlier one is counted
                            self.index_admitted(tx, later_id, size, links, false);
                            self.move_last_to(place);
                            refused.remove(&later_id);
                            refused.insert(earlier.id);
                        }
                        Err(e) => {
                            // it does not: the earlier one is back as it stood
                            self.put_at(place, earlier);
                            if !e.routine_at_restore() {
                                refused.insert(txid(&tx));
                            }
                        }
                    }
                }
                Err(e) if e.routine_at_restore() => {}
                Err(_) => {
                    refused.insert(txid(&tx));
                }
            }
        }
        (restored, refused.len())
    }

    /// Where the pending tx of `sender` at `nonce` stands in the queue, if the pool holds one.
    /// One pass over the queue, no hash.
    fn place_of(&self, sender: &AccountId, nonce: u64) -> Option<usize> {
        self.q.iter().position(|p| p.tx.sender == *sender && p.tx.nonce == nonce)
    }

    /// Take the pending tx at `place` out of the queue, the indexes and the counters
    /// ([`unindex`](Self::unindex)), and hand it back with what the pool kept beside it.
    fn take_at(&mut self, place: usize) -> Option<Pending> {
        let p = self.q.remove(place)?;
        self.unindex(&p);
        Some(p)
    }

    /// Put a tx that [`take_at`](Self::take_at) took out back at `place`, with the txid, the
    /// size, the link cost and the quota mark it was indexed with: the queue, the indexes and
    /// the counters are then what they were before it was taken.
    fn put_at(&mut self, place: usize, p: Pending) {
        self.push(p.tx, p.id, p.size, p.links, p.unchecked_proof);
        self.move_last_to(place);
    }

    /// Move the queue's last tx to `place`; the txs that stood from `place` on stand one
    /// further back, in their order.
    fn move_last_to(&mut self, place: usize) {
        if place >= self.q.len() {
            return;
        }
        if let Some(last) = self.q.pop_back() {
            self.q.insert(place, last);
        }
    }

    /// Index and queue an admitted or restored tx, with its txid and encoded size; the byte
    /// totals grow by `size`. v0.19.13: `unchecked_proof` — a pool tx that carries a proof
    /// nothing verified — also enters the quota of such txs. `links` — the settle's link cost
    /// as the door computed it, 0 for every other tx — is kept beside the tx and added to the
    /// pool's pending settlement links: the one place that counter rises.
    fn push(&mut self, tx: SignedTx, id: [u8; 32], size: usize, links: u64, unchecked_proof: bool) {
        self.ids.insert(id);
        self.keys.insert((tx.sender, tx.nonce), tx.next_auth);
        if let Tx::ShieldedSpend { nullifier, .. } = &tx.payload {
            self.nullifiers.insert(nullifier.0);
        }
        self.bytes = self.bytes.saturating_add(size);
        let sender = self.sender_bytes.entry(tx.sender).or_insert(0);
        *sender = sender.saturating_add(size);
        if unchecked_proof {
            self.unchecked_proof_bytes = self.unchecked_proof_bytes.saturating_add(size);
            self.unchecked_proof_senders.insert(tx.sender);
        }
        self.settle_links_pending = self.settle_links_pending.saturating_add(links);
        self.q.push_back(Pending { tx, id, size, unchecked_proof, links });
    }

    /// Unindex a tx leaving the queue: its stored txid and size; the byte totals shrink
    /// by its size, and a sender with nothing left pending leaves the per-sender map. Its
    /// stored link cost leaves the pool's pending settlement links: the one place that counter
    /// falls, and every way out of the pool comes through here — an applied slot and a refused
    /// tx's identical copy ([`remove_included`](Self::remove_included),
    /// [`remove_refused`](Self::remove_refused)), a tx no block can carry (state.rs
    /// `build_batch`, through `remove_included`), the run behind a refused tx
    /// ([`note_block`](Self::note_block)) and, at a start, a tx that a later one of the list
    /// takes the place of ([`restore_admitted`](Self::restore_admitted)).
    fn unindex(&mut self, p: &Pending) {
        self.ids.remove(&p.id);
        self.keys.remove(&(p.tx.sender, p.tx.nonce));
        if let Tx::ShieldedSpend { nullifier, .. } = &p.tx.payload {
            self.nullifiers.remove(&nullifier.0);
        }
        self.bytes = self.bytes.saturating_sub(p.size);
        if let Some(sender) = self.sender_bytes.get_mut(&p.tx.sender) {
            *sender = sender.saturating_sub(p.size);
            if *sender == 0 {
                self.sender_bytes.remove(&p.tx.sender);
            }
        }
        // v0.19.13: its place in the quota of pool txs with an unverified proof comes back
        if p.unchecked_proof {
            self.unchecked_proof_bytes = self.unchecked_proof_bytes.saturating_sub(p.size);
            self.unchecked_proof_senders.remove(&p.tx.sender);
        }
        // the links it was indexed with come back to the budget of pending settlement links
        self.settle_links_pending = self.settle_links_pending.saturating_sub(p.links);
    }

    /// C2.2: commit-time prune. One O(mempool) pass with O(1) membership tests
    /// (the v0 code was O(mempool × included) via nested `any`). Returns removed count.
    pub fn remove_included(&mut self, included: &[(AccountId, u64)]) -> usize {
        if included.is_empty() {
            return 0;
        }
        let gone: HashSet<(AccountId, u64)> = included.iter().copied().collect();
        let before = self.q.len();
        let mut kept = VecDeque::with_capacity(before);
        for p in std::mem::take(&mut self.q) {
            if gone.contains(&(p.tx.sender, p.tx.nonce)) {
                self.unindex(&p);
            } else {
                kept.push_back(p);
            }
        }
        self.q = kept;
        before - self.q.len()
    }

    /// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the commit-time prune for the
    /// block's REFUSED txs (`remove_included` is the prune for the APPLIED ones; state.rs
    /// `commit_prune_sets` splits a block's receipts into the two). Each entry is a refused
    /// block tx's (sender, nonce) and txid. Semantics — applied ⇒ pruned by slot (the nonce is
    /// consumed, every pending tx there is dead); refused ⇒ the identical pending tx only (a
    /// refusal ratchets no nonce and burns no nullifier, `State::apply_tx_at`, so a different
    /// pending tx at the same slot may still apply and stays). Correctness, hash-free:
    /// `ids.contains(id)` means the identical tx is pending here; the sender and the nonce are
    /// inside the txid preimage and one tx occupies a slot (`DuplicateSlot`), so pruning that
    /// slot removes exactly it — no queued tx's txid is recomputed to find it, and `unindex`
    /// reads each removed tx's stored txid; the common case — nothing refused is pending —
    /// costs no pass either. Before v0.19.11 the commit path pruned
    /// every block tx's slot whatever its receipt, so a refused bundle tx naming a victim's
    /// pending (account, nonce) evicted the victim's honest tx on every node that committed
    /// the block (HR-1, the eviction axis). Returns the removed count.
    pub fn remove_refused(&mut self, refused: &[((AccountId, u64), [u8; 32])]) -> usize {
        let slots: Vec<(AccountId, u64)> =
            refused.iter().filter(|(_, id)| self.ids.contains(id)).map(|(slot, _)| *slot).collect();
        self.remove_included(&slots)
    }
}

/// HR-1 (v0.19.11), the state-free stealth cap: the length of the first stealth ciphertext
/// field of a `MintToPool` / `ShieldedSpend` that exceeds [`MAX_STEALTH_CT_BYTES`], or `None`
/// (any other payload, or every field inside the cap). Reads the payload only; both doors call
/// it — `Mempool::envelope_verdict` before the hashes and `rpc::bundle_shape_verdict` before
/// the bundle queue — so the two refuse the same bytes by the same number.
pub fn stealth_ct_over_cap(tx: &SignedTx) -> Option<usize> {
    let fields: &[&Vec<u8>] = match &tx.payload {
        Tx::MintToPool { stealth_ct, .. } => &[stealth_ct],
        Tx::ShieldedSpend { stealth_ct, stealth_ct2, .. } => &[stealth_ct, stealth_ct2],
        _ => &[],
    };
    fields.iter().map(|f| f.len()).find(|len| *len > MAX_STEALTH_CT_BYTES)
}

/// v0.19.13: a `MintToPool` / `ShieldedSpend` that carries a proof of its own. (A proof-less
/// one is covered by a bundle's aggregate; it reaches a pool through the bundle door's dry
/// run, or at a start from a list that holds one, and is not held to the quota of pool txs
/// with an unverified proof.)
pub(crate) fn carries_pool_proof(tx: &SignedTx) -> bool {
    matches!(&tx.payload, Tx::MintToPool { proof, .. } | Tx::ShieldedSpend { proof, .. } if !proof.is_empty())
}

/// v0.19.13: whether `tx`'s proof verifies against the public values the chain derives from
/// the tx's own fields — `hk_state::expected_mint_public` / `expected_spend_public`, the
/// statements apply verifies against (`do_mint_to_pool`, `do_shielded_spend`). True for a tx
/// that is not a pool tx. What apply checks against its state (the anchor, the nullifier, the
/// balance) is not checked here.
pub(crate) fn pool_proof_verifies(verifier: &dyn hk_state::pool::ProofVerifier, tx: &SignedTx) -> bool {
    match &tx.payload {
        Tx::MintToPool { value, commitment, proof, .. } => {
            verifier.verify_mint(proof, &hk_state::expected_mint_public(commitment, *value))
        }
        Tx::ShieldedSpend { anchor, nullifier, out_commitment, out2_commitment, fee, credit, proof, .. } => verifier
            .verify_spend(
                proof,
                &hk_state::expected_spend_public(anchor, nullifier, out_commitment, out2_commitment, *fee, credit),
            ),
        _ => true,
    }
}

/// v0.19.13: whether a refused block tx's receipt (the reason in `hk_state::Receipt::result`)
/// is one that `State::apply_tx_at` gives AFTER the envelope checks — the fee, or the payload.
/// Apply judges the envelope first (the account, the nonce, the key's binding to the account,
/// the encoding, the signature), so a tx refused later was signed by its account's own key
/// for the position it names; the pool's commit rules ([`Mempool::note_block`]) read only
/// those. The reasons that count are named here, one by one, in hk-state's own wording
/// (`StateError`'s Display, compared, not copied): a reason this list does not name — an
/// envelope check, or one a later hk-state adds — does not count.
pub(crate) fn refused_after_the_envelope(reason: &str) -> bool {
    static COUNTED: std::sync::OnceLock<(Vec<String>, Vec<String>)> = std::sync::OnceLock::new();
    let (whole, opening) = COUNTED.get_or_init(|| {
        use hk_state::StateError as E;
        // the fee step and every refusal of a payload, whole
        let whole: Vec<String> = [
            E::UnknownMandate,
            E::DuplicateMandate,
            E::NotHolder,
            E::MandateAssetMismatch,
            E::UnknownChannel,
            E::DuplicateChannel,
            E::ChannelIdMismatch,
            E::ChannelRefunded,
            E::NotExpired,
            E::BadSettlement,
            E::BadStep,
            E::Overflow,
            E::ZeroAmount,
            E::PoolProofInvalid,
            E::PoolUnknownAnchor,
            E::PoolDoubleSpend,
            E::PoolAssetMismatch,
            E::PoolValueRange,
            E::PoolFeeNeedsCredit,
            E::PoolFull,
            E::AccountExists,
            E::AccountIdMismatch,
            E::UnknownAsset,
            E::AssetExists,
            E::AssetIdMismatch,
            E::BadSymbol,
            E::BadDecimals,
            E::NotIssuer,
            E::PolicyForbids,
            E::AssetPaused,
            E::AccountFrozen,
            E::NotPoolEligible,
            E::BurnDestinationTooLong,
        ]
        .iter()
        .map(|e| e.to_string())
        .collect();
        // a reason that carries numbers: its wording up to the first of them
        let up_to_its_numbers = |e: E| e.to_string().split('0').next().unwrap_or_default().to_string();
        let opening = vec![
            up_to_its_numbers(E::InsufficientFee { have: 0, need: 0 }),
            up_to_its_numbers(E::InsufficientBalance { have: 0, need: 0 }),
            up_to_its_numbers(E::SettleDeltaTooLarge { delta: 0, max: 0 }),
            up_to_its_numbers(E::ChannelTooLong { max_steps: 0, max: 0 }),
            // `StateError::Mandate`: this opening, then the mandate tree's own reason
            "mandate: ".to_string(),
        ];
        (whole, opening)
    });
    whole.iter().any(|w| w == reason) || opening.iter().any(|o| !o.is_empty() && reason.starts_with(o.as_str()))
}

/// v0.19.12: the bytes `tx` takes in a block. `Batch::encode` writes every tx with
/// `bincode::serialize` (the fixed-int options) and the format-aware byte fields of
/// `hk_state::tx` go out raw, so a batch's transaction list is 8 B (its length) plus the sum
/// of these (`tests::encoded_len_is_what_a_tx_adds_to_a_block`). `bincode::serialized_size`
/// walks the same `Serialize` impl with the same options and only counts — a byte field adds
/// its length without being read or copied — so the cost is a few hundred steps per tx
/// whatever its proof weighs, and no copy of the tx is made. The walk does not fail for these
/// types; if it ever did, the size counts as `usize::MAX`, i.e. too large for every bound.
pub fn tx_encoded_len(tx: &SignedTx) -> usize {
    bincode::serialized_size(tx).ok().and_then(|n| usize::try_from(n).ok()).unwrap_or(usize::MAX)
}

/// HR-1 (v0.19.11, review item M6): the ONE chain-and-signer fixture the hk-node test modules
/// share — `mempool::tests`, `rpc::hr1_tests` and `state::hr1_tests` import it, so the three
/// doors are judged on the same accounts, keys, anchors and payloads. Genesis accounts behind
/// REAL L-ratchet commitments (M-2: the door opens them), funded in `ASSET`, the genesis pool's
/// first anchor as the recent anchor, `demo::Wallet` (the faucet's and the CLI's signer)
/// signing at any ratchet position.
#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::*;
    use crate::demo::{commit_at, Wallet};
    use hk_primitives::{Amount, H256};

    /// The transfer asset; unregistered, so `asset_gate` is a no-op and a funded
    /// account's transfer applies cleanly (the admission↔apply agreement test).
    pub(crate) const ASSET: H256 = H256([7; 32]);

    /// The size `hk_wallet::seal_note` produces for a memo-less note — the ML-KEM-768
    /// ciphertext ‖ `noteenc::seal`(value 8 B ‖ rho 32 B ‖ rcm 32 B) ‖ its tag — derived from
    /// the code's own constants, not a literal; `tests::
    /// hr1_a_stealth_ciphertext_over_the_cap_is_refused_before_any_hash` seals a real note
    /// and checks it is this many bytes (1,192).
    pub(crate) const LEGIT_CT: usize = hk_crypto::mlkem::CT_LEN + 72 + hk_crypto::noteenc::TAG_LEN;

    pub(crate) fn acct(i: u8) -> AccountId {
        H256([i; 32])
    }

    /// The L-ratchet seed of account `i` — the one secret the tests hold per account.
    pub(crate) fn seed(i: u8) -> Vec<u8> {
        vec![i]
    }

    /// A minimal chain with `n` genesis accounts (ids 1..=n), each at nonce 0 behind a
    /// REAL L-ratchet commitment (M-2: the door now opens it) and funded in `ASSET`.
    pub(crate) fn mini_chain(n: u8) -> hk_state::State {
        mini_chain_with_fee(n, 0)
    }

    /// `mini_chain` with the U4 envelope fee set to `fee_micro` of `hk_state::FEE_ASSET` from
    /// height 1 and every account funded with 1,000 of it — so a test can watch a refused tx's
    /// fee come back (`state::hr1_tests`). `0` = no fee (the genesis `fee` stays `None`).
    pub(crate) fn mini_chain_with_fee(n: u8, fee_micro: Amount) -> hk_state::State {
        let accounts = (1..=n)
            .map(|i| hk_state::GenesisAccount { id: acct(i), auth_commit: commit_at(&seed(i), 0) })
            .collect();
        let mut alloc: Vec<(AccountId, H256, Amount)> = (1..=n).map(|i| (acct(i), ASSET, 1_000)).collect();
        let fee = if fee_micro > 0 {
            alloc.extend((1..=n).map(|i| (acct(i), hk_state::FEE_ASSET, 1_000)));
            Some(hk_state::GenesisFee { micro: fee_micro, from_height: 1, asset: None })
        } else {
            None
        };
        hk_state::State::from_genesis(&hk_state::Genesis { time: 0, accounts, alloc, fee, assets: vec![] })
            .expect("mini genesis")
    }

    /// `mini_chain(n)` (`n` at least 2) with one open PayWord channel on it: account 1 funds a
    /// root mandate and opens a channel of `max_steps` links to account 2 (block 1, account 1's
    /// nonces 0 and 1), and the channel's settled step is then put at `settled` — the number
    /// the door and the proposer cost a settle from. `max_steps` above
    /// `hk_state::MAX_CHANNEL_STEPS` is the shape of a channel opened before the height of
    /// the consensus cap (a genesis state never reaches that height). The door hashes no word,
    /// so the tip is any value and a settle built on this chain carries any word. Returns the
    /// chain — at height 1, account 1 at nonce 2, every other account at nonce 0 — and the
    /// channel's id.
    pub(crate) fn chain_with_channel(n: u8, max_steps: u32, settled: u32) -> (hk_state::State, H256) {
        let accounts = (1..=n)
            .map(|i| hk_state::GenesisAccount { id: acct(i), auth_commit: commit_at(&seed(i), 0) })
            .collect();
        // every account holds 1,000 of ASSET; account 1 holds the channel's escrow beside it
        // (unit price 1 × `max_steps`)
        let escrow = max_steps as Amount;
        let alloc: Vec<(AccountId, H256, Amount)> =
            (1..=n).map(|i| (acct(i), ASSET, if i == 1 { 1_000 + escrow } else { 1_000 })).collect();
        let mut chain =
            hk_state::State::from_genesis(&hk_state::Genesis { time: 0, accounts, alloc, fee: None, assets: vec![] })
                .expect("channel genesis");
        let mandate = H256([0xA0; 32]);
        let tip = H256([0xD0; 32]);
        // the open is account 1's nonce 1 (the root mandate is its nonce 0)
        let id = hk_state::State::derive_channel_id(&acct(1), &acct(2), &tip, 1);
        let block = vec![
            sign_at(1, 0, Tx::MandateCreate {
                id: mandate,
                parent: None,
                holder: acct(1),
                asset: ASSET,
                rate_per_sec: 0,
                buffer_max: escrow,
                per_tx_max: escrow,
                initial_buffer: escrow,
                expiry: 1_000_000,
                tier: 0,
            }),
            sign_at(1, 1, Tx::ChannelOpen {
                id,
                mandate,
                payee: acct(2),
                asset: ASSET,
                tip,
                unit_price: 1,
                max_steps,
                expiry: 1_000_000,
            }),
        ];
        for r in chain.apply_block(1, 0, &block).expect("block 1 applies") {
            assert!(r.result.is_ok(), "tx {} refused at apply: {:?}", r.index, r.result);
        }
        chain.channels.get_mut(&id).expect("the channel is open").state.highest_step_settled = u64::from(settled);
        (chain, id)
    }

    /// The genesis pool's first anchor (the empty-tree root `from_genesis` seals) — or, on a
    /// chain that has applied blocks, its latest sealed anchor; recent either way.
    pub(crate) fn anchor(chain: &hk_state::State) -> H256 {
        H256(*chain.pool.latest_anchor().expect("genesis seals an anchor"))
    }

    /// Sign `payload` for account `sender` at ratchet position `nonce` with the crate's own
    /// L-ratchet wallet (`demo::Wallet`, the faucet's and the account CLI's signer). Keys are
    /// deterministic in (seed, nonce), so any slot can be signed on demand and re-signed
    /// after a prune.
    pub(crate) fn sign_at(sender: u8, nonce: u64, payload: Tx) -> SignedTx {
        Wallet::from_seed(seed(sender), acct(sender), nonce).sign(payload)
    }

    /// Sign `payload` claiming to be `sender`, but with `signer`'s key: a VALID Lamport
    /// signature under a key that is not the account's (the wrong-key attacker).
    pub(crate) fn sign_as(sender: u8, signer: u8, nonce: u64, payload: Tx) -> SignedTx {
        Wallet::from_seed(seed(signer), acct(sender), nonce).sign(payload)
    }

    pub(crate) fn transfer_payload(amount: Amount) -> Tx {
        Tx::Transfer { to: acct(99), asset: ASSET, amount }
    }

    pub(crate) fn transfer(sender: u8, nonce: u64) -> SignedTx {
        sign_at(sender, nonce, transfer_payload(1))
    }

    /// A proof-less spend (a bundle tx's shape) with empty stealth fields.
    pub(crate) fn spend_payload(anchor: H256, nf: u8) -> Tx {
        sealed_spend_payload(anchor, nf, vec![], vec![])
    }

    /// A proof-less spend carrying the given stealth ciphertexts.
    pub(crate) fn sealed_spend_payload(anchor: H256, nf: u8, stealth_ct: Vec<u8>, stealth_ct2: Vec<u8>) -> Tx {
        Tx::ShieldedSpend {
            anchor,
            nullifier: H256([nf; 32]),
            out_commitment: H256([1; 32]),
            out2_commitment: H256([2; 32]),
            fee: 0,
            credit: None,
            mandate: None,
            proof: vec![],
            stealth_ct,
            stealth_ct2,
        }
    }

    /// The signature covers the payload, so the anchor is fixed BEFORE signing.
    pub(crate) fn spend(sender: u8, nonce: u64, nf: u8, anchor: H256) -> SignedTx {
        sign_at(sender, nonce, spend_payload(anchor, nf))
    }

    /// A proof-less shield (a bundle tx's shape) with the given stealth ciphertext.
    pub(crate) fn mint_payload(stealth_ct: Vec<u8>) -> Tx {
        Tx::MintToPool { asset: ASSET, value: 1, commitment: H256([6; 32]), proof: vec![], stealth_ct }
    }

    /// A shield with a proof of its own — what `hk_submitTx` carries (the mempool checks no
    /// proof; `rpc::admit_one` is where a proof-less one is refused).
    pub(crate) fn proven_mint_payload(stealth_ct: Vec<u8>) -> Tx {
        Tx::MintToPool { asset: ASSET, value: 1, commitment: H256([0x5a; 32]), proof: vec![1, 2, 3], stealth_ct }
    }

    /// v0.19.13: a stand-in verifier for the door tests. A proof verifies exactly when it is
    /// the bincode of the public values the caller derived from the tx — so a test sees which
    /// values a proof was verified against — and every call is counted.
    #[derive(Default)]
    pub(crate) struct EchoVerifier {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl EchoVerifier {
        /// How many proofs this verifier was asked about.
        pub(crate) fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn echo<T: serde::Serialize>(&self, proof: &[u8], expected: &T) -> bool {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            bincode::serialize(expected).map(|b| b.as_slice() == proof).unwrap_or(false)
        }
    }

    impl hk_state::pool::ProofVerifier for EchoVerifier {
        fn verify_spend(&self, proof: &[u8], expected: &hk_spend_circuit::SpendPublic) -> bool {
            self.echo(proof, expected)
        }
        fn verify_mint(&self, proof: &[u8], expected: &hk_spend_circuit::MintPublic) -> bool {
            self.echo(proof, expected)
        }
    }

    /// A shield of `value` whose proof the [`EchoVerifier`] accepts: the bincode of the shield's
    /// own public values. The commitment is `c` in every byte.
    pub(crate) fn echo_mint_payload(value: Amount, c: u8) -> Tx {
        let commitment = H256([c; 32]);
        let proof = bincode::serialize(&hk_state::expected_mint_public(&commitment, value))
            .expect("the public values encode");
        Tx::MintToPool { asset: ASSET, value, commitment, proof, stealth_ct: vec![] }
    }

    /// `spend_payload` with a proof the [`EchoVerifier`] accepts: the bincode of the spend's own
    /// public values.
    pub(crate) fn echo_spend_payload(anchor: H256, nf: u8) -> Tx {
        let mut payload = spend_payload(anchor, nf);
        if let Tx::ShieldedSpend { anchor, nullifier, out_commitment, out2_commitment, fee, credit, proof, .. } =
            &mut payload
        {
            let expected =
                hk_state::expected_spend_public(anchor, nullifier, out_commitment, out2_commitment, *fee, credit);
            *proof = bincode::serialize(&expected).expect("the public values encode");
        }
        payload
    }

    /// What `demo_agg` builds: one account, three proof-less spends at consecutive nonces
    /// with fresh nullifiers (`nf0`, `nf0 + 1`, `nf0 + 2`) against a recent anchor, each with
    /// a sealed output of the legitimate size.
    pub(crate) fn demo_bundle(chain: &hk_state::State, sender: u8, nf0: u8) -> Vec<SignedTx> {
        let a = anchor(chain);
        (0..3u64)
            .map(|n| sign_at(sender, n, sealed_spend_payload(a, nf0 + n as u8, vec![0x5c; LEGIT_CT], vec![])))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::anchor as genesis_anchor;
    use super::test_fixtures::*;
    use super::*;
    use crate::demo::commit_at;
    use hk_primitives::{Amount, H256};

    /// The pre-M-2 parking frame: a syntactically complete tx with no key and no
    /// signature. Before M-2 the door admitted it.
    fn unsigned_transfer(sender: u8, nonce: u64) -> SignedTx {
        SignedTx {
            sender: acct(sender),
            nonce,
            payload: transfer_payload(1),
            next_auth: H256([0; 32]),
            lamport_pk: vec![],
            sig: vec![],
        }
    }

    fn assert_nothing_indexed(mp: &Mempool) {
        assert_eq!(mp.len(), 0);
        assert!(mp.ids.is_empty() && mp.keys.is_empty() && mp.nullifiers.is_empty());
        // and no pending bytes, in all or per sender
        assert_eq!(mp.bytes, 0);
        assert!(mp.sender_bytes.is_empty());
        // and no pending settlement links
        assert_eq!(mp.settle_links_pending, 0);
    }

    #[test]
    fn admit_and_duplicate_refusal() {
        let chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        let tx = transfer(1, 0);
        let id = mp.try_admit(tx.clone(), &chain).expect("first admit");
        assert_eq!(mp.len(), 1);
        // exact duplicate → DuplicateTx
        assert_eq!(mp.try_admit(tx, &chain), Err(AdmitError::DuplicateTx));
        // same (sender, nonce), different payload, properly signed → DuplicateSlot
        let tx2 = sign_at(1, 0, transfer_payload(2));
        assert_eq!(
            mp.try_admit(tx2, &chain),
            Err(AdmitError::DuplicateSlot { pending_nonce: 0 })
        );
        assert_eq!(mp.len(), 1);
        assert!(mp.ids.contains(&id));
    }

    #[test]
    fn nonce_rules() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(16);
        // gap nonces inside the window queue fine (0 then 1)
        mp.try_admit(transfer(1, 0), &chain).unwrap();
        mp.try_admit(transfer(1, 1), &chain).unwrap();
        // unknown sender
        assert_eq!(mp.try_admit(transfer(9, 0), &chain), Err(AdmitError::UnknownSender));
        // beyond window
        assert_eq!(
            mp.try_admit(transfer(1, NONCE_WINDOW), &chain),
            Err(AdmitError::FutureNonce { current: 0, got: NONCE_WINDOW })
        );
        // stale is impossible at nonce 0; simulate by admitting to a chain whose
        // account advanced: mini_chain starts at 0, so check the comparator directly.
        assert!(matches!(
            Mempool::new(4).try_admit(transfer(1, 0), &chain),
            Ok(_)
        ));
    }

    #[test]
    fn stale_nonce_refused_after_the_chain_advances() {
        let mut chain = mini_chain(1);
        let t0 = transfer(1, 0);
        let receipts = chain.apply_block(1, 0, &[t0.clone()]).expect("block applies");
        assert!(receipts[0].result.is_ok(), "{:?}", receipts[0].result);
        let mut mp = Mempool::new(16);
        assert_eq!(
            mp.try_admit(t0, &chain),
            Err(AdmitError::StaleNonce { expected: 1, got: 0 })
        );
        // and the ratcheted account's next key binds to the chain's new auth_commit
        mp.try_admit(transfer(1, 1), &chain).expect("nonce 1 binds to the ratcheted commit");
    }

    #[test]
    fn shielded_nullifier_rules() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(16);
        // genesis pool: latest root IS a recent anchor
        let anchor = genesis_anchor(&chain);
        mp.try_admit(spend(1, 0, 0x11, anchor), &chain).expect("first spend admits");
        // same nullifier, different envelope slot → NullifierPending
        assert_eq!(mp.try_admit(spend(1, 1, 0x11, anchor), &chain), Err(AdmitError::NullifierPending));
        // bogus anchor → UnknownAnchor (slot 1 is still free — the refusal above indexed nothing)
        assert_eq!(
            mp.try_admit(spend(1, 1, 0x22, H256([0xAA; 32])), &chain),
            Err(AdmitError::UnknownAnchor)
        );
    }

    /// HR-2 (v0.19.12): a spend whose two outputs are the same commitment is refused at the
    /// door — through `try_admit` (hk_submitTx / gossip) and through the bundle dry run's
    /// `try_admit_verified_with_id` alike — before any pool lookup; an ordinary spend admits.
    /// KILL: drop the `out_commitment == out2_commitment` compare from `admit_gated` and both
    /// doors admit the duplicate (the chain would then append two leaves under one nullifier).
    #[test]
    fn hr2_duplicate_output_commitments_are_refused_at_both_doors() {
        let chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        let anchor = genesis_anchor(&chain);
        let dup_payload = |anchor: H256, nf: u8| Tx::ShieldedSpend {
            anchor,
            nullifier: H256([nf; 32]),
            out_commitment: H256([3; 32]),
            out2_commitment: H256([3; 32]),
            fee: 0,
            credit: None,
            mandate: None,
            proof: vec![],
            stealth_ct: vec![],
            stealth_ct2: vec![],
        };
        let dup = sign_at(1, 0, dup_payload(anchor, 0x41));
        assert_eq!(mp.try_admit(dup.clone(), &chain), Err(AdmitError::DuplicateOutput));
        assert_eq!(
            AdmitError::DuplicateOutput.as_str(),
            "duplicate output commitment: both outputs of this spend are the same note — the second would be unspendable"
        );
        // the bundle door: hashed outside the locks, judged inside — the same refusal
        let verdict = Mempool::envelope_verdict(&dup);
        assert_eq!(mp.try_admit_verified_with_id(dup.clone(), txid(&dup), &chain, &verdict), Err(AdmitError::DuplicateOutput));
        assert_nothing_indexed(&mp);
        // the compare comes before the anchor lookup: a duplicate on a bogus anchor is still
        // named for what it is
        assert_eq!(mp.try_admit(sign_at(1, 0, dup_payload(H256([0xAA; 32]), 0x42)), &chain), Err(AdmitError::DuplicateOutput));
        // distinct outputs: admits
        mp.try_admit(spend(1, 0, 0x43, anchor), &chain).expect("an ordinary spend admits");
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn cap_refusal() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(2);
        mp.try_admit(transfer(1, 0), &chain).unwrap();
        mp.try_admit(transfer(1, 1), &chain).unwrap();
        assert_eq!(mp.try_admit(transfer(1, 2), &chain), Err(AdmitError::Full));
    }

    #[test]
    fn prune_removes_only_included_and_unindexes() {
        let chain = mini_chain(3);
        let mut mp = Mempool::new(64);
        for n in 0..4 {
            mp.try_admit(transfer(1, n), &chain).unwrap();
        }
        mp.try_admit(transfer(2, 0), &chain).unwrap();
        let anchor = genesis_anchor(&chain);
        let s = spend(3, 0, 0x33, anchor);
        mp.try_admit(s.clone(), &chain).unwrap();
        assert_eq!(mp.len(), 6);

        let removed =
            mp.remove_included(&[(acct(1), 0), (acct(1), 1), (acct(3), 0), (acct(9), 7)]);
        assert_eq!(removed, 3);
        assert_eq!(mp.len(), 3);
        // freed slots re-admit (indexes were cleaned)
        mp.try_admit(transfer(1, 0), &chain).expect("slot freed after prune");
        // the pruned spend's id, slot AND nullifier are free again
        mp.try_admit(s, &chain).expect("nullifier freed after prune");
        // survivors intact, FIFO order kept
        let nonces: Vec<u64> =
            mp.iter().filter(|t| t.sender == acct(1)).map(|t| t.nonce).collect();
        assert_eq!(nonces, vec![2, 3, 0]);
    }

    #[test]
    fn insert_unchecked_suppresses_duplicates_and_indexes() {
        // The tests' own way into the pool (no build of the node has it): a frame is indexed
        // without the door's checks, and a second copy is suppressed.
        let mut mp = Mempool::new(8);
        let tx = unsigned_transfer(1, 5);
        assert!(mp.insert_unchecked(tx.clone()));
        assert!(!mp.insert_unchecked(tx.clone()));
        assert_eq!(mp.len(), 1);
        assert_eq!(mp.keys.get(&(acct(1), 5)), Some(&tx.next_auth));
    }

    // ---- M-2 (R17, 2026-10-06): the envelope is verified at the door ----

    #[test]
    fn unsigned_tx_refused_before_anything_is_indexed() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(16);
        // (a) no key, no signature — the parking frame — stops at the length check
        assert_eq!(mp.try_admit(unsigned_transfer(1, 0), &chain), Err(AdmitError::BadEnvelope));
        // right lengths, all zero: a key that is not the account's
        let mut zeroed = unsigned_transfer(1, 0);
        zeroed.lamport_pk = vec![0; PK_LEN];
        zeroed.sig = vec![0; SIG_LEN];
        assert_eq!(mp.try_admit(zeroed, &chain), Err(AdmitError::AuthMismatch));
        // (b) the account's own key, signature zeroed
        let mut nosig = transfer(1, 0);
        nosig.sig = vec![0; SIG_LEN];
        assert_eq!(mp.try_admit(nosig, &chain), Err(AdmitError::BadSignature));
        // one flipped bit in a real signature
        let mut flipped = transfer(1, 0);
        flipped.sig[100] ^= 1;
        assert_eq!(mp.try_admit(flipped, &chain), Err(AdmitError::BadSignature));
        // the signature covers the payload …
        let mut tampered = transfer(1, 0);
        if let Tx::Transfer { amount, .. } = &mut tampered.payload {
            *amount = 999;
        }
        assert_eq!(mp.try_admit(tampered, &chain), Err(AdmitError::BadSignature));
        // … and next_auth (a swapped ratchet commitment is a different message)
        let mut swapped = transfer(1, 0);
        swapped.next_auth = H256([0xEE; 32]);
        assert_eq!(mp.try_admit(swapped, &chain), Err(AdmitError::BadSignature));
        // none of it touched the pool: nothing to WAL, nothing to gossip
        assert_nothing_indexed(&mp);
        // the real thing still admits
        mp.try_admit(transfer(1, 0), &chain).expect("signed tx admits");
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn wrong_key_tx_refused_at_chain_and_along_the_pending_ratchet() {
        let chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        // a VALID Lamport signature under account 2's key, claiming to be account 1
        assert_eq!(
            mp.try_admit(sign_as(1, 2, 0, transfer_payload(1)), &chain),
            Err(AdmitError::AuthMismatch)
        );
        assert_nothing_indexed(&mp);
        // account 1's real nonce 0 goes in; now nonce 1 binds to ITS next_auth …
        mp.try_admit(transfer(1, 0), &chain).unwrap();
        // … which account 2's key at index 1 does not open
        assert_eq!(
            mp.try_admit(sign_as(1, 2, 1, transfer_payload(1)), &chain),
            Err(AdmitError::AuthMismatch)
        );
        // while account 1's own key at index 1 does
        mp.try_admit(transfer(1, 1), &chain).expect("the ratchet's next key binds");
        assert_eq!(mp.len(), 2);
    }

    #[test]
    fn unsigned_tx_cannot_hold_a_victims_slot() {
        // The R17 censorship case: before M-2 an unsigned frame at (victim, nonce) was
        // admitted, and DuplicateSlot then refused the victim's real tx for free.
        let chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        let victim = 1u8;
        // attacker parks an unsigned frame at the victim's current nonce → refused
        assert_eq!(mp.try_admit(unsigned_transfer(victim, 0), &chain), Err(AdmitError::BadEnvelope));
        // attacker parks a frame signed with THEIR OWN key at the victim's nonce → refused
        assert_eq!(
            mp.try_admit(sign_as(victim, 2, 0, transfer_payload(1)), &chain),
            Err(AdmitError::AuthMismatch)
        );
        // attacker parks ahead, at nonce 2, before the victim has anything pending →
        // nothing to bind to, refused (not left unbound for DuplicateSlot to defend)
        assert_eq!(
            mp.try_admit(sign_as(victim, 2, 2, transfer_payload(1)), &chain),
            Err(AdmitError::NonceGap { got: 2, missing: 1 })
        );
        assert_nothing_indexed(&mp);
        // the victim's signed txs admit at 0 and 1 — no DuplicateSlot, no censorship
        mp.try_admit(transfer(victim, 0), &chain).expect("victim's nonce 0 admits");
        mp.try_admit(transfer(victim, 1), &chain).expect("victim's nonce 1 admits");
        // and with 1 pending the attacker still cannot take 2: wrong key for its next_auth
        assert_eq!(
            mp.try_admit(sign_as(victim, 2, 2, transfer_payload(1)), &chain),
            Err(AdmitError::AuthMismatch)
        );
        mp.try_admit(transfer(victim, 2), &chain).expect("victim's nonce 2 admits");
        let nonces: Vec<u64> = mp.iter().filter(|t| t.sender == acct(victim)).map(|t| t.nonce).collect();
        assert_eq!(nonces, vec![0, 1, 2]);
    }

    #[test]
    fn nonce_gap_refused_until_the_predecessor_is_pending() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(16);
        assert_eq!(
            mp.try_admit(transfer(1, 1), &chain),
            Err(AdmitError::NonceGap { got: 1, missing: 0 })
        );
        mp.try_admit(transfer(1, 0), &chain).unwrap();
        mp.try_admit(transfer(1, 1), &chain).expect("predecessor pending → binds");
        assert_eq!(
            mp.try_admit(transfer(1, 3), &chain),
            Err(AdmitError::NonceGap { got: 3, missing: 2 })
        );
        assert_eq!(mp.len(), 2);
    }

    #[test]
    fn what_the_door_admits_apply_accepts() {
        // The agreement M-2 rests on: every admitted envelope passes apply's own
        // account → nonce → auth-commit → signature path, in block order.
        let mut chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        for tx in [transfer(1, 0), transfer(1, 1), transfer(1, 2), transfer(2, 0)] {
            mp.try_admit(tx, &chain).expect("admits");
        }
        let block: Vec<SignedTx> = mp.iter().cloned().collect();
        let receipts = chain.apply_block(1, 0, &block).expect("block applies");
        for r in &receipts {
            assert!(r.result.is_ok(), "tx {} refused at apply: {:?}", r.index, r.result);
        }
        assert_eq!(chain.accounts[&acct(1)].nonce, 3);
        assert_eq!(chain.accounts[&acct(2)].nonce, 1);
    }

    #[test]
    fn hoisted_verdict_and_try_admit_agree() {
        // R17 review (2026-10-06): the RPC hashes with no lock held
        // (`envelope_verdict`) and binds under the locks (`try_admit_verified`); the
        // WAL replay loop uses `try_admit`. Same frames, same reasons, same precedence,
        // same pool afterwards — including the frames that fail more than one check.
        let chain = mini_chain(2);
        let anchor = genesis_anchor(&chain);
        let mut zeroed = unsigned_transfer(1, 0);
        zeroed.lamport_pk = vec![0; PK_LEN];
        zeroed.sig = vec![0; SIG_LEN];
        let mut nosig = transfer(1, 0);
        nosig.sig = vec![0; SIG_LEN];
        let mut flipped = transfer(1, 1);
        flipped.sig[7] ^= 0x80;
        let frames = vec![
            unsigned_transfer(1, 0),                 // BadEnvelope (lengths)
            zeroed,                                  // AuthMismatch (wrong key, bad sig too)
            nosig,                                   // BadSignature
            sign_as(1, 2, 0, transfer_payload(1)),   // AuthMismatch (a valid foreign signature)
            transfer(1, 2),                          // NonceGap
            transfer(9, 0),                          // UnknownSender
            transfer(1, 0),                          // Ok
            transfer(1, 0),                          // DuplicateTx
            sign_at(1, 0, transfer_payload(2)),      // DuplicateSlot
            flipped,                                 // BadSignature at nonce 1 (predecessor pending)
            transfer(1, 1),                          // Ok
            sign_as(1, 2, 2, transfer_payload(1)),   // AuthMismatch along the ratchet
            spend(2, 0, 0x44, anchor),               // Ok
            spend(2, 1, 0x44, anchor),               // NullifierPending
            spend(2, 1, 0x55, H256([0xAA; 32])),     // UnknownAnchor
            transfer(2, NONCE_WINDOW),               // FutureNonce
        ];
        let mut direct = Mempool::new(4);
        let mut hoisted = Mempool::new(4);
        for (i, tx) in frames.into_iter().enumerate() {
            let verdict = Mempool::envelope_verdict(&tx);
            let a = direct.try_admit(tx.clone(), &chain);
            let b = hoisted.try_admit_verified(tx, &chain, &verdict);
            assert_eq!(a, b, "frame {i}");
            assert_eq!(direct.len(), hoisted.len(), "frame {i}");
        }
        // the cap is the one check the hoisted path can only learn under the lock
        assert_eq!(direct.len(), 3);
        let fourth = transfer(2, 1);
        let fifth = transfer(2, 2);
        assert_eq!(hoisted.try_admit_verified(fourth.clone(), &chain, &Mempool::envelope_verdict(&fourth)), direct.try_admit(fourth, &chain));
        assert_eq!(direct.try_admit(fifth.clone(), &chain), Err(AdmitError::Full));
        assert_eq!(hoisted.try_admit_verified(fifth.clone(), &chain, &Mempool::envelope_verdict(&fifth)), Err(AdmitError::Full));
        // a verdict is a pure function of the frame: wrong lengths never reach a hash
        assert_eq!(Mempool::envelope_verdict(&unsigned_transfer(1, 0)), EnvelopeVerdict { pk_commit: None, signature: Err(AdmitError::BadEnvelope) });
        let good = transfer(1, 0);
        assert_eq!(
            Mempool::envelope_verdict(&good),
            EnvelopeVerdict { pk_commit: Some(lamport::pk_commit(&good.lamport_pk)), signature: Ok(()) }
        );
        let same: Vec<u64> = direct.iter().map(|t| t.nonce).collect();
        let same2: Vec<u64> = hoisted.iter().map(|t| t.nonce).collect();
        assert_eq!(same, same2);
    }

    // ---- R18 (reported 2026-10-04, fixed 2026-10-08): the two PayWord caps at the door ----

    use hk_crypto::payword::PaywordChain;

    /// The settle tests' channel: two settle caps long, so a settle can be past the cap
    /// and still inside the channel (the case apply would hash link by link).
    const CHANNEL_LEN: u32 = 2 * MAX_SETTLE_DELTA as u32;
    const MANDATE: H256 = H256([0xA0; 32]);

    /// A `ChannelOpen` the door judges by its bytes alone (the mandate and the escrow are
    /// apply's business — and apply refuses this one on `mini_chain`, there is no mandate).
    fn open_payload(max_steps: u32) -> Tx {
        Tx::ChannelOpen {
            id: H256([0xC0; 32]),
            mandate: MANDATE,
            payee: acct(2),
            asset: ASSET,
            tip: H256([0xD0; 32]),
            unit_price: 1,
            max_steps,
            expiry: 1_000_000,
        }
    }

    fn settle_payload(id: H256, words: &PaywordChain, step: u32) -> Tx {
        Tx::ChannelSettle { id, word: H256(words.pay(step).expect("inside the chain")), step }
    }

    /// Two accounts and a live PayWord channel: account 1 funds a root mandate and opens a
    /// `CHANNEL_LEN`-link channel to account 2 under it (block 1, nonces 0 and 1), then
    /// account 2 settles the first `settled` links (block 2; skipped at 0) — so the
    /// channel's `highest_step_settled` on the chain, the number the door reads, is
    /// `settled`. Returns the chain, the channel id and the payer's word chain.
    fn channel_chain(settled: u32) -> (hk_state::State, H256, PaywordChain) {
        channel_chain_at(CHANNEL_LEN, settled)
    }

    /// `channel_chain` with the channel opened at `max_steps` — above the consensus cap
    /// this is the shape of a channel opened BEFORE the height (the genesis state never
    /// activates, `payword_cap_from = u64::MAX`, so the open takes any u32; only the
    /// revealed prefix of the word chain has to exist — `CHANNEL_LEN` words are minted).
    fn channel_chain_at(max_steps: u32, settled: u32) -> (hk_state::State, H256, PaywordChain) {
        let accounts = (1..=2)
            .map(|i| hk_state::GenesisAccount { id: acct(i), auth_commit: commit_at(&seed(i), 0) })
            .collect();
        // escrow = unit_price 1 × max_steps, drawn from the root's funder (account 1)
        let alloc = vec![(acct(1), ASSET, max_steps as Amount)];
        let mut chain = hk_state::State::from_genesis(&hk_state::Genesis { time: 0, accounts, alloc, fee: None, assets: vec![] })
            .expect("channel genesis");
        let words = PaywordChain::mint(b"r18-door", b"settle-cap", CHANNEL_LEN);
        let tip = H256(words.tip());
        // the open is account 1's nonce 1 (the root mandate is its nonce 0)
        let id = hk_state::State::derive_channel_id(&acct(1), &acct(2), &tip, 1);
        let block1 = vec![
            sign_at(1, 0, Tx::MandateCreate {
                id: MANDATE,
                parent: None,
                holder: acct(1),
                asset: ASSET,
                rate_per_sec: 0,
                buffer_max: max_steps as Amount,
                per_tx_max: max_steps as Amount,
                initial_buffer: max_steps as Amount,
                expiry: 1_000_000,
                tier: 0,
            }),
            sign_at(1, 1, Tx::ChannelOpen {
                id,
                mandate: MANDATE,
                payee: acct(2),
                asset: ASSET,
                tip,
                unit_price: 1,
                max_steps,
                expiry: 1_000_000,
            }),
        ];
        for r in chain.apply_block(1, 0, &block1).expect("block 1 applies") {
            assert!(r.result.is_ok(), "tx {} refused at apply: {:?}", r.index, r.result);
        }
        if settled > 0 {
            let r = chain
                .apply_block(2, 0, &[sign_at(2, 0, settle_payload(id, &words, settled))])
                .expect("block 2 applies");
            assert!(r[0].result.is_ok(), "{:?}", r[0].result);
        }
        assert_eq!(chain.channels[&id].state.highest_step_settled, u64::from(settled));
        (chain, id, words)
    }

    #[test]
    fn over_cap_channel_open_refused_before_any_hash() {
        let chain = mini_chain(1);
        let mut mp = Mempool::new(16);
        let too_long = MAX_CHANNEL_STEPS as u32 + 1;
        // the state-free verdict refuses it with no hash computed (no pk_commit formed) …
        assert_eq!(
            Mempool::envelope_verdict(&sign_at(1, 0, open_payload(too_long))),
            EnvelopeVerdict { pk_commit: None, signature: Err(AdmitError::ChannelTooLong { max_steps: too_long }) }
        );
        // … and both doors refuse it; u32::MAX is the report's channel
        for max_steps in [too_long, u32::MAX] {
            let tx = sign_at(1, 0, open_payload(max_steps));
            let want = Err(AdmitError::ChannelTooLong { max_steps });
            assert_eq!(mp.try_admit(tx.clone(), &chain), want);
            assert_eq!(mp.try_admit_verified(tx.clone(), &chain, &Mempool::envelope_verdict(&tx)), want);
        }
        // the lengths check comes first: an unsigned over-cap open is still BadEnvelope
        let mut unsigned = unsigned_transfer(1, 0);
        unsigned.payload = open_payload(too_long);
        assert_eq!(mp.try_admit(unsigned, &chain), Err(AdmitError::BadEnvelope));
        // the cap precedes the account walk: an unknown sender's over-cap open names the cap
        assert_eq!(
            mp.try_admit(sign_at(9, 0, open_payload(too_long)), &chain),
            Err(AdmitError::ChannelTooLong { max_steps: too_long })
        );
        // the reason a wallet reads — hk-state's receipt wording (docs/RPC.md quotes it)
        assert_eq!(
            AdmitError::ChannelTooLong { max_steps: too_long }.as_str(),
            format!("channel too long ({too_long} steps, max {MAX_CHANNEL_STEPS})")
        );
        // none of it touched the pool: nothing to WAL, nothing to gossip
        assert_nothing_indexed(&mp);
        // exactly the cap is not the door's business: admitted (apply judges the rest)
        mp.try_admit(sign_at(1, 0, open_payload(MAX_CHANNEL_STEPS as u32)), &chain).expect("a channel at the cap admits");
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn over_cap_channel_settle_refused_at_the_door_in_cap_admitted() {
        // ten links already settled on the chain — the door reads them, not zero
        let (mut chain, id, words) = channel_chain(10);
        let mut mp = Mempool::new(16);
        let cap = MAX_SETTLE_DELTA as u32;
        // one link past the cap, counted from the chain's settled step → refused by both
        // doors, nothing indexed
        let far = sign_at(2, 1, settle_payload(id, &words, 10 + cap + 1));
        let want = Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(cap) + 1 });
        assert_eq!(mp.try_admit(far.clone(), &chain), want);
        assert_eq!(mp.try_admit_verified(far.clone(), &chain, &Mempool::envelope_verdict(&far)), want);
        // the door never hashes a word: the report's shape (the channel's last step, a junk
        // word — apply would hash every link before saying no) is the same refusal
        let junk = sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: CHANNEL_LEN });
        assert_eq!(
            mp.try_admit(junk, &chain),
            Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(CHANNEL_LEN) - 10 })
        );
        // the reason a wallet reads — hk-state's receipt wording (docs/RPC.md quotes it)
        assert_eq!(
            AdmitError::SettleDeltaTooLarge { delta: u64::from(cap) + 1 }.as_str(),
            format!(
                "settle delta too large ({} links past the highest settled step, max {MAX_SETTLE_DELTA} per settlement)",
                u64::from(cap) + 1
            )
        );
        // a step past max_steps or at/below the settled one on a KNOWN channel is apply's
        // O(1) refusal, not the door's: `settle_delta` answers None, the proposer costs it
        // 0, and the frame goes through (a junk word costs apply no hash either way)
        let past_max = sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: u32::MAX });
        assert_eq!(chain.settle_delta(&id, u32::MAX), None);
        assert_eq!(settle_cost(&chain, &id, u32::MAX), 0);
        assert!(mp.try_admit(past_max, &chain).is_ok(), "past max_steps: left to apply");
        assert_eq!(mp.remove_included(&[(acct(2), 1)]), 1);
        assert_nothing_indexed(&mp);
        // exactly the cap past the settled step → admitted, and apply accepts it
        let ok = sign_at(2, 1, settle_payload(id, &words, 10 + cap));
        mp.try_admit(ok.clone(), &chain).expect("a settle at the cap admits");
        let r = chain.apply_block(3, 0, &[ok]).expect("block 3 applies");
        assert!(r[0].result.is_ok(), "{:?}", r[0].result);
        assert_eq!(chain.channels[&id].state.highest_step_settled, u64::from(10 + cap));
        assert_eq!(mp.remove_included(&[(acct(2), 1)]), 1);
        // an UNKNOWN channel (R18 review, 2026-10-08): its open may be pending ahead, so
        // the delta is `step` — at or under the cap it is admitted and apply refuses it in
        // O(1) before any hashing (the nonce is not ratcheted by a refusal); past the cap
        // it is refused at the door with the number it asked for — u32::MAX, the reported
        // shape, no longer parks (the first cut admitted it and the proposer never picked it)
        let unknown_id = H256([0xEE; 32]);
        let unknown_far = sign_at(2, 2, Tx::ChannelSettle { id: unknown_id, word: H256([0; 32]), step: u32::MAX });
        assert_eq!(mp.try_admit(unknown_far, &chain), Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(u32::MAX) }));
        let unknown_edge = sign_at(2, 2, Tx::ChannelSettle { id: unknown_id, word: H256([0; 32]), step: cap + 1 });
        assert_eq!(mp.try_admit(unknown_edge, &chain), Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(cap) + 1 }));
        assert_nothing_indexed(&mp);
        let unknown = sign_at(2, 2, Tx::ChannelSettle { id: unknown_id, word: H256([0; 32]), step: cap });
        mp.try_admit(unknown.clone(), &chain).expect("unknown channel at the cap: left to apply");
        let r = chain.apply_block(4, 0, &[unknown]).expect("block 4 applies");
        assert!(r[0].result.is_err());
        assert_eq!(chain.accounts[&acct(2)].nonce, 2);
        assert_eq!(mp.remove_included(&[(acct(2), 2)]), 1);
        // the chain moved, so the door's base moved with it: the rest of the channel
        // (CHANNEL_LEN − (10 + cap) = cap − 10 links) admits
        mp.try_admit(sign_at(2, 2, settle_payload(id, &words, CHANNEL_LEN)), &chain).expect("the rest of the channel admits");
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn r18_a_settle_the_proposer_would_never_pick_is_refused_at_the_door() {
        // R18 review (2026-10-08): the door refuses by the proposer's own cost function.
        // A channel opened BEFORE the height at u32::MAX steps (the cap never saw it),
        // climbed by an accepted settle to one link past `budget − cap`: the next settle at
        // `budget + 1` has a delta inside the consensus cap — consensus would accept it
        // with the right word — but costs `budget + 1` links from the tip, which no block
        // this node builds can carry; the first cut parked it forever.
        let budget = MAX_SETTLE_LINKS_PER_BLOCK as u32;
        let cap = MAX_SETTLE_DELTA as u32;
        let (chain, id, words) = channel_chain_at(u32::MAX, budget - cap + 1);
        let mut mp = Mempool::new(16);
        let too_costly = sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: budget + 1 });
        assert_eq!(chain.settle_delta(&id, budget + 1), Some(MAX_SETTLE_DELTA), "inside the consensus cap");
        assert_eq!(settle_cost(&chain, &id, budget + 1), MAX_SETTLE_LINKS_PER_BLOCK + 1);
        let want = Err(AdmitError::SettleTooCostly { links: MAX_SETTLE_LINKS_PER_BLOCK + 1 });
        assert_eq!(mp.try_admit(too_costly.clone(), &chain), want);
        assert_eq!(mp.try_admit_verified(too_costly.clone(), &chain, &Mempool::envelope_verdict(&too_costly)), want);
        // the delta cap precedes the cost: past both, the reason is the delta
        let far = sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: u32::MAX });
        assert_eq!(mp.try_admit(far, &chain), Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(u32::MAX) - u64::from(budget - cap + 1) }));
        // none of it touched the pool: nothing to WAL, nothing to gossip
        assert_nothing_indexed(&mp);
        // the reason a wallet reads (admission wording — docs/RPC.md quotes it)
        assert_eq!(
            AdmitError::SettleTooCostly { links: MAX_SETTLE_LINKS_PER_BLOCK + 1 }.as_str(),
            format!(
                "settle too costly to propose ({} links from the tip, max {MAX_SETTLE_LINKS_PER_BLOCK} per block until verification is incremental — settle in pieces)",
                MAX_SETTLE_LINKS_PER_BLOCK + 1
            )
        );
        // exactly the budget, with the real word: admitted — and the proposer picks it on
        // an empty block (it fills the budget alone)
        let at_budget = sign_at(2, 1, settle_payload(id, &words, budget));
        mp.try_admit(at_budget.clone(), &chain).expect("a settle at the budget admits");
        let (picked, held) = crate::state::select_batch_txs(&chain, [at_budget].iter(), 1, 0);
        assert_eq!((picked.len(), held), (1, 0));
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn what_the_door_admits_the_proposer_picks() {
        // THE invariant of the R18 review: every tx `try_admit` admits is one
        // `select_batch_txs` picks on an empty block of the same chain — so nothing
        // admitted can park. Frames of every settle shape the door sees, on a channel ten
        // links in, through both doors; the admitted ones are then offered to the proposer
        // one at a time.
        let (mut chain, id, words) = channel_chain(10);
        // v0.19.13: the channel's escrow took account 1's whole genesis balance, and the door
        // admits a transfer only if the balance covers it — the one unit the last frame moves.
        chain.balances.insert((acct(1), ASSET), 1);
        let cap = MAX_SETTLE_DELTA as u32;
        let unknown = H256([0xEE; 32]);
        let frames = vec![
            sign_at(2, 1, settle_payload(id, &words, 10 + cap)),                                   // Ok: exactly the cap
            sign_at(2, 1, settle_payload(id, &words, 10 + cap + 1)),                               // SettleDeltaTooLarge
            sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: CHANNEL_LEN }),     // SettleDeltaTooLarge (the channel's top)
            sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: u32::MAX }),        // Ok: over max → apply's O(1) refusal, cost 0
            sign_at(2, 1, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step: 10 }),              // Ok: stale → apply's O(1) refusal, cost 0
            sign_at(2, 1, Tx::ChannelSettle { id: unknown, word: H256([0; 32]), step: cap }),       // Ok: unknown at the cap, cost `step`
            sign_at(2, 1, Tx::ChannelSettle { id: unknown, word: H256([0; 32]), step: cap + 1 }),   // SettleDeltaTooLarge (unknown, past the cap)
            sign_at(2, 1, Tx::ChannelSettle { id: unknown, word: H256([0; 32]), step: u32::MAX }),  // SettleDeltaTooLarge (the reported shape)
            transfer(1, 2),                                                                         // Ok: never costed
        ];
        let mut admitted = 0;
        for (i, tx) in frames.into_iter().enumerate() {
            let mut direct = Mempool::new(4);
            let mut hoisted = Mempool::new(4);
            let a = direct.try_admit(tx.clone(), &chain);
            let b = hoisted.try_admit_verified(tx.clone(), &chain, &Mempool::envelope_verdict(&tx));
            assert_eq!(a, b, "frame {i}");
            if a.is_ok() {
                admitted += 1;
                let (picked, held) = crate::state::select_batch_txs(&chain, [tx].iter(), 1, 0);
                assert_eq!((picked.len(), held), (1, 0), "frame {i}: admitted but not proposable");
            }
        }
        assert_eq!(admitted, 5);
    }

    #[test]
    fn r18_caps_refuse_the_same_through_both_doors() {
        // The R17-review invariant (`hoisted_verdict_and_try_admit_agree`) extended to the
        // R18 frames: `try_admit` (WAL replay) and `envelope_verdict` + `try_admit_verified`
        // (RPC) give the same reason, in the same precedence, and leave the same pool.
        let (chain, id, words) = channel_chain(0);
        let cap = MAX_SETTLE_DELTA as u32;
        let too_long = MAX_CHANNEL_STEPS as u32 + 1;
        let mut unsigned_open = unsigned_transfer(1, 2);
        unsigned_open.payload = open_payload(too_long);
        let frames: Vec<(SignedTx, Result<(), AdmitError>)> = vec![
            // SettleDeltaTooLarge, counted from the chain's 0
            (sign_at(2, 0, settle_payload(id, &words, cap + 1)), Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(cap) + 1 })),
            // SettleDeltaTooLarge — an unknown channel's delta is its step (R18 review)
            (sign_at(2, 0, Tx::ChannelSettle { id: H256([0xEE; 32]), word: H256([0; 32]), step: cap + 1 }), Err(AdmitError::SettleDeltaTooLarge { delta: u64::from(cap) + 1 })),
            // Ok — at the cap
            (sign_at(2, 0, settle_payload(id, &words, cap)), Ok(())),
            // SettleDeltaTooLarge — judged against the CHAIN, not the settle pending at
            // nonce 0 (the documented conservative case: it waits for the first to land)
            (sign_at(2, 1, settle_payload(id, &words, 2 * cap)), Err(AdmitError::SettleDeltaTooLarge { delta: 2 * u64::from(cap) })),
            // ChannelTooLong (account 1 is at nonce 2 after block 1)
            (sign_at(1, 2, open_payload(too_long)), Err(AdmitError::ChannelTooLong { max_steps: too_long })),
            // BadEnvelope — the lengths precede the cap
            (unsigned_open, Err(AdmitError::BadEnvelope)),
            // ChannelTooLong — the cap precedes UnknownSender
            (sign_at(9, 0, open_payload(too_long)), Err(AdmitError::ChannelTooLong { max_steps: too_long })),
            // Ok — at the cap
            (sign_at(1, 2, open_payload(MAX_CHANNEL_STEPS as u32)), Ok(())),
            // ChannelTooLong — the cap precedes the pending-ratchet walk
            (sign_at(1, 3, open_payload(too_long)), Err(AdmitError::ChannelTooLong { max_steps: too_long })),
        ];
        let mut direct = Mempool::new(8);
        let mut hoisted = Mempool::new(8);
        for (i, (tx, want)) in frames.into_iter().enumerate() {
            let verdict = Mempool::envelope_verdict(&tx);
            let a = direct.try_admit(tx.clone(), &chain);
            let b = hoisted.try_admit_verified(tx, &chain, &verdict);
            assert_eq!(a, b, "frame {i}");
            assert_eq!(a.map(|_| ()), want, "frame {i}");
            assert_eq!(direct.len(), hoisted.len(), "frame {i}");
        }
        assert_eq!(direct.len(), 2);
        let same: Vec<(AccountId, u64)> = direct.iter().map(|t| (t.sender, t.nonce)).collect();
        let same2: Vec<(AccountId, u64)> = hoisted.iter().map(|t| (t.sender, t.nonce)).collect();
        assert_eq!(same, same2);
    }

    // ---- HR-1 (mr-hrydarie, reported 2026-11-04, fixed 2026-11-08): the prune and the stealth cap ----

    /// Kill: drop the `ids.contains` filter from `remove_refused` — prune every refused tx's
    /// (sender, nonce) through `remove_included`, the pre-v0.19.11 commit path — and the first
    /// `remove_refused` below returns 1: the victim's pending tx is gone with the twin.
    #[test]
    fn hr1_a_refused_twin_does_not_evict_the_victims_pending_tx() {
        let mut chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        // the victim's honest tx is pending at (1, 0)
        let honest = transfer(1, 0);
        let honest_id = mp.try_admit(honest.clone(), &chain).expect("admits");
        // the attacker's bundle tx names the same slot with another payload under a key that
        // is not the account's (as a bundle tx it never passed this door): a different txid
        let twin = sign_as(1, 2, 0, transfer_payload(5));
        let twin_id = txid(&twin);
        assert_ne!(twin_id, honest_id);
        // the block carries the attacker's frame — apply refuses it and consumes nothing
        let receipts = chain.apply_block(1, 0, &[twin.clone()]).expect("block applies");
        assert!(receipts[0].result.is_err(), "{:?}", receipts[0].result);
        assert_eq!(chain.accounts[&acct(1)].nonce, 0, "a refusal ratchets no nonce");
        // the v0.19.11 prune for a REFUSED tx removes the identical pending tx only: the
        // honest tx at the slot stays …
        assert_eq!(mp.remove_refused(&[((acct(1), 0), twin_id)]), 0);
        assert_eq!(mp.len(), 1);
        assert!(mp.ids.contains(&honest_id) && mp.keys.contains_key(&(acct(1), 0)));
        // … and still applies in the next block
        let receipts = chain.apply_block(2, 0, &[honest.clone()]).expect("block applies");
        assert!(receipts[0].result.is_ok(), "{:?}", receipts[0].result);
        assert_eq!(chain.accounts[&acct(1)].nonce, 1);
        // the identical pending copy IS pruned by its (slot, txid), indexes cleaned
        assert_eq!(mp.remove_refused(&[((acct(1), 0), honest_id)]), 1);
        assert_nothing_indexed(&mp);
        // an APPLIED tx prunes its slot whatever is pending there (`remove_included`, unchanged)
        let mut mp = Mempool::new(16);
        mp.try_admit(sign_at(2, 0, transfer_payload(1)), &chain).unwrap();
        assert_eq!(mp.remove_included(&[(acct(2), 0)]), 1);
        assert_nothing_indexed(&mp);
        // a txid that is not pending removes nothing — not even when its slot IS pending (the
        // index is asked first, so it also costs no hash and no pass); a pruned spend frees its
        // nullifier like `remove_included` does
        let mut mp = Mempool::new(16);
        let s = spend(2, 0, 0x33, genesis_anchor(&chain));
        let sid = mp.try_admit(s.clone(), &chain).unwrap();
        assert_eq!(mp.remove_refused(&[((acct(2), 0), [0xEE; 32]), ((acct(1), 0), twin_id)]), 0);
        assert_eq!(mp.remove_refused(&[]), 0);
        assert_eq!(mp.len(), 1);
        assert_eq!(mp.remove_refused(&[((acct(2), 0), [0xEE; 32]), ((acct(2), 0), sid)]), 1);
        assert_nothing_indexed(&mp);
        mp.try_admit(s, &chain).expect("nullifier freed after the prune");
    }

    /// Kill: drop the `stealth_ct_over_cap` call from `envelope_verdict` and every over-cap
    /// frame below is hashed and admitted — the mempool checks no proof, so nothing else
    /// stops a megabyte of advisory bytes per envelope.
    #[test]
    fn hr1_a_stealth_ciphertext_over_the_cap_is_refused_before_any_hash() {
        let chain = mini_chain(2);
        let anchor = genesis_anchor(&chain);
        let mut mp = Mempool::new(16);
        let over = MAX_STEALTH_CT_BYTES + 1;
        let mib = 1024 * 1024;
        // the state-free verdict refuses it with no hash computed (no pk_commit formed) …
        let big_mint = sign_at(1, 0, proven_mint_payload(vec![0x5c; over]));
        assert_eq!(
            Mempool::envelope_verdict(&big_mint),
            EnvelopeVerdict { pk_commit: None, signature: Err(AdmitError::StealthTooLarge { len: over }) }
        );
        assert_eq!(
            Mempool::envelope_verdict(&big_mint).hash_free_refusal(),
            Some(AdmitError::StealthTooLarge { len: over })
        );
        // … and the accessor reports only the hash-free refusals: a bad signature is the
        // scratch pool's to judge at its own position
        let mut nosig = transfer(1, 0);
        nosig.sig = vec![0; SIG_LEN];
        assert_eq!(Mempool::envelope_verdict(&nosig).hash_free_refusal(), None);
        assert_eq!(Mempool::envelope_verdict(&transfer(1, 0)).hash_free_refusal(), None);
        assert_eq!(Mempool::envelope_verdict(&unsigned_transfer(1, 0)).hash_free_refusal(), Some(AdmitError::BadEnvelope));
        // through both doors, on every stealth field, nothing indexed
        let big_spend = sealed_spend_payload(anchor, 0x11, vec![0; over], vec![]);
        let big_spend2 = sealed_spend_payload(anchor, 0x12, vec![], vec![0; mib]);
        for (tx, len) in [(big_mint, over), (sign_at(1, 0, big_spend), over), (sign_at(1, 0, big_spend2), mib)] {
            let want = Err(AdmitError::StealthTooLarge { len });
            assert_eq!(mp.try_admit(tx.clone(), &chain), want);
            assert_eq!(mp.try_admit_verified(tx.clone(), &chain, &Mempool::envelope_verdict(&tx)), want);
        }
        assert_nothing_indexed(&mp);
        // the lengths check comes first: an unsigned over-cap mint is still BadEnvelope
        let mut unsigned = unsigned_transfer(1, 0);
        unsigned.payload = proven_mint_payload(vec![0; over]);
        assert_eq!(mp.try_admit(unsigned, &chain), Err(AdmitError::BadEnvelope));
        // the cap precedes the account walk: an unknown sender's over-cap mint names the cap
        assert_eq!(
            mp.try_admit(sign_at(9, 0, proven_mint_payload(vec![0; over])), &chain),
            Err(AdmitError::StealthTooLarge { len: over })
        );
        // the reason a wallet reads (admission wording — docs/RPC.md quotes it)
        assert_eq!(
            AdmitError::StealthTooLarge { len: over }.as_str(),
            format!("stealth ciphertext too large ({over} B, max {MAX_STEALTH_CT_BYTES})")
        );
        // the legitimate size is the code's, not a literal: seal a real note once through
        // `hk_wallet::seal_note` (`build_output`) — ML-KEM-768 ct (`mlkem::CT_LEN`, 1,088 B)
        // ‖ 72 B note plaintext ‖ `noteenc::TAG_LEN` (32 B) = `LEGIT_CT` = 1,192 B, plus the
        // memo (6 B for `b"shield"`); the cap is at least twice the memo-less note, and both
        // the sealed note and a ciphertext exactly at the cap admit
        let keys = hk_wallet::WalletKeys::new(b"hr1 fixture");
        let sealed = hk_wallet::build_output(&keys.address(), 1, &[1; 32], &[2; 32], b"").expect("seals");
        assert_eq!(sealed.stealth_ct.len(), LEGIT_CT);
        assert_eq!(sealed.stealth_ct.len(), 1192);
        let with_memo = hk_wallet::build_output(&keys.address(), 1, &[1; 32], &[2; 32], b"shield").expect("seals");
        assert_eq!(with_memo.stealth_ct.len(), LEGIT_CT + 6);
        assert!(MAX_STEALTH_CT_BYTES >= 2 * sealed.stealth_ct.len());
        mp.try_admit(sign_at(1, 0, proven_mint_payload(vec![0x5c; MAX_STEALTH_CT_BYTES])), &chain).expect("a ciphertext at the cap admits");
        // (v0.19.13: from a second account — a pool without a verifier holds one pool tx with
        // an unverified proof per sender)
        mp.try_admit(sign_at(2, 0, proven_mint_payload(with_memo.stealth_ct)), &chain).expect("a legitimate note admits");
        assert_eq!(stealth_ct_over_cap(&sign_at(1, 2, mint_payload(sealed.stealth_ct))), None);
        assert_eq!(stealth_ct_over_cap(&transfer(1, 2)), None);
        assert_eq!(mp.len(), 2);
    }

    // ---- v0.19.12: the field and size rules, at the door and at restore ----

    /// The asset field rules at the door are apply's own. For every symbol and destination
    /// below, the state-free verdict refuses iff hk-state's rule does, through both doors
    /// (`try_admit` end to end, and the hoisted `try_admit_verified`) with nothing indexed, and
    /// the same signed frame in a block is refused by apply for that field iff the door refused
    /// it. KILL: drop the `field_bounds` call from `envelope_verdict` (every refused frame
    /// admits), or replace `valid_symbol` with a length check (the leading-digit and the
    /// non-ASCII symbols admit).
    #[test]
    fn admission_field_rules_mirror_apply() {
        let mib = 1024 * 1024;
        let symbols: Vec<String> = vec![
            String::new(),                  // empty
            "A".into(),                     // one letter
            "Long_Symbol-16ch".into(),      // 16 bytes, every class the rule allows
            "A".repeat(MAX_SYMBOL_LEN + 1), // 17 letters
            "1USDC".into(),                 // a leading digit
            "USD\u{e9}".into(),             // a non-ASCII byte (é is two bytes)
            "A".repeat(mib),                // 1 MiB
        ];
        let bad_symbol = Err(hk_state::StateError::BadSymbol.to_string());
        for sym in &symbols {
            let tx = sign_at(1, 0, Tx::AssetRegister {
                asset: hk_state::assets::derive_asset_id(&acct(1), sym),
                symbol: sym.clone(),
                decimals: 6,
                policy: hk_state::assets::AssetPolicy::default(),
            });
            let valid = valid_symbol(sym);
            let want = (!valid).then(|| AdmitError::BadSymbol { len: sym.len() });
            assert_eq!(Mempool::envelope_verdict(&tx).hash_free_refusal(), want, "symbol of {} B", sym.len());
            let mut chain = mini_chain(1);
            let mut direct = Mempool::new(4);
            let mut hoisted = Mempool::new(4);
            let a = direct.try_admit(tx.clone(), &chain);
            let b = hoisted.try_admit_verified(tx.clone(), &chain, &Mempool::envelope_verdict(&tx));
            assert_eq!(a, b, "symbol of {} B", sym.len());
            match &want {
                Some(e) => {
                    assert_eq!(a, Err(e.clone()));
                    assert_nothing_indexed(&direct);
                }
                None => assert_eq!(a, Ok(txid(&tx))),
            }
            // apply, on the same fresh chain: the registration lands iff the door admitted it
            let r = chain.apply_block(1, 0, &[tx]).expect("block applies");
            if valid {
                assert!(r[0].result.is_ok(), "symbol {sym:?}: {:?}", r[0].result);
            } else {
                assert_eq!(r[0].result, bad_symbol, "symbol of {} B", sym.len());
            }
        }
        let too_long = Err(hk_state::StateError::BurnDestinationTooLong.to_string());
        for len in [0, MAX_BURN_DESTINATION, MAX_BURN_DESTINATION + 1, mib] {
            let tx = sign_at(1, 0, Tx::AssetBurn { asset: ASSET, amount: 1, destination: vec![0xD5; len] });
            let over = len > MAX_BURN_DESTINATION;
            let want = over.then(|| AdmitError::BurnDestinationTooLong { len });
            assert_eq!(Mempool::envelope_verdict(&tx).hash_free_refusal(), want, "destination of {len} B");
            let mut chain = mini_chain(1);
            let mut mp = Mempool::new(4);
            match &want {
                Some(e) => {
                    assert_eq!(mp.try_admit(tx.clone(), &chain), Err(e.clone()));
                    assert_nothing_indexed(&mp);
                }
                None => {
                    mp.try_admit(tx.clone(), &chain).expect("a destination inside the bound admits");
                }
            }
            // apply refuses for the destination iff the door did (inside the bound the burn
            // reaches the asset check — `ASSET` is unregistered — and is refused for that)
            let r = chain.apply_block(1, 0, &[tx]).expect("block applies");
            assert_eq!(r[0].result == too_long, over, "destination of {len} B: {:?}", r[0].result);
        }
        // the precedence: the lengths check first (an unsigned frame is BadEnvelope), the field
        // rules before the account walk (an unknown sender's long destination names the field)
        let mut unsigned = unsigned_transfer(1, 0);
        unsigned.payload = Tx::AssetRegister { asset: ASSET, symbol: "1BAD".into(), decimals: 0, policy: Default::default() };
        assert_eq!(Mempool::new(4).try_admit(unsigned, &mini_chain(1)), Err(AdmitError::BadEnvelope));
        let stranger = sign_at(9, 0, Tx::AssetBurn { asset: ASSET, amount: 1, destination: vec![0; MAX_BURN_DESTINATION + 1] });
        assert_eq!(
            Mempool::new(4).try_admit(stranger, &mini_chain(1)),
            Err(AdmitError::BurnDestinationTooLong { len: MAX_BURN_DESTINATION + 1 })
        );
        // the reasons a wallet reads (admission wording: hk-state's opening words, the length,
        // the bound)
        assert_eq!(
            AdmitError::BadSymbol { len: 17 }.as_str(),
            "bad asset symbol (17 B; 1-16 of [A-Za-z0-9._-], letter first)"
        );
        assert_eq!(AdmitError::BurnDestinationTooLong { len: 65 }.as_str(), "burn destination too long (65 B, max 64)");
    }

    /// The per-tx byte cap. A shield one byte over `MAX_TX_BYTES` in the block encoding is
    /// refused by its own bytes with `TxTooLarge`, through both doors, nothing indexed; one
    /// exactly at the cap admits, and the proposer picks it on an empty block; an honest pool tx
    /// — a core-mode proof of 2.7 MiB (the tree's ≈ 2.7 MB figure, rounded up) with a sealed
    /// note — admits with more than a quarter of the cap to spare. KILL: drop the size check
    /// from `field_bounds` (the over-cap shield admits), or size the JSON form instead of the
    /// block encoding (the at-cap shield, ≈ 8 MiB as JSON, is refused).
    #[test]
    fn a_tx_over_the_byte_cap_is_refused_and_an_honest_pool_tx_admits() {
        let chain = mini_chain(2);
        let shield = |proof_len: usize| Tx::MintToPool {
            asset: ASSET,
            value: 1,
            commitment: H256([0x5a; 32]),
            proof: vec![0xA5; proof_len],
            stealth_ct: vec![0x5c; LEGIT_CT],
        };
        // every field but the proof is fixed-size, so the size is linear in the proof
        let fixed = tx_encoded_len(&sign_at(1, 0, shield(0)));
        let over = sign_at(1, 0, shield(MAX_TX_BYTES + 1 - fixed));
        assert_eq!(tx_encoded_len(&over), MAX_TX_BYTES + 1);
        let want: Result<[u8; 32], AdmitError> = Err(AdmitError::TxTooLarge { len: MAX_TX_BYTES + 1 });
        assert_eq!(
            Mempool::envelope_verdict(&over).hash_free_refusal(),
            Some(AdmitError::TxTooLarge { len: MAX_TX_BYTES + 1 })
        );
        let mut mp = Mempool::new(4);
        assert_eq!(mp.try_admit(over.clone(), &chain), want);
        assert_eq!(mp.try_admit_verified(over.clone(), &chain, &Mempool::envelope_verdict(&over)), want);
        assert_nothing_indexed(&mp);
        // exactly at the cap: admitted, and an empty block's byte budget takes it
        let at = sign_at(1, 0, shield(MAX_TX_BYTES - fixed));
        assert_eq!(tx_encoded_len(&at), MAX_TX_BYTES);
        mp.try_admit(at.clone(), &chain).expect("a tx at the cap admits");
        let (picked, held) = crate::state::select_batch_txs(&chain, [at].iter(), 1, 0);
        assert_eq!((picked.len(), held), (1, 0), "admitted but not proposable");
        // an honest pool tx, queued behind it (v0.19.13: from a second account — a pool
        // without a verifier holds one pool tx with an unverified proof per sender)
        let honest = sign_at(2, 0, shield(2_831_156));
        assert!(tx_encoded_len(&honest) * 4 < MAX_TX_BYTES * 3, "{} B", tx_encoded_len(&honest));
        mp.try_admit(honest, &chain).expect("an honest pool tx admits");
        assert_eq!(mp.len(), 2);
        // the reason a wallet reads
        assert_eq!(
            AdmitError::TxTooLarge { len: MAX_TX_BYTES + 1 }.as_str(),
            format!("transaction too large ({} B encoded, max {MAX_TX_BYTES})", MAX_TX_BYTES + 1)
        );
    }

    /// `tx_encoded_len` is exactly what a tx adds to `Batch::encode` — the number both
    /// the per-tx cap and the block budget are taken in — for every shape the door sees, signed
    /// or not. KILL: return the JSON length, or size the payload alone.
    #[test]
    fn encoded_len_is_what_a_tx_adds_to_a_block() {
        let chain = mini_chain(2);
        let anchor = genesis_anchor(&chain);
        let txs = vec![
            transfer(1, 0),
            sign_at(1, 1, proven_mint_payload(vec![0x5c; LEGIT_CT])),
            sign_at(2, 0, sealed_spend_payload(anchor, 0x31, vec![1; 100], vec![2; 7])),
            sign_at(2, 1, Tx::AssetBurn { asset: ASSET, amount: 1, destination: vec![9; MAX_BURN_DESTINATION] }),
            sign_at(2, 2, Tx::AssetRegister { asset: H256([3; 32]), symbol: "USDC".into(), decimals: 6, policy: Default::default() }),
            unsigned_transfer(1, 3),
        ];
        for t in &txs {
            assert_eq!(tx_encoded_len(t), bincode::serialize(t).unwrap().len());
        }
        let sum: usize = txs.iter().map(tx_encoded_len).sum();
        let batch = crate::batch::Batch {
            parent_app_hash: [0; 32],
            txs,
            rotations: vec![],
            agg_proof: vec![0xE0; 1000],
            set_changes: vec![],
        };
        // the v1 framing: the parent hash, the tx list's length, the txs, the (empty) rotation
        // list's length, the aggregate's length and bytes
        assert_eq!(batch.encode().len(), 32 + 8 + sum + 8 + 8 + 1000);
    }

    /// The restore at start drops a pending tx the field and size rules refuse and keeps the
    /// good ones — the frames of the mempool log, written and read back by a real `NodeStore`,
    /// through `restore_admitted` (the door) — and so does the tests' own way into the pool,
    /// `restore_unchecked` (no chain checks). KILL: drop the `field_bounds` call from
    /// `restore_unchecked`, or from both `restore_admitted` and `envelope_verdict`, and the
    /// refused frames come back into the pool.
    #[test]
    fn restore_drops_pending_txs_the_rules_refuse() {
        let chain = mini_chain(2);
        let good = transfer(1, 0);
        let next = transfer(1, 1);
        let bad_symbol = sign_at(2, 0, Tx::AssetRegister {
            asset: H256([3; 32]),
            symbol: "1BAD".into(),
            decimals: 6,
            policy: Default::default(),
        });
        let long_destination = sign_at(2, 1, Tx::AssetBurn {
            asset: ASSET,
            amount: 1,
            destination: vec![0; MAX_BURN_DESTINATION + 1],
        });
        let mut oversize = unsigned_transfer(2, 2);
        oversize.payload = Tx::MintToPool {
            asset: ASSET,
            value: 1,
            commitment: H256([6; 32]),
            proof: vec![0; MAX_TX_BYTES],
            stealth_ct: vec![],
        };
        assert!(tx_encoded_len(&oversize) > MAX_TX_BYTES);
        // the tests' own way in: the good tx inserted unchecked, the three others dropped and counted
        let mut mp = Mempool::new(16);
        let image = vec![bad_symbol.clone(), good.clone(), long_destination.clone(), oversize];
        assert_eq!(mp.restore_unchecked(image), (1, 3));
        assert_eq!(mp.len(), 1);
        assert!(mp.ids.contains(&txid(&good)));
        // a duplicate is still suppressed, and counted as neither
        assert_eq!(mp.restore_unchecked(vec![good.clone()]), (0, 0));
        // the restore at start: the frames as `wal_append` wrote them, judged by the door
        let home = std::env::temp_dir().join(format!(
            "hk-wal-restore-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let store = crate::store::NodeStore::open(&home).expect("store opens");
        for t in [&bad_symbol, &good, &long_destination, &next] {
            store.wal_append(t).expect("WAL append");
        }
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(store.wal_load(), &chain), (2, 2));
        assert_eq!(mp.iter().map(|t| (t.sender, t.nonce)).collect::<Vec<_>>(), vec![(acct(1), 0), (acct(1), 1)]);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The byte bounds nest, and the reasoning behind `MAX_TX_BYTES` holds against the
    /// serializers themselves. The shortest `hk_submitTx` request for a shield (32-byte ids of
    /// zero bytes, zero numbers, the empty stealth field left out — the door accepts that)
    /// grows two characters per proof byte while its block encoding grows one, so the largest
    /// shield an 8,388,608-byte request can carry is 4,194,276 B, under the cap. KILL: raise
    /// `MAX_TX_BYTES` to the block budget, the budget past the frame, or the cap's reasoning
    /// past what the door carries.
    #[test]
    fn byte_bounds_nest_under_the_proposal_frame() {
        use crate::batch::{MAX_BATCH_TX_BYTES, MAX_TXS_PER_BLOCK, PROPOSAL_HEADROOM};
        assert!(MAX_TX_BYTES < MAX_BATCH_TX_BYTES);
        assert!(
            MAX_BATCH_TX_BYTES + crate::rpc::MAX_BUNDLE_AGG_BYTES + PROPOSAL_HEADROOM <= crate::state::MAX_PROPOSAL_BYTES
        );
        // a block of `MAX_TXS_PER_BLOCK` signed transfers fits the budget: the count binds first
        let t = transfer(1, 0);
        assert_eq!(tx_encoded_len(&t), 24_748);
        assert!(MAX_TXS_PER_BLOCK * tx_encoded_len(&t) <= MAX_BATCH_TX_BYTES);
        // the largest shield the JSON door carries
        let shield = |proof_len: usize| SignedTx {
            sender: H256([0; 32]),
            nonce: 0,
            payload: Tx::MintToPool {
                asset: H256([0; 32]),
                value: 0,
                commitment: H256([0; 32]),
                proof: vec![0; proof_len],
                stealth_ct: vec![],
            },
            next_auth: H256([0; 32]),
            lamport_pk: vec![0; PK_LEN],
            sig: vec![0; SIG_LEN],
        };
        let shortest = |t: &SignedTx| serde_json::to_string(t).unwrap().replace(",\"stealth_ct\":\"\"", "");
        let empty = shield(0);
        let back: SignedTx =
            serde_json::from_str(&shortest(&empty)).expect("the door takes a shield without its empty stealth field");
        assert_eq!(tx_encoded_len(&back), tx_encoded_len(&empty));
        // `{"method":"hk_submitTx","params":{"tx":` + the tx + `}}`
        let request = |t: &SignedTx| 41 + shortest(t).len();
        assert_eq!(request(&shield(10)), request(&empty) + 20, "two characters per proof byte");
        assert_eq!(tx_encoded_len(&shield(10)), tx_encoded_len(&empty) + 10, "one byte per proof byte");
        let carried = (8_388_608 - request(&empty)) / 2;
        assert_eq!(tx_encoded_len(&empty) + carried, 4_194_276);
        assert!(tx_encoded_len(&empty) + carried <= MAX_TX_BYTES);
    }

    /// v0.19.12: the pool's byte caps. The running totals follow every way a tx
    /// enters or leaves the pool — admission through each door, the commit prunes (applied and
    /// refused) — and admission past the pool's byte cap or the sender's quota is refused with
    /// "retry later", nothing indexed; the restore at start and the tests' own way into the pool
    /// stop at the same caps and count those drops.
    /// KILL: drop `byte_room` or `sender_room` from `gate_with_id` (the over-cap tx
    /// admits), subtract nothing in `unindex` (the totals stay up after the prunes and the next
    /// admission is refused), or let `insert_restored` skip a cap (the unchecked insert keeps a
    /// fourth tx).
    #[test]
    fn the_pool_holds_its_byte_caps_through_admission_prune_and_restore() {
        let chain = mini_chain(3);
        let size = tx_encoded_len(&transfer(1, 0));
        // room for three transfers in the pool and two per sender
        let caps = || Mempool::with_caps(16, 3 * size, 2 * size);
        let totals = |mp: &Mempool| {
            let mut per: HashMap<AccountId, usize> = HashMap::new();
            for t in mp.iter() {
                *per.entry(t.sender).or_insert(0) += tx_encoded_len(t);
            }
            (mp.iter().map(tx_encoded_len).sum::<usize>(), per)
        };
        let mut mp = caps();
        mp.try_admit(transfer(1, 0), &chain).unwrap();
        mp.try_admit(transfer(1, 1), &chain).unwrap();
        // the sender's quota: a third pending tx of account 1 waits
        assert_eq!(
            mp.try_admit(transfer(1, 2), &chain),
            Err(AdmitError::SenderBytesFull { pending: 2 * size, size, max: 2 * size })
        );
        mp.try_admit(transfer(2, 0), &chain).unwrap();
        assert_eq!((mp.bytes, mp.sender_bytes.clone()), totals(&mp));
        assert_eq!(mp.bytes, 3 * size);
        // the pool's byte cap: a sender with nothing pending waits too, through every door
        let t = transfer(3, 0);
        let want: Result<[u8; 32], AdmitError> =
            Err(AdmitError::PoolBytesFull { pending: 3 * size, size, max: 3 * size });
        assert_eq!(mp.try_admit(t.clone(), &chain), want);
        assert_eq!(mp.try_admit_verified(t.clone(), &chain, &Mempool::envelope_verdict(&t)), want);
        assert_eq!(mp.try_admit_verified_with_id(t.clone(), txid(&t), &chain, &Mempool::envelope_verdict(&t)), want);
        assert_eq!(mp.len(), 3);
        assert!(!mp.keys.contains_key(&(acct(3), 0)));
        // the reasons a wallet reads, and their kind
        let pool_full = AdmitError::PoolBytesFull { pending: 3 * size, size, max: 3 * size };
        assert_eq!(
            pool_full.as_str(),
            format!("mempool full ({} B pending + {size} B, max {} B) — retry later", 3 * size, 3 * size)
        );
        assert!(AdmitError::SenderBytesFull { pending: 0, size: 1, max: 0 }.as_str().contains("retry later"));
        assert!(pool_full.is_capacity() && AdmitError::Full.is_capacity());
        assert!(!AdmitError::TxTooLarge { len: 1 }.is_capacity() && !AdmitError::DuplicateTx.is_capacity());
        // the prunes give the bytes back: an applied slot …
        assert_eq!(mp.remove_included(&[(acct(1), 0)]), 1);
        assert_eq!((mp.bytes, mp.sender_bytes.clone()), totals(&mp));
        assert_eq!(mp.bytes, 2 * size);
        mp.try_admit(t, &chain).expect("room again once a tx left");
        // … and a refused tx's identical copy
        let two = transfer(2, 0);
        assert_eq!(mp.remove_refused(&[((acct(2), 0), txid(&two))]), 1);
        assert_eq!((mp.bytes, mp.sender_bytes.clone()), totals(&mp));
        // everything out: no bytes, no per-sender entry left
        assert_eq!(mp.remove_included(&[(acct(1), 1), (acct(3), 0)]), 2);
        assert_eq!((mp.len(), mp.bytes), (0, 0));
        assert!(mp.sender_bytes.is_empty());
        assert_nothing_indexed(&mp);
        // the restore at start and the tests' own way in stop at the same caps and count those
        // drops: account 1's third tx (its quota) and account 3's (the pool's bytes)
        let frames = vec![transfer(1, 0), transfer(1, 1), transfer(1, 2), transfer(2, 0), transfer(3, 0)];
        let mut snap = caps();
        assert_eq!(snap.restore_unchecked(frames.clone()), (3, 2));
        assert_eq!((snap.bytes, snap.sender_bytes.clone()), totals(&snap));
        assert_eq!(snap.bytes, 3 * size);
        let mut wal = caps();
        assert_eq!(wal.restore_admitted(frames, &chain), (3, 2));
        assert_eq!(
            wal.iter().map(|t| (t.sender, t.nonce)).collect::<Vec<_>>(),
            vec![(acct(1), 0), (acct(1), 1), (acct(2), 0)]
        );
        assert_eq!((wal.bytes, wal.sender_bytes.clone()), totals(&wal));
        // the live defaults
        assert_eq!((Mempool::new(4).byte_cap, Mempool::new(4).sender_cap), (MAX_POOL_BYTES, MAX_SENDER_PENDING_BYTES));
        assert_eq!(MAX_SENDER_PENDING_BYTES, 4 * MAX_TX_BYTES);
        assert_eq!(MAX_POOL_BYTES, 256 * 1024 * 1024);
    }

    /// v0.19.12: each pending tx's txid is stored when it enters the pool, through
    /// any door or the restore path, in pool order — `pending_ids`, what `hk_getMempool` reads,
    /// equals hashing every pending tx, also after a prune. KILL: store any other id, or keep the
    /// ids apart from the queue's order.
    #[test]
    fn pending_ids_are_the_txids_in_pool_order() {
        let chain = mini_chain(3);
        let mut mp = Mempool::new(16);
        let a = transfer(1, 0);
        mp.try_admit(a.clone(), &chain).unwrap();
        let b = transfer(1, 1);
        mp.try_admit_verified(b.clone(), &chain, &Mempool::envelope_verdict(&b)).unwrap();
        let c = transfer(2, 0);
        mp.try_admit_verified_with_id(c.clone(), txid(&c), &chain, &Mempool::envelope_verdict(&c)).unwrap();
        assert_eq!(mp.restore_unchecked(vec![unsigned_transfer(3, 0)]), (1, 0));
        let hashed = |mp: &Mempool| mp.iter().map(txid).collect::<Vec<_>>();
        assert_eq!(mp.pending_ids().copied().collect::<Vec<_>>(), hashed(&mp));
        assert_eq!(mp.pending_ids().next(), Some(&txid(&a)));
        assert_eq!(mp.remove_included(&[(acct(1), 0)]), 1);
        assert_eq!(mp.pending_ids().copied().collect::<Vec<_>>(), hashed(&mp));
        assert_eq!(mp.len(), 3);
    }
}

/// v0.19.13: the memory of refused txids, the run behind a refused tx, one sender's share of a
/// block, the door's fee and amount checks, the proof wait, the quota of pool txs with an
/// unverified proof, and the restore at start. The commit path's part is driven as state.rs
/// tests of the commit prune drive it — blocks applied through `State::apply_block` on the shared fixture,
/// then `commit_prune_sets` and `CommitPrune::{prune_mempool, note_pool}`, the code
/// `apply_batch_to_chain` calls — and the proposer's through `Mempool::selectable` and
/// `select_batch_txs_sized`, the pair `build_batch` calls. The commit path itself (live and
/// replayed) is driven in state.rs `v0_19_13_pool_commit_tests`; the RPC door's part (a
/// verifier, the verification slot, both doors, a bundle) in rpc.rs `v0_19_13_tests`.
///
/// Run: `cargo test --offline -p hk-node v0_19_13 -- --nocapture`
#[cfg(test)]
mod v0_19_13_tests {
    use super::test_fixtures::*;
    use super::*;
    use crate::state::{commit_prune_sets, select_batch_txs_sized};
    use hk_primitives::Amount;

    /// `block` applied as the chain's next block and noted in `mp` as the live commit notes
    /// it: the two prunes, then the pool's commit rules. Returns each tx's refusal reason
    /// (`None`: it applied).
    fn commit_live(chain: &mut hk_state::State, mp: &mut Mempool, block: &[SignedTx]) -> Vec<Option<String>> {
        let height = chain.height + 1;
        let receipts = chain.apply_block(height, 0, block).expect("block applies");
        let p = commit_prune_sets(block, &receipts);
        p.prune_mempool(mp);
        p.note_pool(mp, chain, height);
        receipts.into_iter().map(|r| r.result.err()).collect()
    }

    /// `payload` (a pool tx) carrying `bytes` as its proof.
    fn with_proof(mut payload: Tx, bytes: Vec<u8>) -> Tx {
        if let Tx::MintToPool { proof, .. } | Tx::ShieldedSpend { proof, .. } = &mut payload {
            *proof = bytes;
        }
        payload
    }

    /// A shield of account `sender` at `nonce` carrying `proof_len` bytes of proof.
    fn shield(sender: u8, nonce: u64, proof_len: usize) -> SignedTx {
        sign_at(
            sender,
            nonce,
            Tx::MintToPool {
                asset: ASSET,
                value: 1,
                commitment: H256([0x60 + sender; 32]),
                proof: vec![0xA5; proof_len],
                stealth_ct: vec![],
            },
        )
    }

    /// A transaction that a block refused after the envelope checks is not admitted and not
    /// offered to the proposer again for `REFUSED_TXID_BLOCKS` blocks, whoever sends it; the
    /// door names the height, and from that height the same signed bytes are admitted and
    /// apply. Nobody waits: another transaction of the same sender is admitted at once.
    /// Caught mutant: drop the memory's check from `check_gated` (the refused bytes are admitted in the
    /// next block), remember nothing in `note_block`, or make the sender wait (its other
    /// transaction is refused).
    #[test]
    fn a_refused_transaction_is_not_admitted_again_for_sixteen_blocks_and_nobody_waits() {
        assert_eq!((REFUSED_TXID_BLOCKS, REFUSED_TXID_CAP), (16, 65_536));
        let mut chain = mini_chain(2);
        let mut mp = Mempool::new(16);
        // a transfer its balance covers at the door; the balance moves; the block refuses it
        let t = sign_at(1, 0, transfer_payload(800));
        mp.try_admit(t.clone(), &chain).expect("the balance covers it at the door");
        chain.balances.insert((acct(1), ASSET), 500);
        let reasons = commit_live(&mut chain, &mut mp, &[t.clone()]);
        assert!(reasons[0].as_deref().is_some_and(|r| r.contains("insufficient balance")), "{reasons:?}");
        assert_eq!(mp.len(), 0);
        chain.balances.insert((acct(1), ASSET), 1_000);
        // refused in block 1: remembered until the chain is at height 17, at either entry point
        assert_eq!(mp.refused_until(&txid(&t), chain.height), Some(1 + REFUSED_TXID_BLOCKS));
        let again: Result<[u8; 32], AdmitError> = Err(AdmitError::RefusedRecently { until: 17 });
        assert_eq!(mp.try_admit(t.clone(), &chain), again);
        assert_eq!(mp.try_admit_verified_with_id(t.clone(), txid(&t), &chain, &Mempool::envelope_verdict(&t)), again);
        assert_eq!(
            AdmitError::RefusedRecently { until: 17 }.as_str(),
            "this transaction was refused in a block — the same signed bytes are admitted again once the chain is at height 17"
        );
        // nobody waits: another tx of the same sender, at the same nonce, is admitted at once
        // and offered to the proposer
        mp.try_admit(sign_at(1, 0, transfer_payload(1)), &chain).expect("the sender does not wait");
        assert_eq!(mp.selectable(chain.height).count(), 1);
        assert_eq!(mp.remove_included(&[(acct(1), 0)]), 1);
        // a remembered tx is not offered to the proposer either, nor its sender's txs behind
        // it (put back here without the door, by the tests' own way into the pool)
        assert!(mp.insert_unchecked(t.clone()) && mp.insert_unchecked(transfer(1, 1)) && mp.insert_unchecked(transfer(2, 0)));
        assert_eq!(mp.selectable(chain.height).map(|t| (t.sender, t.nonce)).collect::<Vec<_>>(), vec![(acct(2), 0)]);
        assert_eq!(select_batch_txs_sized(&chain, mp.selectable(chain.height), 1024, 0, 0).picked.len(), 1);
        assert_eq!(mp.remove_included(&[(acct(1), 0), (acct(1), 1), (acct(2), 0)]), 3);
        // one block short of the height the door named: still refused; at it: admitted, the
        // same signed bytes, and they apply
        for height in 2..=16 {
            chain.apply_block(height, 0, &[]).expect("an empty block applies");
        }
        assert_eq!(mp.try_admit(t.clone(), &chain), again);
        chain.apply_block(17, 0, &[]).expect("an empty block applies");
        mp.try_admit(t.clone(), &chain).expect("the same signed bytes, sixteen blocks later");
        assert_eq!(commit_live(&mut chain, &mut mp, &[t]), vec![None]);
        assert_eq!(mp.len(), 0);
    }

    /// At a live commit the pending transactions behind a refused one — the same sender's
    /// higher nonces — leave the pool; another sender's stay. They stay too when the pool still
    /// holds a transaction at the refused nonce (they follow that one), and when the block
    /// applied a transaction at that nonce.
    /// Caught mutant: drop the `drop_runs` call from `note_block` (the run stays pending), or drop what
    /// is above the refused nonce without looking at the slot and the chain (the second and
    /// third pools lose their runs).
    #[test]
    fn the_higher_nonces_behind_a_refused_transaction_leave_the_pool_at_the_commit() {
        let slots = |mp: &Mempool| mp.iter().map(|t| (t.sender, t.nonce)).collect::<Vec<_>>();
        let mut chain = mini_chain(2);
        let head = sign_at(1, 0, transfer_payload(800));
        // this pool holds the head and a run behind it, and another sender's tx beside them
        let mut mp = Mempool::new(16);
        for tx in [head.clone(), transfer(1, 1), transfer(1, 2), transfer(2, 0)] {
            mp.try_admit(tx, &chain).expect("admits");
        }
        // a second pool holds ANOTHER tx at the head's nonce, and a run behind that one
        let mut second = Mempool::new(16);
        for tx in [sign_at(1, 0, transfer_payload(1)), transfer(1, 1), transfer(1, 2)] {
            second.try_admit(tx, &chain).expect("admits");
        }
        // the balance moves and the block refuses the head
        chain.balances.insert((acct(1), ASSET), 500);
        let block = vec![head];
        let receipts = chain.apply_block(1, 0, &block).expect("block applies");
        assert!(receipts[0].result.is_err(), "{:?}", receipts[0].result);
        let p = commit_prune_sets(&block, &receipts);
        assert_eq!(p.refused_signed.len(), 1);
        // the first pool: the head's copy goes with the prune, the run behind it with the
        // commit rules; the other sender's tx stays, and the indexes follow
        assert_eq!(p.prune_mempool(&mut mp), (0, 1));
        assert_eq!(p.note_pool(&mut mp, &chain, 1), 2);
        assert_eq!(slots(&mp), vec![(acct(2), 0)]);
        assert_eq!((mp.keys.len(), mp.ids.len(), mp.sender_bytes.len()), (1, 1, 1));
        // the second pool: its own tx still holds the nonce, so its run stays
        assert_eq!(p.prune_mempool(&mut second), (0, 0));
        assert_eq!(p.note_pool(&mut second, &chain, 1), 0);
        assert_eq!(slots(&second), vec![(acct(1), 0), (acct(1), 1), (acct(1), 2)]);
        // a block that refuses one tx at a nonce and applies another at it: the account moved
        // on, and the run behind the applied tx stays
        let mut chain = mini_chain(2);
        let (refused, applied) = (sign_at(1, 0, transfer_payload(5_000)), sign_at(1, 0, transfer_payload(1)));
        let mut third = Mempool::new(16);
        for tx in [applied.clone(), transfer(1, 1)] {
            third.try_admit(tx, &chain).expect("admits");
        }
        let block = vec![refused, applied];
        let receipts = chain.apply_block(1, 0, &block).expect("block applies");
        assert!(receipts[0].result.is_err() && receipts[1].result.is_ok(), "{receipts:?}");
        let p = commit_prune_sets(&block, &receipts);
        assert_eq!(p.prune_mempool(&mut third), (1, 0));
        assert_eq!(p.note_pool(&mut third, &chain, 1), 0);
        assert_eq!(slots(&third), vec![(acct(1), 1)]);
    }

    /// The view offered to the proposer holds one sender's share of a block: at most
    /// `SENDER_TXS_PER_BLOCK` transactions and `SENDER_BYTES_PER_BLOCK` bytes of one sender, in
    /// nonce order. The rest stay pending and are offered for the next block; another sender is
    /// not held back by it.
    /// Caught mutant: offer every pending tx — the first view has all twenty, and both large ones.
    #[test]
    fn the_view_offered_to_the_proposer_holds_one_senders_share_of_a_block() {
        assert_eq!((SENDER_TXS_PER_BLOCK, SENDER_BYTES_PER_BLOCK), (16, 4 * 1024 * 1024));
        let chain = mini_chain(3);
        let offered = |mp: &Mempool| mp.selectable(chain.height).map(|t| (t.sender, t.nonce)).collect::<Vec<_>>();
        // twenty txs of account 1, and one of account 2 behind them
        let mut mp = Mempool::new(64);
        for nonce in 0..20u64 {
            mp.try_admit(transfer(1, nonce), &chain).expect("admits");
        }
        mp.try_admit(transfer(2, 0), &chain).expect("admits");
        let first = offered(&mp);
        let mut want: Vec<(AccountId, u64)> = (0..16u64).map(|nonce| (acct(1), nonce)).collect();
        want.push((acct(2), 0));
        assert_eq!(first, want);
        // the selection takes what is offered, and the pool keeps the rest
        assert_eq!(select_batch_txs_sized(&chain, mp.selectable(chain.height), 1024, 0, 0).picked.len(), 17);
        assert_eq!(mp.len(), 21);
        // the next block: the sender's next four
        assert_eq!(mp.remove_included(&first), 17);
        assert_eq!(offered(&mp), (16..20u64).map(|nonce| (acct(1), nonce)).collect::<Vec<_>>());
        // by bytes: two pool txs of 3 MiB of one sender (admitted as verified, so the quota of
        // unverified ones does not hold the second): one per block
        let mut mp = Mempool::new(16);
        for tx in [shield(3, 0, 3 * 1024 * 1024), shield(3, 1, 3 * 1024 * 1024)] {
            let verdict = Mempool::envelope_verdict(&tx);
            mp.try_admit_proof_checked_with_id(tx.clone(), txid(&tx), &chain, &verdict).expect("admits");
        }
        assert_eq!(offered(&mp), vec![(acct(3), 0)]);
        assert_eq!(mp.remove_included(&[(acct(3), 0)]), 1);
        assert_eq!(offered(&mp), vec![(acct(3), 1)]);
    }

    /// A txid for the memories: `n` in its first two bytes.
    fn an_id(n: u16) -> [u8; 32] {
        let mut bytes = [0xD0; 32];
        bytes[..2].copy_from_slice(&n.to_le_bytes());
        bytes
    }

    /// The proof wait holds only the sender's transactions that carry a pool proof — at the
    /// door, with the height, and in the view offered to the proposer. Its other transactions
    /// are admitted and offered as usual (one queued behind a held pool tx waits behind it:
    /// nonce order), and so is every other sender's. When the wait is over all of it is offered.
    /// Caught mutant: hold every tx of the sender (its transfer is refused at the door), or leave the
    /// held pool tx in the view.
    #[test]
    fn the_proof_wait_holds_only_a_senders_transactions_that_carry_a_pool_proof() {
        let chain = mini_chain(2);
        let offered = |mp: &Mempool, height: u64| mp.selectable(height).map(|t| (t.sender, t.nonce)).collect::<Vec<_>>();
        let mut mp = Mempool::new(16);
        // pending: a transfer of account 1, a pool tx behind it, a transfer behind that, and a
        // tx of account 2
        for tx in [transfer(1, 0), shield(1, 1, 3), transfer(1, 2), transfer(2, 0)] {
            mp.try_admit(tx, &chain).expect("admits");
        }
        // a proof of account 1 does not verify at the door: its proof wait runs to height 2
        assert_eq!(mp.note_refused_proof(acct(1), an_id(1), true, chain.height), 2);
        assert_eq!(mp.proof_wait_until(&acct(1), 0), Some(2));
        // the door: a tx of account 1 that carries a pool proof waits, with the height …
        let waits = AdmitError::ProofWait { until: 2 };
        assert_eq!(mp.try_admit(shield(1, 3, 3), &chain), Err(waits.clone()));
        assert_eq!(
            waits.as_str(),
            "a pool transaction of this sender was refused — its transactions that carry a pool proof are admitted again once the chain is at height 2"
        );
        // … its other txs do not, and no other sender's pool tx does
        mp.try_admit(transfer(1, 3), &chain).expect("a transfer of that sender is admitted");
        mp.try_admit(shield(2, 1, 3), &chain).expect("another sender's pool tx is admitted");
        // the view: account 1's transfer ahead of its pool tx is offered; the pool tx is held,
        // and the txs queued behind it wait with it
        let during = vec![(acct(1), 0), (acct(2), 0), (acct(2), 1)];
        assert_eq!(offered(&mp, 0), during);
        assert_eq!(offered(&mp, 1), during);
        assert_eq!(mp.len(), 6, "nothing left the pool");
        // at the height the door named, all of it is offered
        assert_eq!(offered(&mp, 2).len(), 6);
    }

    /// The proof wait doubles with each new counted transaction of the sender and is capped. It
    /// starts again once a pool transaction of that sender applies, and
    /// `PROOF_WAIT_FORGET_BLOCKS` after the last counted one. On a node without a verifier the
    /// live commit counts a new unverified pool transaction that the block refused — once per
    /// txid, so the same bytes refused again lengthen nothing — and never an ordinary refused
    /// transaction; on a node with a verifier the commit counts none (its door does).
    /// Caught mutant: keep the first wait for every counted tx, lift the cap, never reset, count a
    /// repeated txid again, or count an ordinary refused tx.
    #[test]
    fn the_proof_wait_doubles_is_capped_and_a_pool_transaction_that_applies_resets_it() {
        assert_eq!((PROOF_WAIT_FIRST_BLOCKS, PROOF_WAIT_MAX_BLOCKS, PROOF_WAIT_FORGET_BLOCKS), (2, 1_024, 2_048));
        let chain = mini_chain(2);
        let s = acct(1);
        // each new txid whose proof fails at the door, sent as soon as the wait before it ends
        let mut mp = Mempool::new(4);
        let mut h = 10u64;
        let mut want = PROOF_WAIT_FIRST_BLOCKS;
        let mut waited = Vec::new();
        for n in 0..12u16 {
            assert_eq!(mp.note_refused_proof(s, an_id(n), true, h), h + want, "at height {h}");
            assert_eq!(mp.proof_wait_until(&s, h + want - 1), Some(h + want), "at height {h}");
            assert_eq!(mp.proof_wait_until(&s, h + want), None, "at height {h}");
            waited.push(want);
            h += want;
            want = (want * 2).min(PROOF_WAIT_MAX_BLOCKS);
        }
        assert_eq!(waited, vec![2, 4, 8, 16, 32, 64, 128, 256, 512, 1_024, 1_024, 1_024]);
        // a block that applies a pool tx of the sender: no wait, and the next counted tx waits
        // the first wait
        mp.note_block(h, &chain, &[], &[s]);
        assert_eq!(mp.proof_wait_until(&s, h), None);
        assert_eq!(mp.note_refused_proof(s, an_id(100), true, h), h + PROOF_WAIT_FIRST_BLOCKS);
        // another sender's applied pool tx changes nothing for this one
        mp.note_block(h + 1, &chain, &[], &[acct(2)]);
        assert_eq!(mp.proof_wait_until(&s, h + 1), Some(h + PROOF_WAIT_FIRST_BLOCKS));
        // one block short of the forget distance the wait still doubles …
        let last = 100 + PROOF_WAIT_FORGET_BLOCKS - 1;
        let mut mp = Mempool::new(4);
        mp.note_refused_proof(s, an_id(1), true, 100);
        assert_eq!(mp.note_refused_proof(s, an_id(2), true, last), last + 4);
        // … and at it the sender starts again
        let mut mp = Mempool::new(4);
        mp.note_refused_proof(s, an_id(1), true, 100);
        assert_eq!(mp.note_refused_proof(s, an_id(2), true, last + 1), last + 1 + PROOF_WAIT_FIRST_BLOCKS);
        // without a verifier, the live commit counts a new unverified pool tx the block refused …
        let pool_tx = |n: u16| RefusedTx { sender: s, nonce: 7, id: an_id(n), pool_proof: true };
        let mut mp = Mempool::new(4);
        mp.note_block(20, &chain, &[pool_tx(1)], &[]);
        assert_eq!(mp.proof_wait_until(&s, 20), Some(22));
        // … once per txid: the same bytes refused again, in whatever later block, lengthen
        // nothing …
        mp.note_block(21, &chain, &[pool_tx(1)], &[]);
        mp.note_block(40, &chain, &[pool_tx(1)], &[]);
        assert_eq!((mp.proof_wait_until(&s, 21), mp.proof_wait_until(&s, 40)), (Some(22), None));
        // … a new txid doubles it, and two new ones in one block count once …
        mp.note_block(41, &chain, &[pool_tx(2), pool_tx(3)], &[]);
        assert_eq!(mp.proof_wait_until(&s, 41), Some(45));
        // … and an ordinary refused tx starts no wait
        let mut mp = Mempool::new(4);
        mp.note_block(20, &chain, &[RefusedTx { sender: s, nonce: 7, id: an_id(9), pool_proof: false }], &[]);
        assert!(mp.proof_waits.by_sender.is_empty() && mp.proof_waits.by_end.is_empty());
        // with a verifier the commit counts none: the door does
        let mut mp = Mempool::new(4);
        mp.set_proof_verifier(std::sync::Arc::new(EchoVerifier::default()));
        mp.note_block(20, &chain, &[pool_tx(1)], &[]);
        assert_eq!(mp.proof_wait_until(&s, 20), None);
        // a verifier that gave no answer on the bytes: the wait is counted, the txid is not
        // remembered
        let mut mp = Mempool::new(4);
        assert_eq!(mp.note_refused_proof(s, an_id(5), false, 20), 22);
        assert!(!mp.failed_proofs.holds(&an_id(5)));
        assert_eq!(mp.note_refused_proof(s, an_id(6), true, 20), 24);
        assert!(mp.failed_proofs.holds(&an_id(6)));
    }

    /// The proof-wait table and the two txid memories hold their bounds. In a full table the
    /// entry whose wait ends first makes room for a new sender, both indexes stay in step, and
    /// forgotten entries leave at a sweep. In a full memory the oldest txid makes room, a
    /// renewed txid counts as new, and a txid is forgotten at the height it was kept until.
    /// Caught mutant: insert without making room (a table or a memory grows past its cap), or evict
    /// another entry than the one whose wait ends first.
    #[test]
    fn the_proof_wait_table_and_the_txid_memories_hold_their_bounds() {
        let mut mp = Mempool::new(4);
        assert_eq!(
            (mp.proof_waits.cap, mp.refused.cap, mp.failed_proofs.cap),
            (PROOF_WAIT_TABLE_CAP, REFUSED_TXID_CAP, FAILED_PROOF_TXID_CAP)
        );
        assert_eq!((PROOF_WAIT_TABLE_CAP, FAILED_PROOF_TXID_CAP), (65_536, 4_096));
        mp.proof_waits = ProofWaits::new(3);
        let in_step = |mp: &Mempool| {
            assert_eq!(mp.proof_waits.by_sender.len(), mp.proof_waits.by_end.len());
            assert!(mp.proof_waits.by_sender.iter().all(|(s, w)| mp.proof_waits.by_end.contains(&(w.until, *s))));
            mp.proof_waits.by_sender.len()
        };
        // three senders wait until height 12; account 2 is counted again and waits until 15
        for i in 1..=3u8 {
            mp.note_refused_proof(acct(i), an_id(u16::from(i)), true, 10);
        }
        mp.note_refused_proof(acct(2), an_id(12), true, 11);
        assert_eq!(in_step(&mp), 3);
        assert_eq!(mp.proof_wait_until(&acct(2), 11), Some(15));
        // a fourth sender: account 1's wait ends first (height 12, the smaller id of the two)
        mp.note_refused_proof(acct(4), an_id(4), true, 11);
        assert_eq!(in_step(&mp), 3);
        assert_eq!(mp.proof_wait_until(&acct(1), 11), None);
        assert_eq!(mp.proof_wait_until(&acct(3), 11), Some(12));
        assert_eq!(mp.proof_wait_until(&acct(4), 11), Some(13));
        // forgotten entries leave the table at a sweep (a commit runs it)
        mp.note_block(11 + PROOF_WAIT_FORGET_BLOCKS + PROOF_WAIT_SWEEP_BLOCKS, &mini_chain(1), &[], &[]);
        assert_eq!(in_step(&mp), 0);
        // a txid memory of three: a renewed txid is the youngest again, and the oldest that
        // was not renewed makes room for a fourth
        let mut memory = TxidMemory::new(3);
        for (n, until) in [(1u16, 20u64), (2, 20), (3, 21)] {
            memory.remember(an_id(n), until);
        }
        memory.remember(an_id(1), 22);
        memory.remember(an_id(4), 22);
        assert_eq!(memory.until.len(), 3);
        let kept = |memory: &TxidMemory, height: u64| [1u16, 2, 3, 4].map(|n| memory.until(&an_id(n), height));
        assert_eq!(kept(&memory, 0), [Some(22), None, Some(21), Some(22)]);
        // kept until height 21 means: not at height 21
        assert_eq!((memory.until(&an_id(3), 20), memory.until(&an_id(3), 21)), (Some(21), None));
        memory.expire(21);
        assert!(!memory.holds(&an_id(3)) && memory.holds(&an_id(1)) && memory.holds(&an_id(4)));
        memory.expire(22);
        assert!(memory.until.is_empty() && memory.order.is_empty());
        // the same txid kept until the same height takes one place, however often it is put
        for _ in 0..10 {
            memory.remember(an_id(7), 30);
        }
        assert_eq!((memory.until.len(), memory.order.len()), (1, 1));
    }

    /// The door refuses, with apply's own receipt wording and numbers, a tx whose sender cannot
    /// pay the envelope fee apply charges at the next height and a transfer the balance does
    /// not cover after that fee; what the balance covers is admitted and applies.
    /// Caught mutant: drop `fee_and_amount_cover` from `check_gated` (all four refused frames admit),
    /// read the fee at the chain's own height instead of the next one, or forget the fee when
    /// the transfer is in the fee asset.
    #[test]
    fn a_transfer_the_balance_cannot_cover_and_a_fee_that_cannot_be_paid_are_refused_at_the_door() {
        // account i: 1,000 of ASSET and 1,000 of the fee asset; the fee is 100 from height 1
        let fresh = || mini_chain_with_fee(2, 100);
        // what apply says about `tx` as the next block of `chain`
        let receipt = |mut chain: hk_state::State, tx: &SignedTx| -> String {
            let height = chain.height + 1;
            let receipts = chain.apply_block(height, 0, std::slice::from_ref(tx)).expect("block applies");
            receipts[0].result.clone().unwrap_err()
        };
        let mut mp = Mempool::new(16);
        // a transfer above the balance (the fee is paid in another asset)
        let over = sign_at(1, 0, transfer_payload(1_001));
        let want = AdmitError::InsufficientBalance { have: 1_000, need: 1_001 };
        assert_eq!(mp.try_admit(over.clone(), &fresh()), Err(want.clone()));
        assert_eq!(
            mp.try_admit_verified_with_id(over.clone(), txid(&over), &fresh(), &Mempool::envelope_verdict(&over)),
            Err(want.clone())
        );
        assert_eq!(receipt(fresh(), &over), want.as_str());
        // a transfer of the fee asset sees the balance the fee leaves
        let of_fee_asset =
            |amount: Amount| sign_at(1, 0, Tx::Transfer { to: acct(99), asset: hk_state::FEE_ASSET, amount });
        let over = of_fee_asset(901);
        let want = AdmitError::InsufficientBalance { have: 900, need: 901 };
        assert_eq!(mp.try_admit(over.clone(), &fresh()), Err(want.clone()));
        assert_eq!(receipt(fresh(), &over), want.as_str());
        // a sender that cannot pay the fee, whatever the tx
        let poor = || {
            let mut chain = fresh();
            chain.balances.insert((acct(2), hk_state::FEE_ASSET), 99);
            chain
        };
        let any = transfer(2, 0);
        let want = AdmitError::InsufficientFee { have: 99, need: 100 };
        assert_eq!(mp.try_admit(any.clone(), &poor()), Err(want.clone()));
        assert_eq!(receipt(poor(), &any), want.as_str());
        assert_eq!(mp.len(), 0);
        // the fee is the one apply charges at the NEXT height: nothing is asked while the next
        // block is before the fee's first height, and it is asked for the block at that height
        let mut early = poor();
        early.fee_from = 3;
        Mempool::new(4).try_admit(any.clone(), &early).expect("no fee is charged at height 1");
        early.height = 2;
        assert_eq!(Mempool::new(4).try_admit(any.clone(), &early), Err(want));
        // what the balance covers is admitted and applies: the amount plus the fee, exactly
        let exact = of_fee_asset(900);
        mp.try_admit(exact.clone(), &fresh()).expect("amount plus fee is the whole balance");
        let mut chain = fresh();
        let receipts = chain.apply_block(1, 0, &[exact]).expect("block applies");
        assert!(receipts[0].result.is_ok(), "{:?}", receipts[0].result);
        assert_eq!(chain.balance(&acct(1), &hk_state::FEE_ASSET), 0);
        // only the sender's next tx is judged: behind a pending tx of its own nothing is asked
        // (the amount checks at a higher nonce have their own test below)
        let (chain, mut mp) = (fresh(), Mempool::new(16));
        mp.try_admit(sign_at(1, 0, transfer_payload(600)), &chain).expect("600 of 1,000");
        mp.try_admit(sign_at(1, 1, transfer_payload(600)), &chain).expect("not judged at a higher nonce");
    }

    /// Without a verifier the pool holds one pool tx with an unverified proof per sender and
    /// `MAX_UNCHECKED_PROOF_BYTES` of them in all, answers "retry later" beyond that, and gives
    /// the room back when one leaves. A proof-less pool tx (a bundle's shape) and every other
    /// tx are not held to it.
    /// Caught mutant: drop the `unchecked_proof_room` call from `check_gated` (a sender's second and the
    /// tx past 8 MiB admit), or give nothing back in `unindex` (no room after the prunes).
    #[test]
    fn without_a_verifier_the_pool_holds_one_unverified_pool_tx_per_sender_and_eight_mebibytes_in_all() {
        assert_eq!(MAX_UNCHECKED_PROOF_BYTES, 8 * 1024 * 1024);
        let chain = mini_chain(4);
        let a = anchor(&chain);
        let mut mp = Mempool::new(16);
        assert!(mp.proof_verifier().is_none());
        let first = shield(1, 0, 3);
        mp.try_admit(first.clone(), &chain).expect("the sender's first");
        assert_eq!((mp.unchecked_proof_bytes, mp.unchecked_proof_senders.len()), (tx_encoded_len(&first), 1));
        // a second one of the same sender is refused for now (`UncheckedProofPending`), through
        // either entry point …
        let second = sign_at(1, 1, with_proof(spend_payload(a, 0x31), vec![1, 2, 3]));
        let want: Result<[u8; 32], AdmitError> = Err(AdmitError::UncheckedProofPending);
        assert_eq!(mp.try_admit(second.clone(), &chain), want);
        assert_eq!(
            mp.try_admit_verified_with_id(second.clone(), txid(&second), &chain, &Mempool::envelope_verdict(&second)),
            want
        );
        assert!(!mp.keys.contains_key(&(acct(1), 1)));
        // … its other txs are not: a transfer, and proof-less pool txs
        mp.try_admit(transfer(1, 1), &chain).expect("a transfer is not held to the quota");
        mp.try_admit(spend(1, 2, 0x32, a), &chain).expect("a proof-less pool tx is not held to the quota");
        mp.try_admit(spend(1, 3, 0x33, a), &chain).expect("nor is a second one");
        // eight mebibytes in all: two of 3 MiB fit beside the small one, a third is refused for
        // now (`UncheckedProofBytesFull`)
        let big = 3 * 1024 * 1024;
        let (b2, b3, b4) = (shield(2, 0, big), shield(3, 0, big), shield(4, 0, big));
        mp.try_admit(b2, &chain).expect("3 MiB");
        mp.try_admit(b3, &chain).expect("6 MiB");
        let (pending, size) = (mp.unchecked_proof_bytes, tx_encoded_len(&b4));
        assert!(pending <= MAX_UNCHECKED_PROOF_BYTES && pending + size > MAX_UNCHECKED_PROOF_BYTES);
        let full = AdmitError::UncheckedProofBytesFull { pending, size, max: MAX_UNCHECKED_PROOF_BYTES };
        assert_eq!(mp.try_admit(b4.clone(), &chain), Err(full.clone()));
        assert!(!mp.keys.contains_key(&(acct(4), 0)));
        // both answers are the pool's capacity and say "retry later"
        assert!(full.is_capacity() && AdmitError::UncheckedProofPending.is_capacity());
        assert!(full.as_str().ends_with("retry later"), "{}", full.as_str());
        assert!(AdmitError::UncheckedProofPending.as_str().contains("retry later"));
        // the room comes back when one leaves the pool: an applied slot …
        assert_eq!(mp.remove_included(&[(acct(2), 0)]), 1);
        mp.try_admit(b4, &chain).expect("room again");
        // … and a refused tx's identical copy
        assert_eq!(mp.remove_refused(&[((acct(1), 0), txid(&first))]), 1);
        assert!(!mp.unchecked_proof_senders.contains(&acct(1)));
        let counted: usize = mp.q.iter().filter(|p| p.unchecked_proof).map(|p| p.size).sum();
        assert_eq!((mp.unchecked_proof_bytes, mp.unchecked_proof_senders.len()), (counted, 2));
    }

    /// The restore at start holds a restored pool tx to the quota of unverified proofs and
    /// verifies nothing, also on a node that has a verifier; it refuses what the door refuses
    /// (here a transfer the balance does not cover) and counts that tx and the quota's drop.
    /// The tests' own way into the pool keeps the same quota.
    /// Caught mutant: let `insert_restored` skip the quota (the unchecked insert keeps the sender's
    /// second pool tx), verify at restore (the verifier is called), or count only the caps'
    /// refusals at the restore (the uncovered transfer is not counted).
    #[test]
    fn restore_admits_by_the_doors_rules_and_verifies_no_proof() {
        let chain = mini_chain(3);
        let a = anchor(&chain);
        let first = shield(1, 0, 3);
        let second = sign_at(1, 1, with_proof(spend_payload(a, 0x41), vec![9; 8]));
        let uncovered = sign_at(2, 0, transfer_payload(5_000));
        let good = transfer(3, 0);
        let frames = vec![first.clone(), second, uncovered, good];
        let verifier = std::sync::Arc::new(EchoVerifier::default());
        // the restore at start: judged by the door's rules; the sender's second pool tx (the
        // quota) and the uncovered transfer (the balance) are refused and counted
        let mut wal = Mempool::new(16);
        wal.set_proof_verifier(verifier.clone());
        assert_eq!(wal.restore_admitted(frames.clone(), &chain), (2, 2));
        assert_eq!(wal.iter().map(|t| (t.sender, t.nonce)).collect::<Vec<_>>(), vec![(acct(1), 0), (acct(3), 0)]);
        assert_eq!((wal.unchecked_proof_bytes, wal.unchecked_proof_senders.len()), (tx_encoded_len(&first), 1));
        // the tests' own way in: no chain checks, the same quota
        let mut snap = Mempool::new(16);
        snap.set_proof_verifier(verifier.clone());
        assert_eq!(snap.restore_unchecked(frames), (3, 1));
        assert_eq!((snap.unchecked_proof_bytes, snap.unchecked_proof_senders.len()), (tx_encoded_len(&first), 1));
        // neither verified anything
        assert_eq!(verifier.calls(), 0);
        // the restore goes through the door's memory as well: a pool that noted a live commit
        // and a failed proof takes neither the refused txid nor that sender's pool tx back,
        // and counts both
        let mut noted = Mempool::new(16);
        let refused = RefusedTx { sender: acct(3), nonce: 0, id: txid(&transfer(3, 0)), pool_proof: false };
        assert_eq!(noted.note_block(1, &chain, &[refused], &[]), 0);
        noted.note_refused_proof(acct(1), [0xF1; 32], true, chain.height);
        assert_eq!(noted.restore_admitted(vec![first, transfer(3, 0), transfer(2, 0)], &chain), (1, 2));
        assert_eq!(noted.iter().map(|t| (t.sender, t.nonce)).collect::<Vec<_>>(), vec![(acct(2), 0)]);
    }

    /// The pool's commit rules read only a refusal that apply gives after the envelope checks.
    /// A block's receipts for an unknown account, another nonce, a key that is not the
    /// account's and a bad signature are not read: nothing is remembered for such a frame. A
    /// refusal by the fee or by the payload is read. The reasons that count are named one by
    /// one, so a reason the list does not know is not read.
    /// Caught mutant: read every refused tx (the four frames that no key of their account signed are
    /// remembered too), or take a name off the list (its tx is not remembered).
    #[test]
    fn only_a_refusal_after_the_envelope_checks_is_read_by_the_pools_commit_rules() {
        let mut chain = mini_chain_with_fee(5, 100);
        chain.balances.insert((acct(5), hk_state::FEE_ASSET), 99);
        let mut bad_signature = transfer(3, 0);
        bad_signature.sig[0] ^= 1;
        let mandate = H256([0x4D; 32]);
        let block = vec![
            transfer(77, 0),                       // an account the chain does not know
            transfer(1, 5),                        // not the account's nonce
            sign_as(2, 1, 0, transfer_payload(1)), // not the account's key
            bad_signature,                         // the account's key, not its signature
            sign_at(4, 0, transfer_payload(0)),    // signed; refused by the payload (a zero amount)
            transfer(5, 0),                        // signed; refused by the fee
            sign_at(
                1,
                0,
                Tx::MandateCreate {
                    id: mandate,
                    parent: None,
                    holder: acct(1),
                    asset: ASSET,
                    rate_per_sec: 0,
                    buffer_max: 10,
                    per_tx_max: 10,
                    initial_buffer: 10,
                    expiry: 1_000_000,
                    tier: 0,
                },
            ), // applies
            sign_at(1, 1, Tx::MandateSpend { leaf: mandate, to: acct(2), amount: 11 }), // signed; refused by the mandate tree
        ];
        let receipts = chain.apply_block(1, 0, &block).expect("block applies");
        assert!(receipts[6].result.is_ok(), "{:?}", receipts[6].result);
        let reason = |i: usize| receipts[i].result.clone().unwrap_err();
        for i in 0..4 {
            assert!(!refused_after_the_envelope(&reason(i)), "{}", reason(i));
        }
        for i in [4, 5, 7] {
            assert!(refused_after_the_envelope(&reason(i)), "{}", reason(i));
        }
        assert!(reason(7).starts_with("mandate: "), "{}", reason(7));
        // the fifth envelope refusal, a refusal by a pool tx's proof, and a reason hk-state
        // does not have
        assert!(!refused_after_the_envelope(&hk_state::StateError::Encode.to_string()));
        assert!(refused_after_the_envelope(&hk_state::StateError::PoolProofInvalid.to_string()));
        assert!(!refused_after_the_envelope("a reason that a later version adds"));
        // the split: the three signed refusals, in block order
        let p = commit_prune_sets(&block, &receipts);
        assert_eq!(p.refused.len(), 7);
        let signed: Vec<(AccountId, u64, [u8; 32])> =
            p.refused_signed.iter().map(|r| (r.sender, r.nonce, r.id)).collect();
        assert_eq!(
            signed,
            vec![(acct(4), 0, txid(&block[4])), (acct(5), 0, txid(&block[5])), (acct(1), 1, txid(&block[7]))]
        );
        assert!(p.refused_signed.iter().all(|r| !r.pool_proof) && p.applied_pool.is_empty());
        // the pool remembers those three, and none of the others
        let mut mp = Mempool::new(16);
        assert_eq!(p.note_pool(&mut mp, &chain, 1), 0);
        for (i, tx) in block.iter().enumerate() {
            assert_eq!(mp.refused_until(&txid(tx), 1).is_some(), [4, 5, 7].contains(&i), "tx {i}");
        }
    }

    /// The door's amount checks. A zero amount — a `Transfer`'s or a `MintToPool`'s — is refused
    /// by the tx's own bytes, before any hash, at any nonce, in apply's words, and the restore
    /// at start drops one. A `MintToPool` whose value the balance does not cover is refused like a
    /// `Transfer`, as the sender's next tx. At a higher nonce no amount is judged: a mint to
    /// itself followed by a transfer of what it mints is admitted, and that transfer alone, as
    /// the sender's next tx, is not.
    /// Caught mutant: drop the zero arms from `field_bounds`, the `MintToPool` arm from
    /// `fee_and_amount_cover`, or the nonce condition from `check_gated` (the transfer behind
    /// the mint is refused).
    #[test]
    fn the_door_refuses_a_zero_amount_at_any_nonce_and_judges_an_amount_only_at_the_current_nonce() {
        let chain = mini_chain_with_fee(2, 100);
        let mut mp = Mempool::new(16);
        let mint = |asset: H256, value: Amount, nonce: u64| {
            sign_at(
                1,
                nonce,
                Tx::MintToPool { asset, value, commitment: H256([0x67; 32]), proof: vec![7; 4], stealth_ct: vec![] },
            )
        };
        // zero, by the tx's own bytes: before any hash, whatever the nonce, in apply's words
        let zeros = [
            sign_at(1, 0, transfer_payload(0)),
            sign_at(1, 5, transfer_payload(0)),
            mint(ASSET, 0, 0),
            mint(ASSET, 0, 5),
        ];
        for zero in zeros {
            let verdict = Mempool::envelope_verdict(&zero);
            assert_eq!(verdict.hash_free_refusal(), Some(AdmitError::ZeroAmount));
            assert_eq!(mp.try_admit(zero.clone(), &chain), Err(AdmitError::ZeroAmount));
            assert_eq!(mp.try_admit_verified_with_id(zero.clone(), txid(&zero), &chain, &verdict), Err(AdmitError::ZeroAmount));
        }
        assert_eq!(AdmitError::ZeroAmount.as_str(), hk_state::StateError::ZeroAmount.to_string());
        assert_eq!(AdmitError::ZeroAmount.as_str(), "zero amount");
        // the restore at start drops one, and so does the tests' own way into the pool
        let zero = sign_at(1, 0, transfer_payload(0));
        assert_eq!(Mempool::new(4).restore_unchecked(vec![zero.clone()]), (0, 1));
        assert_eq!(Mempool::new(4).restore_admitted(vec![zero], &chain), (0, 1));
        // a shield above the balance, as the sender's next tx: refused in apply's words — and of
        // the fee asset, above what the fee leaves
        assert_eq!(
            mp.try_admit(mint(ASSET, 1_001, 0), &chain),
            Err(AdmitError::InsufficientBalance { have: 1_000, need: 1_001 })
        );
        assert_eq!(
            mp.try_admit(mint(hk_state::FEE_ASSET, 901, 0), &chain),
            Err(AdmitError::InsufficientBalance { have: 900, need: 901 })
        );
        // a transfer of an asset the sender holds none of, as its next tx: refused
        let minted = H256([0x4D; 32]);
        let spend_it = |nonce: u64| sign_at(1, nonce, Tx::Transfer { to: acct(2), asset: minted, amount: 100 });
        assert_eq!(mp.try_admit(spend_it(0), &chain), Err(AdmitError::InsufficientBalance { have: 0, need: 100 }));
        assert_eq!(mp.len(), 0);
        // behind a mint to itself — the sender's own pending tx, which changes that balance —
        // the same transfer is admitted, and so is a shield of any value behind both
        mp.try_admit(sign_at(1, 0, Tx::AssetMint { asset: minted, to: acct(1), amount: 100 }), &chain).expect("admits");
        mp.try_admit(spend_it(1), &chain).expect("at a higher nonce the balance is not judged");
        mp.try_admit(mint(ASSET, 5_000, 2), &chain).expect("nor a shield's value");
        assert_eq!(mp.len(), 3);
    }
}

/// The pool's budget of pending settlement links, and the pool at start.
///
/// The budget: the pool holds at most `MAX_PENDING_SETTLE_LINKS` links of pending settlements,
/// every entry point asks for room right after the settle caps and gives one answer, a tx that
/// costs no link is never held to it, and the counter follows every way into and out of the
/// pool. The start: `restore_admitted` judges every pending tx it is handed as the door judges
/// a submission, counts what a rule or a cap refuses, once per tx, and counts neither a
/// duplicate nor a nonce the chain has passed; where the list holds two txs at one nonce, the
/// later one takes the place when the door admits it with that place free, and the earlier
/// one is counted. The node's own start (`restore_from_store`: the
/// snapshot's list, then the mempool log, after the stored blocks) is driven in state.rs
/// `pool_at_start_tests`.
///
/// Run: `cargo test --release --offline --locked -p hk-node settle_budget_and_start -- --nocapture`
#[cfg(test)]
mod settle_budget_and_start_tests {
    use super::test_fixtures::*;
    use super::*;
    use crate::state::select_batch_txs_sized;

    /// One block's link budget and the consensus cap on one settle's climb, as step numbers.
    const BUDGET: u32 = MAX_SETTLE_LINKS_PER_BLOCK as u32;
    const CAP: u32 = MAX_SETTLE_DELTA as u32;

    /// `n` accounts and a channel on which a settle to the last step costs one whole block's
    /// budget: the channel is as long as the budget, and settled up to one cap below its end.
    fn chain_for_whole_budget_settles(n: u8) -> (hk_state::State, H256) {
        let (chain, id) = chain_with_channel(n, BUDGET, BUDGET - CAP);
        assert_eq!(settle_cost(&chain, &id, BUDGET), MAX_SETTLE_LINKS_PER_BLOCK);
        (chain, id)
    }

    /// A settle of channel `id` to `step`, signed by account `sender` at `nonce`. The door
    /// hashes no word, so the word is any value.
    fn settle(sender: u8, nonce: u64, id: H256, step: u32) -> SignedTx {
        sign_at(sender, nonce, Tx::ChannelSettle { id, word: H256([0xBB; 32]), step })
    }

    /// What the pool's byte and link counters must equal: the sums over what is pending.
    fn sums(mp: &Mempool) -> (usize, u64) {
        (mp.q.iter().map(|p| p.size).sum(), mp.q.iter().map(|p| p.links).sum())
    }

    /// The door's own cost function summed over the pending txs, against `chain`.
    fn cost_of_the_pool(mp: &Mempool, chain: &hk_state::State) -> u64 {
        mp.iter()
            .map(|t| match &t.payload {
                Tx::ChannelSettle { id, step, .. } => settle_cost(chain, id, *step),
                _ => 0,
            })
            .sum()
    }

    fn slots(mp: &Mempool) -> Vec<(AccountId, u64)> {
        mp.iter().map(|t| (t.sender, t.nonce)).collect()
    }

    /// The answer to a settle that would take the pending links past the budget.
    fn the_budget_is_full() -> AdmitError {
        AdmitError::SettleBudgetFull
    }

    /// A pool whose budget is full: eight settles of one block's budget each, from accounts
    /// 3 to 10.
    fn pool_with_a_full_budget(chain: &hk_state::State, id: H256) -> Mempool {
        let mut mp = Mempool::new(64);
        for sender in 3..=10u8 {
            mp.try_admit(settle(sender, 0, id, BUDGET), chain).expect("a settle inside the budget is admitted");
        }
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        mp
    }

    /// What each entry point answers for `tx`: the plain admission, the two forms that take a
    /// txid (with the form that compares the doors beside them) and the precheck. For a tx
    /// that all of them refuse, nothing is indexed on the way.
    fn every_entry_point(mp: &mut Mempool, tx: &SignedTx, chain: &hk_state::State) -> Vec<Result<(), AdmitError>> {
        let (id, verdict) = (txid(tx), Mempool::envelope_verdict(tx));
        vec![
            mp.try_admit(tx.clone(), chain).map(|_| ()),
            mp.try_admit_verified(tx.clone(), chain, &verdict).map(|_| ()),
            mp.try_admit_verified_with_id(tx.clone(), id, chain, &verdict).map(|_| ()),
            mp.try_admit_proof_checked_with_id(tx.clone(), id, chain, &verdict).map(|_| ()),
            mp.precheck_with_id(tx, &id, chain, &verdict),
        ]
    }

    /// Settles of one block's budget each, from distinct senders: the eighth is admitted and
    /// the ninth is answered "send this one again in a few blocks", a capacity answer, with
    /// nothing indexed. The budget is counted in links: with seven budgets and one link
    /// pending, a settle of one link less than a budget is admitted and a whole one is not.
    /// Caught mutant: hold the budget against one block's links instead of eight (the second
    /// settle is refused), leave `settle_room` out of the settle gate (the ninth is admitted),
    /// or compare with `>=` (the eighth is refused).
    #[test]
    fn the_pool_holds_eight_blocks_of_settlement_links_and_no_more() {
        assert_eq!(MAX_PENDING_SETTLE_LINKS, 8 * MAX_SETTLE_LINKS_PER_BLOCK);
        let one = MAX_SETTLE_LINKS_PER_BLOCK;
        let (chain, id) = chain_for_whole_budget_settles(12);
        let mut mp = Mempool::new(64);
        for (i, sender) in (3..=10u8).enumerate() {
            mp.try_admit(settle(sender, 0, id, BUDGET), &chain).expect("the first eight are admitted");
            assert_eq!(mp.settle_links_pending, (i as u64 + 1) * one);
        }
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        // the ninth, and a settle of a single link on a channel the chain does not know
        assert_eq!(mp.try_admit(settle(11, 0, id, BUDGET), &chain), Err(the_budget_is_full()));
        let unknown = H256([0xEE; 32]);
        assert_eq!(settle_cost(&chain, &unknown, 1), 1);
        assert_eq!(mp.try_admit(settle(11, 0, unknown, 1), &chain), Err(the_budget_is_full()));
        // nothing of a refused settle is indexed
        assert_eq!(mp.len(), 8);
        assert!(!mp.keys.contains_key(&(acct(11), 0)));
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        // the answer a wallet reads, and its kind
        assert_eq!(
            the_budget_is_full().as_str(),
            "the pool holds as many settlements as eight blocks carry: send this one again in a few blocks"
        );
        assert!(the_budget_is_full().is_capacity());
        // counted in links: seven budgets and one link pending
        assert_eq!(mp.remove_included(&[(acct(3), 0)]), 1);
        mp.try_admit(settle(11, 0, unknown, 1), &chain).expect("one link fits once a settle left");
        assert_eq!(mp.settle_links_pending, 7 * one + 1);
        assert_eq!(mp.try_admit(settle(12, 0, id, BUDGET), &chain), Err(the_budget_is_full()));
        assert_eq!(mp.settle_links_pending, 7 * one + 1, "a refused settle adds no link");
        mp.try_admit(settle(12, 0, id, BUDGET - 1), &chain).expect("a settle that fills the budget exactly is admitted");
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // nine pending txs: the settles hold a small part of the pool's count
        assert_eq!(mp.len(), 9);
    }

    /// With the budget full, every entry point refuses the same settle with the same reason
    /// and indexes nothing. The question sits right after the settle caps: it is asked before
    /// the account, the key and the signature are, a settle past the delta cap keeps the cap's
    /// reason, and a copy of a pending settle keeps the duplicate's. Once a settle has left,
    /// the precheck and the admission take the same settle.
    /// Caught mutant: leave the settle gate's room check out of one entry point (that entry
    /// point admits the ninth, or answers with a later reason), or ask it after `check_gated`
    /// (the settle with a changed signature byte is answered `BadSignature`).
    #[test]
    fn every_entry_point_refuses_a_settle_past_the_budget_with_the_same_reason() {
        let (chain, id) = chain_for_whole_budget_settles(12);
        let mut mp = pool_with_a_full_budget(&chain, id);
        let full = the_budget_is_full();
        let ninth = settle(11, 0, id, BUDGET);
        assert_eq!(every_entry_point(&mut mp, &ninth, &chain), vec![Err(full.clone()); 5]);
        // and the restore at start, which counts it
        assert_eq!(mp.restore_admitted(vec![ninth.clone()], &chain), (0, 1));
        // before the signature and before the account
        let mut changed_signature = ninth.clone();
        changed_signature.sig[0] ^= 1;
        assert_eq!(every_entry_point(&mut mp, &changed_signature, &chain), vec![Err(full.clone()); 5]);
        let unknown_sender = settle(99, 0, id, BUDGET);
        assert_eq!(every_entry_point(&mut mp, &unknown_sender, &chain), vec![Err(full.clone()); 5]);
        // after the settle caps: past the delta cap, the cap's reason
        let far = settle(11, 0, H256([0xEE; 32]), CAP + 1);
        let too_far = AdmitError::SettleDeltaTooLarge { delta: u64::from(CAP) + 1 };
        assert_eq!(every_entry_point(&mut mp, &far, &chain), vec![Err(too_far); 5]);
        // after the map checks: a copy of a pending settle is a duplicate
        let copy = settle(3, 0, id, BUDGET);
        assert_eq!(every_entry_point(&mut mp, &copy, &chain), vec![Err(AdmitError::DuplicateTx); 5]);
        // nothing was indexed on the way
        assert_eq!(mp.len(), 8);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        // a settle left: the precheck and the admission take the ninth
        assert_eq!(mp.remove_included(&[(acct(3), 0)]), 1);
        let (id9, verdict) = (txid(&ninth), Mempool::envelope_verdict(&ninth));
        assert_eq!(mp.precheck_with_id(&ninth, &id9, &chain, &verdict), Ok(()));
        assert_eq!(mp.try_admit_proof_checked_with_id(ninth, id9, &chain, &verdict), Ok(id9));
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
    }

    /// A settle gives its links back by every way out of the pool: its slot applied in a
    /// block, its identical copy refused in a block, dropped by its slot as the proposer drops
    /// a tx no block can carry, and leaving with the run behind a refused tx of its sender.
    /// After each the counter equals the sum over what is still pending, at an empty pool it
    /// is 0, and the emptied pool takes eight whole budgets again.
    /// Caught mutant: subtract nothing in `unindex` (the counter stays up and the refill stops
    /// after four settles), or skip `unindex` on one way out.
    #[test]
    fn a_settle_that_leaves_the_pool_gives_its_links_back() {
        let one = MAX_SETTLE_LINKS_PER_BLOCK;
        let (chain, id) = chain_for_whole_budget_settles(12);
        let mut mp = Mempool::new(64);
        let (s3, s4, s5) = (settle(3, 0, id, BUDGET), settle(4, 0, id, BUDGET), settle(5, 0, id, BUDGET));
        // account 6: a transfer, and a settle behind it
        let (ahead, s6) = (transfer(6, 0), settle(6, 1, id, BUDGET));
        for tx in [&s3, &s4, &s5, &ahead, &s6] {
            mp.try_admit(tx.clone(), &chain).expect("admits");
        }
        assert_eq!(mp.settle_links_pending, 4 * one);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // applied in a block: the slot is pruned
        assert_eq!(mp.remove_included(&[(acct(3), 0)]), 1);
        assert_eq!(mp.settle_links_pending, 3 * one);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // refused in a block: the identical pending copy is pruned
        assert_eq!(mp.remove_refused(&[((acct(4), 0), txid(&s4))]), 1);
        assert_eq!(mp.settle_links_pending, 2 * one);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // dropped by its slot, as the proposer drops a pending tx no block can carry
        assert_eq!(mp.remove_included(&[(acct(5), 0)]), 1);
        assert_eq!(mp.settle_links_pending, one);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // a block refused account 6's transfer: the commit prunes it, and the settle behind
        // it leaves with the run
        assert_eq!(mp.remove_refused(&[((acct(6), 0), txid(&ahead))]), 1);
        assert_eq!(mp.settle_links_pending, one);
        let refused = RefusedTx { sender: acct(6), nonce: 0, id: txid(&ahead), pool_proof: false };
        assert_eq!(mp.note_block(chain.height + 1, &chain, &[refused], &[]), 1);
        // an empty pool: no pending links
        assert_eq!((mp.len(), mp.bytes, mp.settle_links_pending), (0, 0, 0));
        // and nothing was lost on the way out: eight whole budgets fit again, a ninth does not
        for sender in 3..=10u8 {
            mp.try_admit(settle(sender, 0, id, BUDGET), &chain).expect("the emptied pool takes eight again");
        }
        assert_eq!(mp.try_admit(settle(11, 0, id, BUDGET), &chain), Err(the_budget_is_full()));
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
    }

    /// With the budget full, a transfer is admitted through the admitting entry points and is
    /// in the next batch this node builds, beside the one pending settle that fills the
    /// block's link budget; the other seven settles wait. The pool's count is far below its
    /// cap.
    /// Caught mutant: ask `settle_room` for every tx with the cost of a whole budget, or refuse
    /// every admission while the budget is full (the transfers are refused).
    #[test]
    fn held_settles_do_not_keep_a_transfer_out() {
        let (chain, id) = chain_for_whole_budget_settles(12);
        let mut mp = pool_with_a_full_budget(&chain, id);
        assert_eq!(mp.try_admit(settle(11, 0, id, BUDGET), &chain), Err(the_budget_is_full()));
        let (t11, t12) = (transfer(11, 0), transfer(12, 0));
        mp.try_admit(t11, &chain).expect("a transfer is admitted with the settle budget full");
        let (id12, verdict) = (txid(&t12), Mempool::envelope_verdict(&t12));
        assert_eq!(mp.precheck_with_id(&t12, &id12, &chain, &verdict), Ok(()));
        mp.try_admit_verified_with_id(t12, id12, &chain, &verdict).expect("through the form that takes a txid too");
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS, "a transfer adds no link");
        // the next batch: the first settle fills the block's link budget, the transfers ride
        let pick = select_batch_txs_sized(&chain, mp.selectable(chain.height), 1024, 0, 0);
        let picked: Vec<(AccountId, u64)> = pick.picked.iter().map(|t| (t.sender, t.nonce)).collect();
        assert_eq!(picked, vec![(acct(3), 0), (acct(11), 0), (acct(12), 0)]);
        assert_eq!(pick.held, 7);
        // ten pending txs in a pool that holds 8,192
        assert_eq!(mp.len(), 10);
        assert!(mp.len() * 100 < DEFAULT_CAP);
    }

    /// A settle that costs no link — to a step the chain has passed, or past the channel's
    /// end: apply refuses each before it hashes a link — is admitted with the budget full,
    /// through every admitting entry point, adds nothing to the counter and takes nothing
    /// from it when it leaves.
    /// Caught mutant: refuse every `ChannelSettle` while the budget is full, or index a settle
    /// with its step instead of its cost (the counter passes the budget and the sums differ).
    #[test]
    fn a_zero_cost_settle_is_not_counted() {
        let (chain, id) = chain_for_whole_budget_settles(12);
        let mut mp = pool_with_a_full_budget(&chain, id);
        let passed = settle(11, 0, id, BUDGET - CAP);
        let past_the_end = settle(12, 0, id, BUDGET + 1);
        assert_eq!((settle_cost(&chain, &id, BUDGET - CAP), settle_cost(&chain, &id, BUDGET + 1)), (0, 0));
        mp.try_admit(passed, &chain).expect("a settle that costs no link is admitted with the budget full");
        let (id12, verdict) = (txid(&past_the_end), Mempool::envelope_verdict(&past_the_end));
        assert_eq!(mp.precheck_with_id(&past_the_end, &id12, &chain, &verdict), Ok(()));
        mp.try_admit_verified_with_id(past_the_end, id12, &chain, &verdict).expect("through the form that takes a txid too");
        assert_eq!(mp.len(), 10);
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        // they leave: the counter stays where the eight settles put it
        assert_eq!(mp.remove_included(&[(acct(11), 0), (acct(12), 0)]), 2);
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
    }

    /// The counter never counts less than the pending settles cost. A pending settle is kept
    /// with the cost the door computed when it entered; when the chain's settled step passes
    /// it, it costs nothing any more, the counter still holds its links, and they come back
    /// when it leaves the pool.
    /// Caught mutant: give back, when a tx leaves, anything but the links it was indexed with.
    #[test]
    fn the_counter_never_counts_less_than_the_pending_settles_cost() {
        let (mut chain, id) = chain_for_whole_budget_settles(4);
        let mut mp = Mempool::new(16);
        let step = BUDGET - CAP + 5;
        mp.try_admit(settle(3, 0, id, step), &chain).expect("admits");
        mp.try_admit(transfer(4, 0), &chain).expect("admits");
        assert_eq!(mp.settle_links_pending, u64::from(step));
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        // another settle of the channel landed: the chain's settled step passed the pending one
        chain.channels.get_mut(&id).expect("the channel").state.highest_step_settled = u64::from(step) + 1;
        assert_eq!(cost_of_the_pool(&mp, &chain), 0);
        assert_eq!(mp.settle_links_pending, u64::from(step), "the stored cost stands until the tx leaves");
        assert!(mp.settle_links_pending >= cost_of_the_pool(&mp, &chain));
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.remove_included(&[(acct(3), 0)]), 1);
        assert_eq!(mp.settle_links_pending, 0);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
    }

    /// The numbers of a start: a list with one changed signature byte, one duplicate and one
    /// nonce the chain has passed restores the two good txs and counts one refusal. The
    /// duplicate and the passed nonce are counted nowhere. When both sources hold the list,
    /// the refused tx is still counted once.
    /// Caught mutant: count every refusal (the duplicate and the passed nonce are counted),
    /// count only the caps' refusals (the changed signature is not counted), or count a refused
    /// tx at each place the list holds it (the second number is 2).
    #[test]
    fn the_start_counts_a_rule_refusal_once_and_neither_a_duplicate_nor_a_passed_nonce() {
        // block 1 took account 2's nonce 0
        let mut chain = mini_chain(4);
        let passed = transfer(2, 0);
        let receipts = chain.apply_block(1, 0, std::slice::from_ref(&passed)).expect("block 1 applies");
        assert!(receipts[0].result.is_ok(), "{:?}", receipts[0].result);
        let good = transfer(1, 0);
        let next = transfer(2, 1);
        let mut changed_signature = transfer(3, 0);
        changed_signature.sig[0] ^= 1;
        let list = vec![good.clone(), good.clone(), changed_signature.clone(), passed.clone(), next];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list.clone(), &chain), (2, 1));
        assert_eq!(slots(&mp), vec![(acct(1), 0), (acct(2), 1)]);
        assert!(!mp.ids.contains(&txid(&changed_signature)) && !mp.keys.contains_key(&(acct(3), 0)));
        // the three reasons, as the door gives them
        assert_eq!(Mempool::new(16).try_admit(changed_signature, &chain), Err(AdmitError::BadSignature));
        assert_eq!(mp.try_admit(good, &chain), Err(AdmitError::DuplicateTx));
        assert_eq!(
            Mempool::new(16).try_admit(passed, &chain),
            Err(AdmitError::StaleNonce { expected: 1, got: 0 })
        );
        // a second tx at a nonce that is taken, one the door admits with the place free: it
        // takes the place, the pool gains nothing, and the tx that held the place is counted
        let other_at_the_slot = sign_at(1, 0, transfer_payload(2));
        assert_eq!(mp.restore_admitted(vec![other_at_the_slot.clone()], &chain), (0, 1));
        assert_eq!(slots(&mp), vec![(acct(1), 0), (acct(2), 1)]);
        assert!(mp.ids.contains(&txid(&other_at_the_slot)) && !mp.ids.contains(&txid(&list[0])));
        // both sources hold the list: the same pool, and the refused tx counted once
        let mut both = Mempool::new(16);
        assert_eq!(both.restore_admitted(list.iter().cloned().chain(list.iter().cloned()), &chain), (2, 1));
        assert_eq!(slots(&both), vec![(acct(1), 0), (acct(2), 1)]);
        assert_eq!((both.bytes, both.settle_links_pending), sums(&both));
    }

    /// What the door refuses is not in the pool after a start, and each such tx is counted: a
    /// tx signed with a key that is not its account's, a settle above one block's link budget,
    /// the tx behind it (its predecessor is not pending), a tx of an account the chain does
    /// not know, and a tx past the pool's count cap. The txs the door admits are restored, a
    /// settle among them with its cost.
    /// Caught mutant: put the list into the pool without the door (all of it is pending), or
    /// count only the caps' refusals (the first number pair is `(2, 0)`).
    #[test]
    fn the_start_leaves_out_and_counts_what_the_door_refuses() {
        // a channel opened at the largest step count, settled up to one link past a budget
        // less a cap: a settle one cap further is inside the delta cap and above the budget
        let (chain, id) = chain_with_channel(6, u32::MAX, BUDGET - CAP + 1);
        let not_its_key = sign_as(3, 4, 0, transfer_payload(1));
        let too_costly = settle(2, 0, id, BUDGET + 1);
        let behind = transfer(2, 1);
        let unknown_sender = transfer(77, 0);
        let good = transfer(5, 0);
        let kept = settle(6, 0, id, BUDGET - CAP + 2);
        let list = vec![
            not_its_key.clone(),
            too_costly.clone(),
            behind.clone(),
            unknown_sender,
            good.clone(),
            kept.clone(),
        ];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list, &chain), (2, 4));
        assert_eq!(slots(&mp), vec![(acct(5), 0), (acct(6), 0)]);
        // the counters are the sums over the restored pool
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.bytes, tx_encoded_len(&good) + tx_encoded_len(&kept));
        assert_eq!(mp.settle_links_pending, u64::from(BUDGET - CAP + 2));
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        // the reasons, as the door gives them
        assert_eq!(Mempool::new(16).try_admit(not_its_key, &chain), Err(AdmitError::AuthMismatch));
        assert_eq!(
            Mempool::new(16).try_admit(too_costly, &chain),
            Err(AdmitError::SettleTooCostly { links: MAX_SETTLE_LINKS_PER_BLOCK + 1 })
        );
        assert_eq!(Mempool::new(16).try_admit(behind, &chain), Err(AdmitError::NonceGap { got: 1, missing: 0 }));
        // a pool that is full by count: the tx past the cap is left out and counted
        let mut small = Mempool::new(1);
        assert_eq!(small.restore_admitted(vec![good, kept], &chain), (1, 1));
        assert_eq!(slots(&small), vec![(acct(5), 0)]);
    }

    /// A sender's three pending txs — a transfer, a settle, a transfer — that the snapshot's
    /// list and the mempool log both hold come back once each, in nonce order, beside one the
    /// log alone holds; the byte counters and the link counter equal the sums. The list comes
    /// first: a log that lacks a predecessor is judged with the list's txs already pending.
    /// Handed the other way round, the log's txs have no predecessor when they are judged;
    /// those the list brings afterwards are in the pool and not counted, and the one it does
    /// not bring is left out and counted.
    /// Caught mutant: count a duplicate between the sources as a refusal (the second number is
    /// 3), or keep a second copy (seven pending txs and counters twice the sums).
    #[test]
    fn the_snapshots_list_and_the_wal_restore_one_copy_in_nonce_order() {
        let (chain, id) = chain_for_whole_budget_settles(4);
        let three = vec![transfer(3, 0), settle(3, 1, id, BUDGET), transfer(3, 2)];
        let later = transfer(3, 3);
        let snapshot_list = three.clone();
        let log: Vec<SignedTx> = three.iter().cloned().chain([later.clone()]).collect();
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(snapshot_list.iter().cloned().chain(log.iter().cloned()), &chain), (4, 0));
        assert_eq!(slots(&mp), vec![(acct(3), 0), (acct(3), 1), (acct(3), 2), (acct(3), 3)]);
        let ids: Vec<[u8; 32]> = log.iter().map(txid).collect();
        assert_eq!(mp.pending_ids().copied().collect::<Vec<_>>(), ids);
        // the counters equal the sums
        let bytes: usize = log.iter().map(tx_encoded_len).sum();
        assert_eq!((mp.bytes, mp.settle_links_pending), (bytes, MAX_SETTLE_LINKS_PER_BLOCK));
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(mp.sender_bytes.get(&acct(3)).copied(), Some(bytes));
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        // a log that starts behind the list: the list's txs are pending when it is judged
        let short_log = vec![three[1].clone(), three[2].clone(), later];
        let mut list_first = Mempool::new(16);
        assert_eq!(
            list_first.restore_admitted(snapshot_list.iter().cloned().chain(short_log.iter().cloned()), &chain),
            (4, 0)
        );
        assert_eq!(slots(&list_first), slots(&mp));
        // the other way round: the log's last tx has no predecessor when it is judged and
        // nothing brings it later
        let mut log_first = Mempool::new(16);
        assert_eq!(log_first.restore_admitted(short_log.into_iter().chain(snapshot_list), &chain), (3, 1));
        assert_eq!(slots(&log_first), vec![(acct(3), 0), (acct(3), 1), (acct(3), 2)]);
        assert_eq!((log_first.bytes, log_first.settle_links_pending), sums(&log_first));
    }

    /// A sender whose second pool tx with an unverified proof the quota keeps out: that tx and
    /// the sender's tx behind it are not restored and both are counted; the sender's txs
    /// before it and another sender's are restored.
    #[test]
    fn at_a_start_the_txs_behind_one_the_proof_quota_keeps_out_are_left_out_and_counted() {
        let chain = mini_chain(2);
        let list = vec![
            sign_at(1, 0, proven_mint_payload(vec![])),
            transfer(1, 1),
            sign_at(1, 2, proven_mint_payload(vec![])),
            transfer(1, 3),
            transfer(2, 0),
        ];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list.clone(), &chain), (3, 2));
        assert_eq!(slots(&mp), vec![(acct(1), 0), (acct(1), 1), (acct(2), 0)]);
        assert_eq!(mp.unchecked_proof_senders.len(), 1);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // the reasons, as the door gives them on that pool: the quota, then the gap it leaves
        assert_eq!(mp.try_admit(list[2].clone(), &chain), Err(AdmitError::UncheckedProofPending));
        assert_eq!(mp.try_admit(list[3].clone(), &chain), Err(AdmitError::NonceGap { got: 3, missing: 2 }));
    }

    /// The counter after a restore is the sum over the restored pool, and the budget holds at
    /// a start as at the door: of nine settles of one block's budget each, eight are restored
    /// and the ninth is left out and counted; a settle that costs no link and a transfer are
    /// restored beside them.
    /// Caught mutant: restore without the settle gate's room check (nine settles pending and a
    /// counter above the budget), or index a restored settle with no cost (a counter of 0).
    #[test]
    fn the_counter_after_a_restore_is_the_sum_over_the_restored_pool() {
        let (chain, id) = chain_for_whole_budget_settles(13);
        let mut list: Vec<SignedTx> = (3..=11u8).map(|sender| settle(sender, 0, id, BUDGET)).collect();
        list.push(settle(12, 0, id, BUDGET - CAP));
        list.push(transfer(13, 0));
        let mut mp = Mempool::new(64);
        assert_eq!(mp.restore_admitted(list, &chain), (10, 1));
        assert!(!mp.keys.contains_key(&(acct(11), 0)), "the ninth settle is left out");
        assert_eq!(mp.settle_links_pending, MAX_PENDING_SETTLE_LINKS);
        assert_eq!(mp.settle_links_pending, cost_of_the_pool(&mp, &chain));
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // the door goes on from the restored counter
        assert_eq!(mp.try_admit(settle(11, 0, id, BUDGET), &chain), Err(the_budget_is_full()));
    }

    /// Where the list of a start holds two txs at one (sender, nonce), the later one takes the
    /// place when the door admits it with that place free: the list is in the order the door
    /// admitted, so the later one entered the pool after the earlier one had left it. The
    /// earlier one is out with its txid, its bytes and its links, and it is counted. The later
    /// one stands where the earlier one stood, ahead of the sender's next nonce; the tx behind
    /// it and another sender's tx stay.
    /// Caught mutant: leave the later tx out (the settle is pending and nothing is counted),
    /// put it at the end of the queue (the sender's nonce 1 stands before its nonce 0), or
    /// count nothing for the tx that left.
    #[test]
    fn at_a_start_the_later_tx_at_a_taken_nonce_takes_the_place_and_the_earlier_one_is_counted() {
        let (chain, id) = chain_for_whole_budget_settles(4);
        // account 3: a settle at nonce 0 and a transfer behind it; later in the list a
        // transfer at nonce 0 again, and one more tx behind
        let earlier = settle(3, 0, id, BUDGET);
        let behind = transfer(3, 1);
        let other = transfer(4, 0);
        let later = transfer(3, 0);
        let last = transfer(3, 2);
        let list = vec![earlier.clone(), behind.clone(), other.clone(), later.clone(), last.clone()];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list, &chain), (4, 1));
        assert_eq!(slots(&mp), vec![(acct(3), 0), (acct(3), 1), (acct(4), 0), (acct(3), 2)]);
        assert_eq!(
            mp.pending_ids().copied().collect::<Vec<_>>(),
            vec![txid(&later), txid(&behind), txid(&other), txid(&last)]
        );
        // nothing of the earlier tx is left
        assert!(!mp.ids.contains(&txid(&earlier)));
        assert_eq!((mp.ids.len(), mp.keys.len()), (4, 4));
        assert_eq!(mp.settle_links_pending, 0, "the settle's links came back");
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        let of_account_3 = tx_encoded_len(&later) + tx_encoded_len(&behind) + tx_encoded_len(&last);
        assert_eq!(mp.sender_bytes.get(&acct(3)).copied(), Some(of_account_3));
        // the proposer is offered the sender's txs in nonce order
        let offered: Vec<(AccountId, u64)> = mp.selectable(chain.height).map(|t| (t.sender, t.nonce)).collect();
        assert_eq!(offered, slots(&mp));
        // the door on that pool: the place is the later tx's
        assert_eq!(mp.try_admit(earlier, &chain), Err(AdmitError::DuplicateSlot { pending_nonce: 0 }));
        assert_eq!(mp.try_admit(later, &chain), Err(AdmitError::DuplicateTx));
    }

    /// A later tx of the list at a taken nonce that the door refuses with the place free
    /// leaves the earlier one as it stood — its txid, its bytes, its links, its place in the
    /// queue — and is counted as any tx the door refuses, once however often the list holds
    /// it.
    /// Caught mutant: let any later tx take the place (the changed signature is pending), put
    /// the earlier tx back at the end of the queue or without its links, or count nothing for
    /// the refused one.
    #[test]
    fn at_a_start_a_later_tx_at_a_taken_nonce_that_the_door_refuses_leaves_the_earlier_one_as_it_stood() {
        let (chain, id) = chain_for_whole_budget_settles(4);
        let earlier = settle(3, 0, id, BUDGET);
        let behind = transfer(3, 1);
        let other = transfer(4, 0);
        // at account 3's nonce 0 again: a changed signature byte, and a transfer the balance
        // does not cover
        let mut changed_signature = transfer(3, 0);
        changed_signature.sig[0] ^= 1;
        let uncovered = sign_at(3, 0, transfer_payload(5_000));
        let list = vec![
            earlier.clone(),
            behind.clone(),
            other.clone(),
            changed_signature.clone(),
            uncovered.clone(),
            changed_signature.clone(),
        ];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list, &chain), (3, 2));
        assert_eq!(
            mp.pending_ids().copied().collect::<Vec<_>>(),
            vec![txid(&earlier), txid(&behind), txid(&other)]
        );
        assert_eq!(slots(&mp), vec![(acct(3), 0), (acct(3), 1), (acct(4), 0)]);
        assert_eq!((mp.ids.len(), mp.keys.len()), (3, 3));
        assert_eq!(mp.keys.get(&(acct(3), 0)), Some(&earlier.next_auth));
        assert_eq!(mp.settle_links_pending, MAX_SETTLE_LINKS_PER_BLOCK, "the settle holds its links");
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!(
            mp.sender_bytes.get(&acct(3)).copied(),
            Some(tx_encoded_len(&earlier) + tx_encoded_len(&behind))
        );
        // the reasons, as the door gives them with the place free
        assert_eq!(Mempool::new(16).try_admit(changed_signature, &chain), Err(AdmitError::BadSignature));
        assert!(matches!(
            Mempool::new(16).try_admit(uncovered, &chain),
            Err(AdmitError::InsufficientBalance { .. })
        ));
    }

    /// Whichever of the two sources holds which of two txs at one nonce, the tx that stands
    /// last in the list is the one pending after the start, the other is counted once, and a
    /// tx that left its place and came back later in the list is not counted. The same holds
    /// at a nonce behind another pending tx of the sender.
    /// Caught mutant: keep a tx counted after it came back (the second number is 2), or look
    /// for the taken place by the sender alone (the tx at the sender's first nonce is taken
    /// out instead, and nothing is replaced).
    #[test]
    fn at_a_start_the_tx_that_stands_last_in_the_list_at_a_nonce_is_the_one_pending() {
        let chain = mini_chain(2);
        let (earlier, later) = (sign_at(1, 0, transfer_payload(2)), transfer(1, 0));
        let behind = transfer(1, 1);
        let pending = |mp: &Mempool| mp.pending_ids().copied().collect::<Vec<_>>();
        let want = vec![txid(&later), txid(&behind)];
        // the snapshot's list holds the earlier one, the log both
        let mut mp = Mempool::new(16);
        let list = vec![earlier.clone(), behind.clone(), earlier.clone(), later.clone()];
        assert_eq!(mp.restore_admitted(list, &chain), (2, 1));
        assert_eq!(pending(&mp), want);
        // the snapshot's list holds the later one, the log both, as the door admitted them
        let mut mp = Mempool::new(16);
        let list = vec![later.clone(), behind.clone(), earlier.clone(), later.clone(), behind.clone()];
        assert_eq!(mp.restore_admitted(list, &chain), (2, 1));
        assert_eq!(pending(&mp), want);
        // both sources hold both
        let mut mp = Mempool::new(16);
        let both = vec![earlier.clone(), later.clone(), behind.clone()];
        assert_eq!(mp.restore_admitted(both.iter().cloned().chain(both.iter().cloned()), &chain), (2, 1));
        assert_eq!(pending(&mp), want);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        assert_eq!((mp.ids.len(), mp.keys.len()), (2, 2));
        // at a nonce behind another: account 2's nonce 1, twice
        let first = transfer(2, 0);
        let (earlier_behind, later_behind) = (sign_at(2, 1, transfer_payload(2)), transfer(2, 1));
        let mut mp = Mempool::new(16);
        let list = vec![first.clone(), earlier_behind, later_behind.clone()];
        assert_eq!(mp.restore_admitted(list, &chain), (2, 1));
        assert_eq!(pending(&mp), vec![txid(&first), txid(&later_behind)]);
    }

    /// The place is judged free of everything the earlier tx held: its place in the quota of
    /// pool txs with an unverified proof (one per sender) and its pending nullifier. A later
    /// pool tx of the same sender at the same nonce, and a later spend of the same note at the
    /// same nonce, take the place.
    #[test]
    fn at_a_start_the_place_is_judged_free_of_what_the_earlier_tx_held() {
        let chain = mini_chain(2);
        let a = anchor(&chain);
        // account 1, nonce 0: two shields that carry a proof
        let earlier = sign_at(1, 0, proven_mint_payload(vec![]));
        let later = sign_at(1, 0, proven_mint_payload(vec![0x5c; 8]));
        // account 2, nonce 0: two spends of one note
        let spend_earlier = spend(2, 0, 0x11, a);
        let spend_later = sign_at(2, 0, sealed_spend_payload(a, 0x11, vec![0x5c; 8], vec![]));
        let list = vec![earlier.clone(), spend_earlier.clone(), later.clone(), spend_later.clone()];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list, &chain), (2, 2));
        assert_eq!(mp.pending_ids().copied().collect::<Vec<_>>(), vec![txid(&later), txid(&spend_later)]);
        assert_eq!((mp.unchecked_proof_bytes, mp.unchecked_proof_senders.len()), (tx_encoded_len(&later), 1));
        assert_eq!(mp.nullifiers.len(), 1);
        assert_eq!((mp.bytes, mp.settle_links_pending), sums(&mp));
        // the reasons the later ones would meet beside the earlier ones at another nonce
        let mut beside = Mempool::new(16);
        assert_eq!(beside.restore_admitted(vec![earlier, spend_earlier], &chain), (2, 0));
        assert_eq!(
            beside.try_admit(sign_at(1, 1, proven_mint_payload(vec![0x5c; 8])), &chain),
            Err(AdmitError::UncheckedProofPending)
        );
        assert_eq!(
            beside.try_admit(sign_at(2, 1, sealed_spend_payload(a, 0x11, vec![0x5c; 8], vec![])), &chain),
            Err(AdmitError::NullifierPending)
        );
    }

    /// The start applies the pool's checks. A pool tx that carries no proof is not refused by
    /// them (that refusal is the RPC door's), so one that the list holds comes back, and the
    /// quota of pool txs with an unverified proof does not hold it.
    #[test]
    fn at_a_start_a_pool_tx_without_a_proof_comes_back_and_no_quota_holds_it() {
        let chain = mini_chain(2);
        let a = anchor(&chain);
        let list = vec![spend(1, 0, 0x11, a), spend(1, 1, 0x12, a)];
        let mut mp = Mempool::new(16);
        assert_eq!(mp.restore_admitted(list, &chain), (2, 0));
        assert_eq!(slots(&mp), vec![(acct(1), 0), (acct(1), 1)]);
        assert_eq!((mp.unchecked_proof_bytes, mp.unchecked_proof_senders.len()), (0, 0));
    }
}

/// What the pool does with the pending transactions this node's proposer left out of a block
/// it built (`Mempool::note_left_out`, after `Mempool::remove_refused`): what a refusal that
/// a committed block carried gets, with nothing for the sender; and the txids the pool hands
/// the proposer for its selection (`Mempool::ids_of`). The proposer's side is tested in
/// state.rs (`proposer_dry_run_tests`).
///
/// Run: `cargo test --release --offline --locked -p hk-node left_out_of_a_block -- --nocapture`
#[cfg(test)]
mod left_out_of_a_block_tests {
    use super::test_fixtures::*;
    use super::*;
    use crate::state::commit_prune_sets;

    fn slots(mp: &Mempool) -> Vec<(AccountId, u64)> {
        mp.iter().map(|t| (t.sender, t.nonce)).collect()
    }

    /// A settle of a channel the chain does not know: the door admits it and apply refuses
    /// it after the envelope checks.
    fn unknown_settle(sender: u8, nonce: u64) -> SignedTx {
        sign_at(sender, nonce, Tx::ChannelSettle { id: H256([0xEE; 32]), word: H256([0xBB; 32]), step: 1 })
    }

    /// `tx` as the proposer lists a transaction it left out.
    fn left_out(tx: &SignedTx) -> RefusedTx {
        RefusedTx { sender: tx.sender, nonce: tx.nonce, id: txid(tx), pool_proof: carries_pool_proof(tx) }
    }

    /// A pool with `pending` admitted through the door against `chain`.
    fn pool_of(pending: &[SignedTx], chain: &hk_state::State) -> Mempool {
        let mut mp = Mempool::new(32);
        for tx in pending {
            mp.try_admit(tx.clone(), chain).expect("the door admits it");
        }
        mp
    }

    /// Two pools hold the same transactions: a settle apply refuses, two transfers of its
    /// sender behind it, and another sender's transfer. For one, a committed block carries
    /// the settle; for the other, a build leaves it out of the block at the same height.
    /// Afterwards both hold the same transactions, both remember the settle until the same
    /// height, and both answer it the same way at the door.
    /// Caught mutant: remember nothing in `note_left_out`; leave the sender's run pending;
    /// count the 16 blocks from another height than the block's.
    #[test]
    fn what_a_build_leaves_out_gets_what_a_refusal_in_a_committed_block_gets() {
        let chain = mini_chain(3);
        let head = unknown_settle(1, 0);
        let pending = vec![head.clone(), transfer(1, 1), transfer(1, 2), transfer(2, 0)];
        let block = vec![head.clone()];

        // a committed block carries the settle
        let mut committed = pool_of(&pending, &chain);
        let mut after_the_commit = mini_chain(3);
        let receipts = after_the_commit.apply_block(1, 0, &block).expect("the block applies");
        assert!(receipts[0].result.is_err(), "{:?}", receipts[0].result);
        let p = commit_prune_sets(&block, &receipts);
        assert_eq!(p.prune_mempool(&mut committed), (0, 1));
        assert_eq!(p.note_pool(&mut committed, &after_the_commit, 1), 2);

        // a build leaves the settle out of the block at height 1
        let mut built = pool_of(&pending, &chain);
        let mut copy = chain.scratch();
        let receipts = copy.apply_block(1, 0, &block).expect("the copy takes the block");
        assert!(receipts[0].result.is_err(), "{:?}", receipts[0].result);
        assert_eq!(built.remove_refused(&[((head.sender, head.nonce), txid(&head))]), 1);
        assert_eq!(built.note_left_out(1, &copy, &[left_out(&head)]), 2);

        assert_eq!(slots(&built), vec![(acct(2), 0)]);
        assert_eq!(slots(&built), slots(&committed));
        assert_eq!(built.refused_until(&txid(&head), 0), Some(1 + REFUSED_TXID_BLOCKS));
        assert_eq!(built.refused_until(&txid(&head), 0), committed.refused_until(&txid(&head), 0));
        let again: Result<[u8; 32], AdmitError> = Err(AdmitError::RefusedRecently { until: 17 });
        assert_eq!(built.try_admit(head.clone(), &chain), again);
        assert_eq!(committed.try_admit(head.clone(), &after_the_commit), again);
        // the indexes and the counters follow what left
        assert_eq!((built.keys.len(), built.ids.len(), built.sender_bytes.len()), (1, 1, 1));
        assert_eq!(built.settle_links_pending, 0);
        // the sender does not wait: another transaction of it is admitted at once
        built.try_admit(transfer(1, 0), &chain).expect("the sender does not wait");
    }

    /// The sender's later transactions leave when the left-out transaction stands at the
    /// sender's next nonce on the copy the dry run left, and the pool holds no other
    /// transaction at that place. A transaction left out behind a KEPT one of its sender
    /// stands next on that copy (the kept one took its nonce there), so the run behind it
    /// leaves at this build; judged on the chain the build started from, it would stay. A run
    /// behind another pending transaction at that place stays.
    /// Caught mutant: drop every later transaction of the sender whatever the copy says.
    #[test]
    fn the_run_behind_a_left_out_transaction_is_judged_on_the_copy_the_dry_run_left() {
        let chain = mini_chain(2);
        let kept = transfer(1, 0);
        let refused = unknown_settle(1, 1);
        let pending = vec![kept.clone(), refused.clone(), transfer(1, 2), transfer(1, 3), transfer(2, 0)];
        // the copy as the block being built leaves it: the kept transfer took nonce 0
        let mut copy = chain.scratch();
        let receipts = copy.apply_block(1, 0, &[kept.clone(), refused.clone()]).expect("the copy takes the block");
        assert!(receipts[0].result.is_ok() && receipts[1].result.is_err(), "{receipts:?}");
        assert_eq!((chain.accounts[&acct(1)].nonce, copy.accounts[&acct(1)].nonce), (0, 1));
        let identical = [((acct(1), 1), txid(&refused))];

        let mut on_the_copy = pool_of(&pending, &chain);
        assert_eq!(on_the_copy.remove_refused(&identical), 1);
        assert_eq!(on_the_copy.note_left_out(1, &copy, &[left_out(&refused)]), 2);
        assert_eq!(slots(&on_the_copy), vec![(acct(1), 0), (acct(2), 0)], "the kept transaction stays pending");

        // on the chain the build started from, the refused transaction is not the next one
        let mut on_the_parent = pool_of(&pending, &chain);
        assert_eq!(on_the_parent.remove_refused(&identical), 1);
        assert_eq!(on_the_parent.note_left_out(1, &chain, &[left_out(&refused)]), 0);
        assert_eq!(slots(&on_the_parent), vec![(acct(1), 0), (acct(1), 2), (acct(1), 3), (acct(2), 0)]);

        // a pool that holds ANOTHER transaction at the refused place: its run follows that one
        let other_at_the_place = vec![kept.clone(), transfer(1, 1), transfer(1, 2)];
        let mut second = pool_of(&other_at_the_place, &chain);
        assert_eq!(second.remove_refused(&identical), 0, "only the identical transaction leaves");
        assert_eq!(second.note_left_out(1, &copy, &[left_out(&refused)]), 0);
        assert_eq!(slots(&second), vec![(acct(1), 0), (acct(1), 1), (acct(1), 2)]);
        assert_eq!(second.refused_until(&txid(&refused), 0), Some(17), "the txid is remembered all the same");
    }

    /// Nothing follows for the sender of a transaction a build left out: no proof wait starts
    /// and its txid does not enter the memory of judged proofs, also on a node without a
    /// verifier and for a transaction that carries a pool proof.
    /// Caught mutant: call `note_block` for what a build left out.
    #[test]
    fn nothing_follows_for_the_sender_of_a_transaction_a_build_left_out() {
        let chain = mini_chain(2);
        let shield = left_out(&sign_at(1, 0, proven_mint_payload(vec![])));
        assert!(shield.pool_proof);
        let mut mp = Mempool::new(16);
        assert!(mp.proof_verifier().is_none(), "a node without a verifier");
        assert_eq!(mp.note_left_out(1, &chain, &[shield]), 0);
        assert_eq!(mp.refused_until(&shield.id, 1), Some(1 + REFUSED_TXID_BLOCKS));
        assert_eq!(mp.proof_wait_until(&acct(1), 1), None, "no proof wait starts");
        assert!(!mp.failed_proofs.holds(&shield.id), "and the txid is not among the judged proofs");
    }

    /// The pool hands the proposer the txids it stored at the door, in the order asked, with
    /// no hash for a pending transaction; a transaction it does not hold gets its txid
    /// computed.
    /// Caught mutant: answer in pool order; compute every txid again.
    #[test]
    fn the_pool_hands_out_the_stored_txids_in_the_order_asked() {
        let chain = mini_chain(3);
        let txs = vec![transfer(1, 0), transfer(1, 1), transfer(2, 0)];
        let mut mp = pool_of(&txs, &chain);
        let not_pending = transfer(3, 0);
        let asked = vec![txs[2].clone(), txs[0].clone(), not_pending.clone(), txs[1].clone()];
        assert_eq!(mp.ids_of(&asked), asked.iter().map(txid).collect::<Vec<_>>());
        assert_eq!(mp.ids_of(&[]), Vec::<[u8; 32]>::new());
        // the stored txid is what is handed out: a made-up one in its place comes back
        mp.q[0].id = [0xAB; 32];
        assert_eq!(mp.ids_of(&[txs[0].clone(), not_pending.clone()]), vec![[0xAB; 32], txid(&not_pending)]);
    }
}
