//! HkSigningProvider — HASH-BASED consensus signing (P1 gate 1, Stage 2).
//! Signs votes/proposals with LMS/HSS over SHAKE-256 (`hk-crypto::hashsig` via
//! `HkPriv`). This is the scheme the honesty-ledger promised: consensus votes are now
//! quantum-secure, not stock Ed25519. Network/transport identity stays Ed25519 in
//! libp2p (derived from the same seed) — that is peer auth, not ledger security.
//!
//! WHAT A RESERVE SIGNS. A seat whose main cursor cannot sign, and which is reserve-only
//! (`HkPriv::reserve_only`), signs votes and proposals from the reserve of its tree, under
//! three rules and in this order (`sign_once_from_reserve`):
//!
//! 1. THE LOOK: a read-only view of the sign record at the request's place
//!    (`SignRecord::place_view`). It takes no place, counts nothing and writes nothing.
//! 2. THE RULE (`reserve_rule`, a pure function). A place the record HOLDS is judged by
//!    rule 2 alone, whatever the marks say; rules 1 and 3 decide only places it does not
//!    hold.
//!    - Rule 1, a marked value: a proposal of, or a vote for, a value the node marked at
//!      this height (`crate::OwnMarks`: it carries this seat's own rotation certificate) is
//!      signed at once, with no wait and no budget, to the reserve's last leaf.
//!    - Rule 2, a repeat: the record holds the same message at that place. Only a place of
//!      the record's newest round is signed again, and each such signature is charged to
//!      the budget; when the budget has ended (it is spent, or the leaves that are left are
//!      the kept ones) only the newest round's lock is still signed
//!      again, at most `hk_crypto::hashsig::RESERVE_LOCK_REPEATS` times per tree, and a
//!      repeat that is no lock is refused by the rule itself, before the sign record is
//!      asked. A lock of
//!      an earlier round that this process has not rebuilt is handed to the record, which
//!      rebuilds it, and gets no signature and no leaf.
//!    - Rule 3, the standing chain: a vote or a proposal of the height the node is at, for a
//!      place the record does not hold, when the node has decided nothing for the stall
//!      time (`crate::StallClock`), under the reserve's budget
//!      (`hk_crypto::hashsig::RESERVE_BUDGET` leaves). Nothing waits: a request that comes
//!      before the stall time has passed is refused, and the engine asks again for a vote
//!      it still owes.
//!    Everything else is refused here. A refusal of the rule takes no place in the record
//!    and writes nothing.
//! 3. `SignRecord::admit`, as for every other signature: a request it refuses is not
//!    signed, and nothing is charged for it.
//! 4. The store of kept signatures: a request this process has signed from the reserve at
//!    this height is answered with that signature and no second leaf.
//! 5. The reserve file's durable write, with the next cursor and the charge
//!    (`HkPriv::sign_reserve`): the budget is charged here and nowhere else.
//! 6. The signature, and the read-back of its leaf number, which must be the leaf the
//!    reserve gave and lie below `hk_crypto::hashsig::RESERVE_LEAVES` before the signature
//!    leaves this provider.
//!
//! Proposal parts and vote extensions are never signed from a reserve (`sign` asks the main
//! cursor only). Until the node feeds the marks and the stall clock, rules 1 and 3 never
//! apply: a reserve-only seat then signs repeats of its newest round and nothing else.
//!
//! What this does not cover: the rules decide which requests a seat without ordinary leaves
//! still signs; they add no check of the reserve's cursor (the reserve file is the only
//! record of its leaves, and evidence reaches it only where a reserve signature comes back
//! verified); a seat whose reserve is gone or spent signs nothing until the other seats
//! commit its next rotation; and a budget that is spent gets further leaves only by the
//! one release of kept leaves.
//! `hk_crypto::hashsig`'s module text has the whole list.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;

use malachitebft_core_types::{
    NilOrVal, Round, SignedExtension, SignedMessage, SignedProposal, SignedProposalPart, SignedVote,
    VoteType,
};
use malachitebft_signing::{Error, SigningProvider, VerificationResult};

use hk_crypto::hashsig::{leaf_index, reserve_leaf_of, ReserveCharge};

use crate::context::{HkAddress, HkContext, HkProposal, HkProposalPart, HkValueId, HkVote};
use crate::hashsig_scheme::{
    self, AlarmCounts, Evidence, HkPriv, HkPub, HkSig, NoReserveLeaf, NoSignature, ReserveView, SecondSigner, TreeMark,
};
use crate::sign_record::{self, Known, PlaceView, SignRecord, Step};
use crate::{OwnMarks, StallClock};

/// Rate limiter for the exhaustion error log (a stuck round retries signing forever;
/// one screaming line per attempt would drown the journal).
static EXHAUSTED_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// Rate limiters for the other causes of a request without a signature, one per cause, so
/// that the line of one cause is not thinned out by the attempts of another.
static NO_TREE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static HELD_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static UNREGISTERED_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static NOT_WRITTEN_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static KEY_STATE_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// The rate limiter of the line for `cause`.
fn attempts_of(cause: &NoSignature) -> &'static AtomicU64 {
    match cause {
        NoSignature::UsedUp => &EXHAUSTED_ATTEMPTS,
        NoSignature::NoTree => &NO_TREE_ATTEMPTS,
        NoSignature::NotReadable { .. } => &HELD_ATTEMPTS,
        NoSignature::KeyNotRegistered { .. } => &UNREGISTERED_ATTEMPTS,
        NoSignature::StateNotWritten { .. } => &NOT_WRITTEN_ATTEMPTS,
        NoSignature::KeyState => &KEY_STATE_ATTEMPTS,
    }
}

/// The line for a request the live key gave no signature for. It names the cause: the tree
/// is used up; the key is held because its state file cannot be read, or because it is not
/// the key the chain registers for the seat; no tree is attached; the state file could not be
/// written (with the leaves that remain); the key state could not be opened.
///
/// The line of a used-up tree says what holds for a node that runs: its ordinary leaves sign
/// nothing, a seat whose tree has a usable reserve signs on from that reserve, the node
/// issues the certificate for its next key by itself (a file named `rotate.request` in its
/// home asks for it), and the offline `hk-node issue-rotation` is for a home whose node is
/// stopped. A state file that could not be written while no leaf remains is the record of a
/// used-up tree that is still to be written: its line says that, and what follows the write.
fn no_signature_line(cause: &NoSignature, remaining: u64) -> String {
    match cause {
        NoSignature::UsedUp => "consensus signing key EXHAUSTED: the ordinary leaves of this seat's key are used up \
                                and sign nothing; the node keeps running. A seat whose tree has a usable reserve \
                                signs on from that reserve, under the reserve's rules; any other seat signs again \
                                when a rotation to its next key commits. This node issues the certificate for its \
                                next key by itself, and a file named rotate.request in its home makes it issue \
                                within a minute. `hk-node issue-rotation <HOME>` is the offline command for a home \
                                whose node is stopped: it is refused while a node runs on the home"
            .to_string(),
        NoSignature::StateNotWritten { path, error } if remaining == 0 => format!(
            "not signing: the signer state file {} could not be written with the record of a used-up tree ({error}; \
             temp file {}); no ordinary leaf of this key remains. Free space or give the home to this node's user. \
             Once the file holds that record, a seat whose tree has a usable reserve signs on from that reserve, and \
             any other seat signs again when a rotation to its next key commits",
            path.display(),
            path.with_extension("tmp").display()
        ),
        NoSignature::StateNotWritten { .. } => format!("not signing: {cause}; {remaining} leaves remain"),
        _ => format!("not signing: {cause}"),
    }
}

/// Log the line for `cause` (`no_signature_line`): at the first attempt of that cause and at
/// every hundredth after it.
fn log_no_signature(cause: &NoSignature, remaining: u64) {
    let n = attempts_of(cause).fetch_add(1, Ordering::Relaxed);
    if n == 0 || n % 100 == 0 {
        tracing::error!(attempts = n + 1, "{}", no_signature_line(cause, remaining));
    }
}

/// v0.19.13: how many signatures of one height the provider keeps for reuse. A round takes
/// at most three (a proposal, a prevote, a precommit), so this covers the newest eighty-odd
/// rounds of a height; past the bound the oldest entry makes room.
const SIGNED_AT_HEIGHT_MAX: usize = 256;

/// v0.19.13: what a kept signature was made over.
#[derive(Clone, PartialEq, Eq, Hash)]
enum SignedItem {
    /// A vote, by its exact sign-bytes.
    Vote(Vec<u8>),
    /// A proposal, by every field its sign-bytes are built from, with the value's bytes named
    /// by their id and length. `sign_proposal` checks that the id is the hash of the bytes
    /// before it looks an item up, so two proposals that agree on these fields have the same
    /// sign-bytes. (The sign-bytes themselves carry the whole value and are not kept.)
    Proposal { round: i64, pol_round: i64, value_id: HkValueId, value_len: u64, proposer: HkAddress },
}

impl SignedItem {
    /// v0.19.14: the item's name in the sign record (`sign_record::item_digest`). A vote's
    /// sign-bytes carry its height, round, type, value and signer; a proposal is named by its
    /// height and the fields above.
    fn digest(&self, height: u64) -> [u8; 32] {
        match self {
            SignedItem::Vote(bytes) => sign_record::item_digest(1, &[bytes]),
            SignedItem::Proposal { round, pol_round, value_id, value_len, proposer } => sign_record::item_digest(
                0,
                &[
                    &height.to_le_bytes()[..],
                    &round.to_le_bytes()[..],
                    &pol_round.to_le_bytes()[..],
                    &value_id.as_bytes()[..],
                    &value_len.to_le_bytes()[..],
                    &proposer.as_bytes()[..],
                ],
            ),
        }
    }
}

/// v0.19.13: the signatures this provider made at the newest height it has signed for, by what
/// they were made over. A request to sign the same item at that height again is answered with
/// the kept signature, so no further one-time leaf is spent on it. A request for a later height
/// empties the store; a request for an earlier one is not answered from it (and, v0.19.14, is
/// not signed at all: the sign record refuses it first). At most `SIGNED_AT_HEIGHT_MAX` entries.
///
/// The store belongs to the TREE that made its signatures. What this provider reads of the
/// live tree is its mark (`HkPriv::tree_mark`): the swap count of the handle's tree, which
/// rises at every swap of the live tree, and the tree's position (the signatures it has
/// made). The provider notes the mark behind every signature it makes, read under the same
/// lock as that signature (`HkPriv::sign_marked`). A live tree whose mark is another one
/// when the next request comes empties the store before anything is answered from it
/// (`follow_key`): the tree was swapped (a rotation or an attach put another tree in the
/// handle), or something else signed with this one. So the store is emptied at every swap of
/// the live tree, and a signature kept from one tree is never answered for another, also
/// when both trees stand at the same position.
///
/// The store also belongs to ONE CURSOR of that tree (`Cursor`): the main position or the
/// reserve. A request that is about to be answered by the other cursor than the one that
/// made the kept signatures empties the store first (`follow_cursor`), so a signature the
/// reserve made is never answered for the main cursor, and a signature the main cursor made
/// is never answered for the reserve.
struct SignedAtHeight {
    height: u64,
    /// The live tree's mark right behind the last signature this provider made, or as it was
    /// found when the store last started to follow it; `None` before the first request.
    key_mark: Option<TreeMark>,
    /// The cursor whose signatures the store keeps; `None` before the first request.
    cursor: Option<Cursor>,
    sigs: HashMap<SignedItem, HkSig>,
    /// The kept items, oldest first.
    order: VecDeque<SignedItem>,
}

/// The two cursors of a tree a signature can come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cursor {
    /// The main position of the tree.
    Main,
    /// The cursor of the tree's reserve.
    Reserve,
}

impl SignedAtHeight {
    fn new() -> Self {
        Self { height: 0, key_mark: None, cursor: None, sigs: HashMap::new(), order: VecDeque::new() }
    }

    /// The request at hand is answered by `cursor`. When the kept signatures were made by
    /// the other cursor, the store is emptied and belongs to `cursor` from now on.
    fn follow_cursor(&mut self, cursor: Cursor) {
        if self.cursor != Some(cursor) {
            self.clear();
            self.cursor = Some(cursor);
        }
    }

    /// The live tree has the mark `live`. When that is not the mark this provider left it
    /// with (another swap count: another tree; another position: something else signed), the
    /// kept signatures may be another tree's: the store is emptied and follows the live tree
    /// from this mark.
    fn follow_key(&mut self, live: TreeMark) {
        if self.key_mark != Some(live) {
            self.clear();
            self.key_mark = Some(live);
        }
    }

    /// Drop every kept signature.
    fn clear(&mut self) {
        self.sigs.clear();
        self.order.clear();
    }

    /// Would the store answer `item` at `height` for a request that `cursor` of the tree
    /// with the mark `live` is about to answer? True exactly when `follow_key(live)`,
    /// `follow_cursor(cursor)` and `kept(height, item)`, in this order, would answer a
    /// signature. A read: nothing is emptied and nothing moves.
    fn holds(&self, live: TreeMark, cursor: Cursor, height: u64, item: &SignedItem) -> bool {
        self.key_mark == Some(live)
            && self.cursor == Some(cursor)
            && self.height == height
            && self.sigs.contains_key(item)
    }

    /// The signature kept for `item` at `height`. A later height than the store's empties the
    /// store and becomes its height; an earlier one is answered `None`.
    fn kept(&mut self, height: u64, item: &SignedItem) -> Option<HkSig> {
        if height > self.height {
            self.height = height;
            self.sigs.clear();
            self.order.clear();
        }
        if height < self.height {
            return None;
        }
        self.sigs.get(item).cloned()
    }

    /// Keep `sig` as the signature made over `item` at `height`, when that is the store's
    /// height and the item is not kept yet. At the bound the oldest entry is dropped first.
    fn keep(&mut self, height: u64, item: SignedItem, sig: HkSig) {
        if height != self.height || self.sigs.contains_key(&item) {
            return;
        }
        if self.order.len() >= SIGNED_AT_HEIGHT_MAX {
            if let Some(oldest) = self.order.pop_front() {
                self.sigs.remove(&oldest);
            }
        }
        self.order.push_back(item.clone());
        self.sigs.insert(item, sig);
    }
}

impl std::fmt::Debug for SignedAtHeight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedAtHeight")
            .field("height", &self.height)
            .field("kept", &self.sigs.len())
            .finish()
    }
}

/// What `reserve_rule` judges a request by: plain values, read before the rule is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveFacts {
    /// Where the request's place stands against the sign record (`SignRecord::place_view`).
    pub place: PlaceView,
    /// The request's name in the sign record.
    pub digest: [u8; 32],
    /// The request is a proposal of, or a vote for, a value that is marked at the request's
    /// height (`OwnMarks::is_marked`). A nil vote is never marked.
    pub marked: bool,
    /// The chain stands for this node as the request comes: it has decided nothing for the
    /// stall time (`StallClock::stands_at`). False while the clock is not started.
    pub standing: bool,
    /// The reserve leaves that are left.
    pub leaves_left: u64,
    /// How many more leaves can be charged to the reserve's budget
    /// (`hk_crypto::hashsig::ReserveRecord::budget_left`). 0 when the budget has ended: it
    /// is spent, or the leaves that are left are the kept ones, which can be the case
    /// before `hk_crypto::hashsig::RESERVE_BUDGET` leaves were charged.
    pub budget_left: u64,
    /// This process keeps the signature it made for this request from the reserve at this
    /// height (the store of kept signatures): asked again, the request is answered with
    /// that signature and takes no leaf.
    pub kept_here: bool,
}

/// What `reserve_rule` says of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveVerdict {
    /// The request goes on to the sign record, and when the record allows it, it is signed
    /// with a reserve leaf that is charged as named.
    Sign(ReserveCharge),
    /// The request is handed to the sign record, which rebuilds the lock it holds at that
    /// place, and it gets NO signature and NO leaf: a lock of an earlier round than the
    /// record's newest, read from the record's file and not signed again by this process.
    RebuildOnly,
    /// The request is refused here: it takes no place in the sign record and nothing is
    /// written.
    Refuse(ReserveRefused),
}

/// Why `reserve_rule` refuses a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveRefused {
    /// The height is below the sign record's.
    BelowHeight,
    /// The record holds another message at the place.
    AnotherMessage,
    /// The record holds this message at a place of an earlier round than its newest, and it
    /// is no lock that is still to be rebuilt.
    EarlierRound,
    /// The place is free and lies below a place the record holds.
    BelowLastPlace,
    /// Every leaf of the reserve is spent.
    ReserveSpent,
    /// The place is free, the value is not marked, and the chain does not stand for this
    /// node (it decided within the stall time, or its stall clock is not started).
    ChainMoves,
    /// The place is free, the value is not marked, the chain stands, and the budget has
    /// ended: no further leaf can be charged to it (`ReserveFacts::budget_left` is 0). The
    /// budget is spent, or the leaves that are left are the kept ones.
    BudgetSpent,
    /// The record holds this message at a place of its newest round, the place is no lock,
    /// the budget has ended (`ReserveFacts::budget_left` is 0) and this process keeps no
    /// signature it made for the request: a repeat that is no lock has to be charged to the
    /// budget. The sign record is not asked.
    RepeatPastBudget,
}

/// How many reasons a refusal of the rule can have (`ReserveRefused::reason`).
const RESERVE_REASONS: usize = 8;

impl ReserveRefused {
    /// One index below `RESERVE_REASONS` for each reason.
    fn reason(self) -> usize {
        match self {
            ReserveRefused::BelowHeight => 0,
            ReserveRefused::AnotherMessage => 1,
            ReserveRefused::EarlierRound => 2,
            ReserveRefused::BelowLastPlace => 3,
            ReserveRefused::ReserveSpent => 4,
            ReserveRefused::ChainMoves => 5,
            ReserveRefused::BudgetSpent => 6,
            ReserveRefused::RepeatPastBudget => 7,
        }
    }
}

impl std::fmt::Display for ReserveRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ReserveRefused::BelowHeight => "the height is below the lowest height this seat still signs for",
            ReserveRefused::AnotherMessage => "this seat has signed another message in this round and step",
            ReserveRefused::EarlierRound => {
                "this seat signed this message in an earlier round than the newest one it signed in; from the \
                 reserve only a message of that newest round is signed again"
            }
            ReserveRefused::BelowLastPlace => "this seat has signed in a later round or step of this height",
            ReserveRefused::ReserveSpent => "every leaf of the reserve is spent",
            ReserveRefused::ChainMoves => {
                "the value does not carry this seat's own rotation certificate, and this node has decided a block \
                 within the stall time (or its stall clock is not started)"
            }
            ReserveRefused::BudgetSpent => {
                "the value does not carry this seat's own rotation certificate, and the reserve's budget for a \
                 standing chain has ended (it is spent, or the leaves that are left are the kept ones)"
            }
            ReserveRefused::RepeatPastBudget => {
                "this seat signed this message in this round before and it is no lock, and the reserve's budget \
                 has ended (it is spent, or the leaves that are left are the kept ones); after the budget only a \
                 lock is signed again"
            }
        })
    }
}

/// THE RULES of a reserve-only seat, as one pure function of plain values (`ReserveFacts`).
///
/// A place the sign record HOLDS is judged by rule 2 alone, whatever the marks and the
/// stall clock say:
/// - another message at the place: refused;
/// - the same message, in the record's newest round: signed again, as a repeat (the charge
///   names whether the place is a lock; the reserve's record charges a repeat to the budget
///   while budget is left, and after that takes only a lock, a bounded number of times).
///   A repeat that is NO lock is refused here once the budget has ended
///   (`ReserveFacts::budget_left` is 0), unless this process still keeps the signature it
///   made for it (`ReserveFacts::kept_here`: that request takes no leaf): the reserve's
///   record would give it no leaf, so the sign record is not asked for it and counts no
///   allowed request;
/// - the same message in an earlier round: a lock that this process has not rebuilt is
///   handed to the record and gets no signature (`ReserveVerdict::RebuildOnly`); anything
///   else is refused.
///
/// A place the record does NOT hold is decided by rules 1 and 3:
/// - a height below the record's, and a free place below a place that is taken: refused
///   (the record would refuse them too, and here nothing is asked of it);
/// - no reserve leaf left: refused;
/// - rule 1, a marked value: signed, with no wait and no budget;
/// - rule 3, anything else: signed and charged to the budget when the chain stands and
///   budget is left; refused while the chain moves and when the budget has ended (it is
///   spent, or the leaves that are left are the kept ones).
///
/// The rule decides nothing alone: a request it lets through still has to be allowed by
/// `SignRecord::admit`, and the charge is made only when the reserve file is written.
pub fn reserve_rule(facts: &ReserveFacts) -> ReserveVerdict {
    match facts.place {
        PlaceView::BelowHeight => ReserveVerdict::Refuse(ReserveRefused::BelowHeight),
        PlaceView::Held { held, carried } => {
            if held.digest != facts.digest {
                ReserveVerdict::Refuse(ReserveRefused::AnotherMessage)
            } else if held.newest_round {
                if !held.lock && facts.budget_left == 0 && !facts.kept_here {
                    ReserveVerdict::Refuse(ReserveRefused::RepeatPastBudget)
                } else {
                    ReserveVerdict::Sign(ReserveCharge::Repeat { lock: held.lock })
                }
            } else if held.lock && carried {
                ReserveVerdict::RebuildOnly
            } else {
                ReserveVerdict::Refuse(ReserveRefused::EarlierRound)
            }
        }
        PlaceView::BelowLastPlace => ReserveVerdict::Refuse(ReserveRefused::BelowLastPlace),
        PlaceView::Free => {
            if facts.leaves_left == 0 {
                ReserveVerdict::Refuse(ReserveRefused::ReserveSpent)
            } else if facts.marked {
                ReserveVerdict::Sign(ReserveCharge::Marked)
            } else if !facts.standing {
                ReserveVerdict::Refuse(ReserveRefused::ChainMoves)
            } else if facts.budget_left == 0 {
                ReserveVerdict::Refuse(ReserveRefused::BudgetSpent)
            } else {
                ReserveVerdict::Sign(ReserveCharge::Standing)
            }
        }
    }
}

/// The thinning of one refusal line: the last height a refusal of one reason came at, and
/// how many heights it has come at.
#[derive(Clone, Copy, Debug, Default)]
struct RefusalLine {
    last_height: Option<u64>,
    heights: u64,
}

impl RefusalLine {
    /// A refusal of this reason came at `height`: is its line logged? One line per height
    /// at most, and of the heights only the first and every hundredth after it.
    fn logs(&mut self, height: u64) -> bool {
        if self.last_height == Some(height) {
            return false;
        }
        self.last_height = Some(height);
        self.heights = self.heights.saturating_add(1);
        self.heights % 100 == 1
    }
}

/// How often the line for signatures of a standing chain is given: once a minute at most.
const STANDING_LINE_EVERY: Duration = Duration::from_secs(60);

/// The line a minute while the reserve signs for a standing chain: when the last line was
/// given, and how many such signatures were made since.
#[derive(Clone, Copy, Debug, Default)]
struct StandingLine {
    last: Option<Instant>,
    since: u64,
}

impl StandingLine {
    /// The reserve signed for a standing chain at `now`. `Some` with the number of such
    /// signatures since the last line when a line is due: at the first one, and then when a
    /// minute has passed since the last line.
    fn signed(&mut self, now: Instant) -> Option<u64> {
        self.since = self.since.saturating_add(1);
        let due = match self.last {
            None => true,
            Some(last) => now.checked_duration_since(last).map_or(false, |passed| passed >= STANDING_LINE_EVERY),
        };
        if !due {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.since))
    }
}

/// Rate limiter of the line for a reserve that gave no leaf after the rule and the sign
/// record let the request through (the reserve file could not be written, the budget ended
/// at the write, the key state could not be opened).
static RESERVE_NO_LEAF_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// The WARN line a seat gets once per tree when it becomes reserve-only. It names the stall
/// time in effect (`StallClock::stall_time`), which is computed from the configured step
/// timeouts.
fn reserve_only_line(view: &ReserveView, stall_time: Option<Duration>) -> String {
    let standing = match stall_time {
        Some(stall) => format!(
            "and, once this node has decided nothing for {} s, every vote and proposal of the height it is at, so \
             while this seat's vote is needed a block comes no sooner than {} s after the block before it",
            stall.as_secs(),
            stall.as_secs()
        ),
        None => "and nothing else, because this node's stall clock is not started".to_string(),
    };
    format!(
        "this seat's key (epoch {}) cannot sign with its ordinary leaves (they are used up, or its signer state file \
         cannot be read or written), so it signs from its reserve: at once for a block that carries its own rotation \
         certificate; again what it signed in the newest round of a height; {standing}. {} reserve leaves are left, \
         {} of them for a standing chain (about {} rounds). The seat signs for every block again when its next \
         rotation certificate commits",
        view.epoch,
        view.left,
        view.budget_left,
        view.rounds_left()
    )
}

/// The line for a request the rules of the reserve refuse (thinned by `RefusalLine`). It
/// prints the leaves that are left, how many of them the budget can still take, and `kept`,
/// the leaves the budget does not reach (`HkPriv::reserve_kept`): a budget that has ended
/// shows here whether it is spent or has met the kept leaves.
fn reserve_refused_line(
    height: u64,
    round: u32,
    step: Step,
    why: ReserveRefused,
    view: &ReserveView,
    kept: u64,
) -> String {
    format!(
        "not signing from the reserve at height {height}, round {round} ({step:?}): {why}. {} reserve leaves are \
         left, {} of them for a standing chain, and {kept} are kept for a block that carries this seat's own \
         rotation certificate and for repeats of a lock. This request gets no signature and takes no place in the \
         sign record; this line is given for the first height it applies to and for every hundredth after it",
        view.left, view.budget_left
    )
}

/// The line a minute while the reserve signs for a standing chain.
fn standing_line(signed: u64, view: &ReserveView) -> String {
    format!(
        "the reserve of this seat's key signed {signed} votes or proposals of a standing chain since the last line \
         of this kind: {} budget leaves are left (about {} rounds), {} reserve leaves in all. When the budget is \
         spent this seat signs only for a block that carries its own rotation certificate and what it signed in \
         the newest round; while its vote is needed then, the chain stands",
        view.budget_left,
        view.rounds_left(),
        view.left
    )
}

#[derive(Debug)]
pub struct HkSigningProvider {
    private_key: HkPriv,
    /// v0.19.13: the signatures of the newest height signed for, kept for reuse
    /// (`SignedAtHeight`). Behind a lock: the provider is shared.
    signed: Mutex<SignedAtHeight>,
    /// v0.19.14: the record of what this seat has signed (`crate::sign_record`), asked before
    /// every vote and proposal signature. A node's provider shares its seat's durable record
    /// (`with_record`); a provider built with `new` has a record of its own, in memory.
    record: SignRecord,
    /// This seat's address: the one a vote or a proposal of this seat carries. It is the
    /// address of the key handle's own public key and does not change when the seat's
    /// operational key rotates.
    address: HkAddress,
    /// The marks (`OwnMarks`): the values that carry this seat's own rotation certificate.
    /// The node writes them; this provider only reads them, for rule 1 of a reserve-only
    /// seat. Empty until the node marks a value.
    marks: OwnMarks,
    /// The stall clock (`StallClock`): the node's last decision and the stall time. The node
    /// writes it; this provider only reads it, for rule 3 of a reserve-only seat. Not
    /// started until the node starts it.
    clock: StallClock,
    /// The thinning of the refusal lines of the reserve's rules, one per reason.
    refusals: Mutex<[RefusalLine; RESERVE_REASONS]>,
    /// The line a minute while the reserve signs for a standing chain.
    standing: Mutex<StandingLine>,
}

/// Is the line of a counted sign of a second signer logged for the `count`-th one of its
/// kind? For the first and for every hundredth after it, as the other lines of this file are
/// limited: a second signer that keeps signing does not fill the journal.
fn logs_alarm(count: u64) -> bool {
    count % 100 == 1
}

/// The ERROR line for a signature of this seat's own key that used a leaf the tree of this
/// process had not reached (`SecondSigner::LeafNotReached`).
fn leaf_not_reached_line(height: u64, leaf: u64, stood_at: u64, floor: u64) -> String {
    format!(
        "a signature of this seat's own key at height {height} was made from leaf {leaf}, which the signer of this \
         node had not reached (it stood at leaf {stood_at}): another copy of this seat has signed, or a signer state \
         file is older than the seat's signatures. The signer of this node now signs from leaf {floor} or above. If \
         a second node runs with this key, stop it now; never start a copy of a home and never put a signer state \
         file back from a copy. This is counted and reported only: nothing else changes"
    )
}

/// The ERROR line for a signature of this seat's own key at a place where this seat's sign
/// record holds another message, or none (`SecondSigner::AnotherMessage`).
fn another_message_line(height: u64, round: u32, step: Step, known: Known) -> String {
    let held = match known {
        Known::Other => "another message",
        _ => "no message",
    };
    format!(
        "a signature of this seat's own key at height {height}, round {round} ({step:?}) is not one this node made \
         there: this node's sign record holds {held} at that place. A second node is signing with this seat's key, \
         or the sign record was put back from a copy. Stop the second node now. This line cannot take back a leaf \
         that was used twice; it is counted and reported only: nothing else changes"
    )
}

impl HkSigningProvider {
    /// A provider with a sign record of its own, kept in memory: the rules of the record
    /// hold for the life of this provider.
    pub fn new(private_key: HkPriv) -> Self {
        Self::with_record(private_key, SignRecord::in_memory())
    }

    /// v0.19.14: a provider that asks `record` before it signs a vote or a proposal. The node
    /// hands the engine a provider on its seat's durable record (`SignRecord::open`).
    pub fn with_record(private_key: HkPriv, record: SignRecord) -> Self {
        Self::with_reserve_inputs(private_key, record, OwnMarks::new(), StallClock::new())
    }

    /// `with_record`, with the two inputs of the reserve's rules handed in: the marks and
    /// the stall clock the node shares with this provider (clones share their state). The
    /// node keeps its own clones and writes them; this provider only reads. A provider built
    /// with `new` or `with_record` has marks that are never set and a clock that is never
    /// started, so its rules 1 and 3 never apply.
    pub fn with_reserve_inputs(private_key: HkPriv, record: SignRecord, marks: OwnMarks, clock: StallClock) -> Self {
        let address = HkAddress::from_public_key(&private_key.public());
        Self {
            private_key,
            signed: Mutex::new(SignedAtHeight::new()),
            record,
            address,
            marks,
            clock,
            refusals: Mutex::new([RefusalLine::default(); RESERVE_REASONS]),
            standing: Mutex::new(StandingLine::default()),
        }
    }

    /// The marks this provider reads (`OwnMarks`); a clone shares them.
    pub fn marks(&self) -> &OwnMarks {
        &self.marks
    }

    /// The stall clock this provider reads (`StallClock`); a clone shares it.
    pub fn stall_clock(&self) -> &StallClock {
        &self.clock
    }

    /// The reserve of this seat's tree as it stands (`HkPriv::reserve_view`). Read-only.
    pub fn reserve_view(&self) -> ReserveView {
        self.private_key.reserve_view()
    }

    /// The sign record this provider asks.
    pub fn record(&self) -> &SignRecord {
        &self.record
    }

    pub fn private_key(&self) -> &HkPriv {
        &self.private_key
    }

    /// This seat's address, as the votes and proposals of this seat carry it.
    pub fn address(&self) -> HkAddress {
        self.address
    }

    /// The signs of a second signer counted in this process (`AlarmCounts`): how often a
    /// signature of this seat's own key used a leaf this process had not reached, how often
    /// one stood where this seat's sign record holds another message or none, and the height
    /// of the last of each. Read-only. The counts live in the key handle
    /// (`HkPriv::alarm_counts`), so every holder of the handle reads the same numbers.
    pub fn alarm_counts(&self) -> AlarmCounts {
        self.private_key.alarm_counts()
    }

    /// THE EVIDENCE PLACE of this crate. A vote or a proposal that carries `signer` as its
    /// address has just VERIFIED under `public_key`; `place` is its height, round and step,
    /// and `digest` gives its name in the sign record (`SignedItem::digest`). Nothing is done
    /// unless `signer` is this seat's address.
    ///
    /// The leaf number of the signature (`leaf_index`) is handed to the key handle, which
    /// routes it by `public_key` (`HkPriv::own_evidence`): for this seat's own current tree
    /// the leaf is spent, and the floor of that tree binds at once. A signature under any
    /// other key (an earlier tree of this seat) ends here.
    ///
    /// THE ALARM for a second signer follows, and it only counts and reports
    /// (`HkPriv::count_alarm`, one ERROR line for the first and for every hundredth of a
    /// kind): no rotation becomes due, no hold is set, nothing is refused and nothing else
    /// changes. Two signs are counted, one per evidence at most:
    /// - the leaf is one the tree of this process had not reached (`Evidence::leaf_not_reached`):
    ///   this process did not make that signature;
    /// - otherwise, the sign record holds another message at the signature's place, or none
    ///   where it would hold one (`SignRecord::knows`): this process did not make that
    ///   signature there. A signature this node made is in the record with the same name, so
    ///   the node's own signatures coming back count nothing.
    ///
    /// The alarm stays quiet for the height at which a new sign record starts
    /// (`SignRecord::starts_new_at`): a record this process began without a file knows
    /// nothing of what the seat signed before it. The floor is raised there all the same.
    fn own_signature_verified(
        &self,
        signer: &HkAddress,
        (height, round, step): (u64, Round, Step),
        digest: impl FnOnce() -> [u8; 32],
        signature: &HkSig,
        public_key: &HkPub,
    ) {
        if *signer != self.address {
            return;
        }
        let Some(leaf) = leaf_index(&signature.0) else {
            return;
        };
        let evidence = self.private_key.own_evidence(public_key, leaf);
        if matches!(evidence, Evidence::NotThisTree | Evidence::NoLeaf) {
            return;
        }
        if matches!(evidence, Evidence::Reserve { .. }) {
            // A leaf of the reserve's range: the cursor the evidence asks for is written to
            // the reserve file now (`HkPriv::settle_reserve_evidence`). It rises and never
            // falls, and it does not move for a leaf below the cursor the reserve file holds
            // (the seat's own reserve signatures coming back, of this process or an earlier
            // one): for those nothing is written. The reserve signs nothing below it in any
            // case: the same raise stands in front of every reserve signature. While the
            // file cannot be written, the write is tried at most once in ten seconds here.
            self.private_key.settle_reserve_evidence();
        }
        if self.record.starts_new_at(height) {
            return;
        }
        if let Evidence::Main { stood_at: Some(stood_at), floor, .. } = evidence {
            if evidence.leaf_not_reached() {
                let count = self.private_key.count_alarm(SecondSigner::LeafNotReached, height);
                if logs_alarm(count) {
                    tracing::error!(height, leaf, count, "{}", leaf_not_reached_line(height, leaf, stood_at, floor));
                }
                return;
            }
        }
        let Ok(round) = u32::try_from(round.as_i64()) else {
            return;
        };
        let known = self.record.knows(height, round, step, &digest());
        if matches!(known, Known::Other | Known::Nothing) {
            let count = self.private_key.count_alarm(SecondSigner::AnotherMessage, height);
            if logs_alarm(count) {
                tracing::error!(height, round, count, "{}", another_message_line(height, round, step, known));
            }
        }
    }

    /// `own_signature_verified` for a vote that has just verified under `public_key`.
    fn own_vote_verified(&self, vote: &HkVote, signature: &HkSig, public_key: &HkPub) {
        // The address is compared first: the sign-bytes of a vote of another seat are not
        // built a second time.
        if vote.validator_address != self.address {
            return;
        }
        let step = match vote.typ {
            VoteType::Prevote => Step::Prevote,
            VoteType::Precommit => Step::Precommit,
        };
        let height = vote.height.as_u64();
        self.own_signature_verified(
            &vote.validator_address,
            (height, vote.round, step),
            || SignedItem::Vote(vote.to_sign_bytes().to_vec()).digest(height),
            signature,
            public_key,
        );
    }

    /// `own_signature_verified` for a proposal that has just verified under `public_key`
    /// (its value id is the hash of its bytes: the caller has checked that).
    fn own_proposal_verified(&self, proposal: &HkProposal, signature: &HkSig, public_key: &HkPub) {
        if proposal.validator_address != self.address {
            return;
        }
        let height = proposal.height.as_u64();
        let item = SignedItem::Proposal {
            round: proposal.round.as_i64(),
            pol_round: proposal.pol_round.as_i64(),
            value_id: proposal.value.id(),
            value_len: proposal.value.txs.len() as u64,
            proposer: proposal.validator_address,
        };
        self.own_signature_verified(
            &proposal.validator_address,
            (height, proposal.round, Step::Proposal),
            || item.digest(height),
            signature,
            public_key,
        );
    }

    /// Sign, advancing the stateful key. State is persisted before release
    /// (reserve-then-sign) when this provider was built via `get_signing_provider`.
    ///
    /// R2 (staging incident #1): exhaustion is NOT fatal. A validator that spends its
    /// full tree (CONSENSUS_CAPACITY one-time leaves) returns `Err` here; the engine
    /// logs and drops that one signature, and the node stays ALIVE — RPC serving,
    /// value-sync running. This call asks the main cursor only; the votes and proposals of
    /// a seat whose tree has a usable reserve are signed on from that reserve (`sign_once`).
    /// Recovery is a root-signed RotationCert for the seat's next key: the running node
    /// issues it by itself (a file named `rotate.request` in its home asks for it), and the
    /// offline `hk-node issue-rotation` is for a home whose node is stopped. When the
    /// certificate commits, the node attaches the tree of the new key to this shared handle
    /// (`HkPriv::attach_tree`) and signing resumes in place. See
    /// docs/MAINNET-KEY-MANAGEMENT.md.
    pub fn sign(&self, data: &[u8]) -> Result<HkSig, Error> {
        // v0.19.13: every signature is made under the lock of the store of kept signatures
        // (`sign_with_live_key`), so the store knows where this provider left the live key.
        let mut signed = self.signed.lock().unwrap_or_else(|e| e.into_inner());
        self.sign_with_live_key(&mut signed, data)
    }

    /// v0.19.13: the one place this provider signs, with the store's lock held by the caller.
    /// The store follows the live key first (`SignedAtHeight::follow_key`) and notes the key's
    /// position after the signature. The outcome is `sign`'s (above): a signature, or `Err`
    /// when the live key gives none. The line that is logged then names the cause
    /// (`no_signature_line`): a tree that is used up, a key that is held, a handle that holds no
    /// tree, a state file that could not be written. A handle without a tree is answered with
    /// that `Err` like every other cause: a refusal, and no panic.
    ///
    /// The store follows the TREE: the mark it notes is the one of the tree that made the
    /// signature, read under the same lock as the signature (`HkPriv::sign_marked`). When
    /// that tree is not the one the store followed into this call (the live tree was swapped
    /// in between), everything kept before is dropped: it was made by another tree.
    fn sign_with_live_key(&self, signed: &mut SignedAtHeight, data: &[u8]) -> Result<HkSig, Error> {
        let before = self.private_key.tree_mark();
        signed.follow_key(before);
        match self.private_key.sign_marked(data) {
            Ok((sig, mark)) => {
                if mark.swaps != before.swaps {
                    signed.clear();
                }
                signed.key_mark = Some(mark);
                Ok(sig)
            }
            Err(cause) => {
                log_no_signature(&cause, self.private_key.remaining());
                Err(Error::new())
            }
        }
    }

    /// v0.19.13: sign `item` for `height` once. When this provider has already signed the same
    /// item at this height with the key it holds now, the signature it made then is returned
    /// and no one-time leaf is spent; otherwise the sign-bytes are built and signed
    /// (`sign_with_live_key`) and the signature is kept (`SignedAtHeight`). The store follows
    /// the live key before it answers: a live key that does not stand where this provider left
    /// it empties the store first, so what is answered was made by the tree the handle holds.
    /// The store's lock is held across the signing, so two identical requests give one
    /// signature. A request that cannot be signed keeps no signature.
    ///
    /// v0.19.14: the sign record is asked first (`SignRecord::admit`), with the item's place
    /// (`round`, `step`) and whether it is a precommit for a value (`lock`). An item the record
    /// does not allow is not signed and not answered from the store: the request ends in an
    /// error and no leaf is spent. An item it allows is in the record's file before the
    /// signature is made, and keeps its place there also when the signing then fails (a tree
    /// that is used up): the seat signs only that same item there later.
    ///
    /// Before the sign record is asked, the key handle is: while it holds no tree, or while a
    /// hold stands on its key (`HkPriv::silent_cause`), the request is refused with one line. It
    /// takes no place in the record, is not answered from the store of kept signatures, and
    /// spends no leaf.
    ///
    /// A seat that is RESERVE-ONLY (`HkPriv::reserve_only`: its main cursor cannot sign, its
    /// reserve file is usable and the seal holds) is asked first and takes its own path
    /// (`sign_once_from_reserve`). `now` is the instant of the request and `value` the value
    /// a vote is for or a proposal carries (`None` for a nil vote): the reserve's rules read
    /// them, the main cursor's path does not.
    fn sign_once(
        &self,
        now: Instant,
        height: u64,
        (round, step, lock): (Round, Step, bool),
        item: SignedItem,
        value: Option<HkValueId>,
        sign_bytes: impl FnOnce() -> Bytes,
    ) -> Result<HkSig, Error> {
        let mut signed = self.signed.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(round) = u32::try_from(round.as_i64()) else {
            tracing::error!(height, "refusing to sign a vote or a proposal that names no round");
            return Err(Error::new());
        };
        if self.private_key.reserve_only().is_ok() {
            return self.sign_once_from_reserve(&mut signed, now, height, (round, step, lock), item, value, sign_bytes);
        }
        if let Some(cause) = self.private_key.silent_cause() {
            log_no_signature(&cause, self.private_key.remaining());
            return Err(Error::new());
        }
        if self.record.admit(height, round, step, lock, item.digest(height)).is_err() {
            return Err(Error::new());
        }
        signed.follow_key(self.private_key.tree_mark());
        signed.follow_cursor(Cursor::Main);
        if let Some(sig) = signed.kept(height, &item) {
            return Ok(sig);
        }
        let sig = self.sign_with_live_key(&mut signed, &sign_bytes())?;
        signed.keep(height, item, sig.clone());
        Ok(sig)
    }

    /// `sign_once` for a seat that is reserve-only: one vote or proposal, judged by the
    /// reserve's rules and signed with a reserve leaf, in this order and no other (the
    /// module text has the rules):
    ///
    /// 1. THE LOOK at the sign record (`SignRecord::place_view`): read-only.
    /// 2. THE RULE (`reserve_rule`). A refusal ends the request here: no place is taken in
    ///    the sign record, nothing is written and no leaf is spent. One line per height and
    ///    reason, thinned to the first and every hundredth height. One of the rule's facts
    ///    is whether the store of kept signatures would answer the request
    ///    (`SignedAtHeight::holds`, a read that empties nothing): a repeat that is no lock
    ///    needs budget only when it needs a leaf.
    /// 3. `SignRecord::admit`, as for every signature. A refusal ends the request: nothing
    ///    is charged. A lock the record only had to rebuild ends here too, with the lock
    ///    rebuilt, no signature and no leaf.
    /// 4. The store of kept signatures, which follows the tree and belongs to the reserve's
    ///    cursor from here on: a request this process already signed from the reserve at
    ///    this height is answered with that signature, and neither the cursor nor the
    ///    reserve file moves.
    /// 5. `HkPriv::sign_reserve`: the reserve file is written with the next cursor and the
    ///    charge, and only then the signature is made.
    /// 6. The read-back: the signature's leaf number must be the leaf the reserve gave and
    ///    lie inside the reserve (`reserve_leaf_of`), or the signature is dropped here.
    ///
    /// The store's lock is held by the caller across all of it, so two identical requests
    /// give one signature and one leaf. A request whose reserve file could not be written
    /// keeps the place `admit` gave it and no signature: only the same message is signed
    /// there later.
    #[allow(clippy::too_many_arguments)]
    fn sign_once_from_reserve(
        &self,
        signed: &mut SignedAtHeight,
        now: Instant,
        height: u64,
        (round, step, lock): (u32, Step, bool),
        item: SignedItem,
        value: Option<HkValueId>,
        sign_bytes: impl FnOnce() -> Bytes,
    ) -> Result<HkSig, Error> {
        if let Some(view) = self.private_key.note_reserve_only() {
            tracing::warn!(epoch = view.epoch, "{}", reserve_only_line(&view, self.clock.stall_time()));
        }
        let view = self.private_key.reserve_view();
        let digest = item.digest(height);

        // 1. The look: read-only.
        let place = self.record.place_view(height, round, step);

        // 2. The rule.
        let facts = ReserveFacts {
            place,
            digest,
            marked: value.map_or(false, |id| self.marks.is_marked(height, &id)),
            standing: self.clock.stands_at(now),
            leaves_left: view.left,
            budget_left: view.budget_left,
            kept_here: signed.holds(self.private_key.tree_mark(), Cursor::Reserve, height, &item),
        };
        let charge = match reserve_rule(&facts) {
            ReserveVerdict::Sign(charge) => Some(charge),
            ReserveVerdict::RebuildOnly => None,
            ReserveVerdict::Refuse(why) => {
                let logs = {
                    let mut refusals = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
                    refusals[why.reason()].logs(height)
                };
                if logs {
                    let kept = self.private_key.reserve_kept();
                    tracing::warn!(height, round, "{}", reserve_refused_line(height, round, step, why, &view, kept));
                }
                return Err(Error::new());
            }
        };

        // 3. The sign record decides, as for every signature.
        if self.record.admit(height, round, step, lock, digest).is_err() {
            return Err(Error::new());
        }
        let Some(charge) = charge else {
            // The record has rebuilt the lock it held at this place: no signature, no leaf.
            return Err(Error::new());
        };

        // 4. The store of kept signatures.
        signed.follow_key(self.private_key.tree_mark());
        signed.follow_cursor(Cursor::Reserve);
        if let Some(sig) = signed.kept(height, &item) {
            return Ok(sig);
        }

        // 5. The reserve file's write, then the signature.
        let (sig, leaf) = match self.private_key.sign_reserve(charge, &sign_bytes()) {
            Ok(made) => made,
            Err(why) => {
                log_no_reserve_leaf(&why);
                return Err(Error::new());
            }
        };

        // 6. The read-back, before the signature leaves this provider.
        if reserve_leaf_of(&sig.0) != Some(leaf) {
            tracing::error!(
                height,
                leaf,
                "a signature made for reserve leaf {leaf} does not carry that leaf number inside the reserve; it \
                 is dropped and that leaf is given up"
            );
            return Err(Error::new());
        }
        signed.keep(height, item, sig.clone());
        if charge == ReserveCharge::Standing {
            let due = self.standing.lock().unwrap_or_else(|e| e.into_inner()).signed(now);
            if let Some(count) = due {
                tracing::warn!(height, "{}", standing_line(count, &self.private_key.reserve_view()));
            }
        }
        Ok(sig)
    }

    /// Sign `vote` as `SigningProvider::sign_vote` does, with the instant of the request
    /// handed in: the reserve's rule for a standing chain reads it (`StallClock::stands_at`),
    /// and nothing else does. The trait's call hands in the instant it is made at.
    pub fn sign_vote_at(&self, now: Instant, vote: HkVote) -> Result<SignedVote<HkContext>, Error> {
        // v0.19.13: a vote already signed at this height is answered with the signature made
        // then (`sign_once`): the same sign-bytes, the same signature, one leaf.
        let bytes = vote.to_sign_bytes();
        let item = SignedItem::Vote(bytes.to_vec());
        // v0.19.14: the vote's place in the sign record; a precommit for a value is a lock.
        let (step, lock) = match vote.typ {
            VoteType::Prevote => (Step::Prevote, false),
            VoteType::Precommit => (Step::Precommit, matches!(vote.value, NilOrVal::Val(_))),
        };
        // The value the vote is for; a nil vote is for none.
        let value = match &vote.value {
            NilOrVal::Val(id) => Some(*id),
            NilOrVal::Nil => None,
        };
        let signature =
            self.sign_once(now, vote.height.as_u64(), (vote.round, step, lock), item, value, move || bytes)?;
        Ok(SignedVote::new(vote, signature))
    }

    /// Sign `proposal` as `SigningProvider::sign_proposal` does, with the instant of the
    /// request handed in (see `sign_vote_at`).
    pub fn sign_proposal_at(&self, now: Instant, proposal: HkProposal) -> Result<SignedProposal<HkContext>, Error> {
        // v0.19.12: never sign a proposal whose value id is not the hash of the bytes
        // it carries (see `verify_signed_proposal`). No path of this node builds one; if one
        // ever reached here, not proposing is the safe outcome and no leaf is spent on it.
        if !value_id_is_hash_of_bytes(&proposal) {
            tracing::error!(
                height = %proposal.height,
                round = %proposal.round,
                "refusing to sign a proposal whose value id is not the hash of its bytes"
            );
            return Err(Error::new());
        }
        // v0.19.13: a proposal already signed at this height is answered with the signature
        // made then (`sign_once`). The id was checked against the bytes just above, so the
        // fields of the item name these exact sign-bytes, which are built only when they are
        // signed.
        let item = SignedItem::Proposal {
            round: proposal.round.as_i64(),
            pol_round: proposal.pol_round.as_i64(),
            value_id: proposal.value.id(),
            value_len: proposal.value.txs.len() as u64,
            proposer: proposal.validator_address,
        };
        let place = (proposal.round, Step::Proposal, false);
        let value = Some(proposal.value.id());
        let signature =
            self.sign_once(now, proposal.height.as_u64(), place, item, value, || proposal.to_sign_bytes())?;
        Ok(SignedProposal::new(proposal, signature))
    }
}

/// Log the line for a reserve that gave no leaf to a request the rule and the sign record
/// had let through: at the first such request and at every hundredth after it.
fn log_no_reserve_leaf(why: &NoReserveLeaf) {
    let n = RESERVE_NO_LEAF_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    if n == 0 || n % 100 == 0 {
        tracing::error!(attempts = n + 1, "not signing from the reserve: {why}");
    }
}

/// v0.19.12: is the id a proposal carries the hash of the bytes it carries?
fn value_id_is_hash_of_bytes(proposal: &HkProposal) -> bool {
    crate::context::HkValue::new(proposal.value.txs.clone()).id() == proposal.value.id()
}

#[async_trait]
impl SigningProvider<HkContext> for HkSigningProvider {
    async fn sign_vote(&self, vote: HkVote) -> Result<SignedVote<HkContext>, Error> {
        // The request is made now (`sign_vote_at` has the steps).
        self.sign_vote_at(Instant::now(), vote)
    }

    async fn verify_signed_vote(
        &self,
        vote: &HkVote,
        signature: &HkSig,
        public_key: &HkPub,
    ) -> Result<VerificationResult, Error> {
        let valid = hashsig_scheme::verify(&vote.to_sign_bytes(), signature, public_key);
        if valid {
            // A vote of this seat's own address that verifies is evidence of a spent leaf
            // (`own_signature_verified`). The answer to the engine is not touched by it.
            self.own_vote_verified(vote, signature, public_key);
        }
        Ok(VerificationResult::from_bool(valid))
    }

    async fn sign_proposal(&self, proposal: HkProposal) -> Result<SignedProposal<HkContext>, Error> {
        // The request is made now (`sign_proposal_at` has the steps).
        self.sign_proposal_at(Instant::now(), proposal)
    }

    async fn verify_signed_proposal(
        &self,
        proposal: &HkProposal,
        signature: &HkSig,
        public_key: &HkPub,
    ) -> Result<VerificationResult, Error> {
        // v0.19.12: a proposal whose value id is not the hash of the bytes it carries is not a
        // valid proposal. The bytes inside the proposal ARE the value, so the binding is checked
        // here, where every proposal is verified (from the network, from the future-height
        // buffer, from the WAL). A proposal is answered as valid only when both hold: the id
        // is the hash of the bytes, and the signature over the sign-bytes verifies under
        // `public_key`. `sign_proposal` above refuses to sign a proposal whose id fails the
        // same check. An honest proposer builds its value with `HkValue::new`, which makes
        // the id that hash.
        if !value_id_is_hash_of_bytes(proposal) {
            tracing::warn!(
                height = %proposal.height,
                round = %proposal.round,
                proposer = %proposal.validator_address,
                "proposal refused: its value id is not the hash of its bytes"
            );
            return Ok(VerificationResult::from_bool(false));
        }
        let valid = hashsig_scheme::verify(&proposal.to_sign_bytes(), signature, public_key);
        if valid {
            // A proposal of this seat's own address that verifies is evidence of a spent
            // leaf (`own_signature_verified`). The answer to the engine is not touched by it.
            self.own_proposal_verified(proposal, signature, public_key);
        }
        Ok(VerificationResult::from_bool(valid))
    }

    async fn sign_proposal_part(
        &self,
        proposal_part: HkProposalPart,
    ) -> Result<SignedProposalPart<HkContext>, Error> {
        let signature = self.sign(&proposal_part.to_sign_bytes())?;
        Ok(SignedProposalPart::new(proposal_part, signature))
    }

    async fn verify_signed_proposal_part(
        &self,
        proposal_part: &HkProposalPart,
        signature: &HkSig,
        public_key: &HkPub,
    ) -> Result<VerificationResult, Error> {
        Ok(VerificationResult::from_bool(hashsig_scheme::verify(
            &proposal_part.to_sign_bytes(),
            signature,
            public_key,
        )))
    }

    async fn sign_vote_extension(&self, extension: Bytes) -> Result<SignedExtension<HkContext>, Error> {
        let signature = self.sign(extension.as_ref())?;
        Ok(SignedMessage::new(extension, signature))
    }

    async fn verify_signed_vote_extension(
        &self,
        extension: &Bytes,
        signature: &HkSig,
        public_key: &HkPub,
    ) -> Result<VerificationResult, Error> {
        Ok(VerificationResult::from_bool(hashsig_scheme::verify(
            extension.as_ref(),
            signature,
            public_key,
        )))
    }

    /// HK-R5.2: the batch fast path — every commit signature in a certificate is a
    /// pure, order-free LMS/HSS verify, so run them all in parallel on the dedicated
    /// 32 MiB-stack pool. This is what turns catch-up's per-block certificate cost
    /// from N sequential verifies into max(one verify).
    async fn verify_signed_votes_batch(
        &self,
        votes: &[(HkVote, HkSig, HkPub)],
    ) -> Option<Vec<bool>> {
        if votes.len() < 2 {
            return None; // pool handoff costs more than one verify — go serial
        }
        let verdicts = crate::par::par_bools(votes, |(vote, sig, pk)| {
            hashsig_scheme::verify(&vote.to_sign_bytes(), sig, pk)
        });
        // After the pool has answered, on this thread and in the order of the batch: every
        // vote of this seat's own address that verified is evidence of a spent leaf
        // (`own_signature_verified`). The verdicts are returned as the pool gave them.
        for ((vote, sig, pk), valid) in votes.iter().zip(&verdicts) {
            if *valid {
                self.own_vote_verified(vote, sig, pk);
            }
        }
        Some(verdicts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::HkHeight;
    use crate::hashsig_scheme::address_of;
    use crate::hashsig_scheme::{AttachOutcome, Hold};
    use hk_crypto::hashsig::CONSENSUS_SIG_LEN;

    /// hbs-lms works on large stack arrays: the node runs verification on 32 MiB stacks
    /// (tokio workers, the rayon pool), and so do these tests.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    fn malformed(good: &HkSig) -> Vec<HkSig> {
        let mut bogus_level = good.clone();
        bogus_level.0[..4].copy_from_slice(&8u32.to_be_bytes());
        let mut bogus_type = good.clone();
        bogus_type.0[8..12].copy_from_slice(&99u32.to_be_bytes());
        vec![
            HkSig(vec![]),
            HkSig(vec![0xAB; 10]),
            HkSig(good.0[..good.0.len() - 1].to_vec()),
            HkSig(vec![0u8; CONSENSUS_SIG_LEN]),
            bogus_level,
            bogus_type,
        ]
    }

    /// RZ-1 (external report 2026-10-14): the exact entry point the engine calls for a vote off
    /// the wire — `SigningProvider::verify_signed_vote` — answers `Invalid` for a malformed
    /// signature (empty, truncated, one byte short, a zero blob, a bogus level, a bogus type
    /// code) and never panics; the batch path (the rayon verification pool, which the commit
    /// certificates of catch-up go through) reports `false` for the malformed entries and `true`
    /// for the good ones, in order, and nothing panics on a pool thread either.
    #[test]
    fn rz1_malformed_vote_is_invalid_not_a_panic_through_the_provider() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([23u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let vote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let signed = provider.sign_vote(vote.clone()).await.expect("sign");
                assert_eq!(signed.signature.0.len(), CONSENSUS_SIG_LEN);
                let good = provider
                    .verify_signed_vote(&vote, &signed.signature, &pk)
                    .await
                    .expect("verify");
                assert!(good.is_valid());

                for bad in malformed(&signed.signature) {
                    let r = provider.verify_signed_vote(&vote, &bad, &pk).await.expect("verify");
                    assert!(!r.is_valid(), "a {}-byte malformed signature must be Invalid", bad.0.len());
                }

                // The batch path: good, malformed ×6, good — order preserved, no panic.
                let mut votes = vec![(vote.clone(), signed.signature.clone(), pk.clone())];
                for bad in malformed(&signed.signature) {
                    votes.push((vote.clone(), bad, pk.clone()));
                }
                votes.push((vote.clone(), signed.signature.clone(), pk.clone()));
                let verdicts = provider.verify_signed_votes_batch(&votes).await.expect("batch");
                assert_eq!(verdicts, vec![true, false, false, false, false, false, false, true]);

                // Proposal, part and extension verification share the same verifier: each
                // verifies its own real signature and refuses every malformed one. (The
                // proposal is for the next round: this provider has voted in round 0.)
                let proposal = HkProposal::new(
                    HkHeight::new(7),
                    Round::new(1),
                    crate::HkValue::new(Bytes::from_static(b"txs")),
                    Round::Nil,
                    addr,
                );
                let signed_proposal = provider.sign_proposal(proposal.clone()).await.expect("sign proposal");
                assert!(provider
                    .verify_signed_proposal(&proposal, &signed_proposal.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
                for bad in malformed(&signed_proposal.signature) {
                    assert!(!provider.verify_signed_proposal(&proposal, &bad, &pk).await.unwrap().is_valid());
                }
                let part = HkProposalPart::TxBatch(Bytes::from_static(b"a chunk"));
                let signed_part = provider.sign_proposal_part(part.clone()).await.expect("sign part");
                assert!(provider
                    .verify_signed_proposal_part(&part, &signed_part.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
                for bad in malformed(&signed_part.signature) {
                    assert!(!provider.verify_signed_proposal_part(&part, &bad, &pk).await.unwrap().is_valid());
                }
                let ext = Bytes::from_static(b"ext");
                let signed_ext = provider.sign_vote_extension(ext.clone()).await.expect("sign ext");
                assert!(provider
                    .verify_signed_vote_extension(&ext, &signed_ext.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
                for bad in malformed(&signed_ext.signature) {
                    assert!(!provider.verify_signed_vote_extension(&ext, &bad, &pk).await.unwrap().is_valid());
                }
            });
        });
    }

    /// RZ-1, the reporter's "actor crash test" inverted: a task that verifies votes off a
    /// channel through the real provider used to die on the first malformed vote (the panic
    /// unwound out of `verify`); now it stays alive, answers `Invalid`, and still verifies the
    /// next good vote. (The Malachite consensus actor is not spawned here; what killed it was
    /// the unwinding panic, which the tests above pin as gone at every layer.)
    #[test]
    fn rz1_a_verifying_task_survives_a_malformed_vote() {
        // Keygen and signing need the big stack too (the test thread's default is small).
        on_big_stack(|| {
            let (tx, rx) = std::sync::mpsc::channel::<Option<(HkVote, HkSig, HkPub)>>();
            let (out_tx, out_rx) = std::sync::mpsc::channel::<bool>();
            let worker = std::thread::Builder::new()
                .stack_size(32 * 1024 * 1024)
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                    let provider = HkSigningProvider::new(HkPriv::from_seed([24u8; 32]));
                    while let Ok(Some((vote, sig, pk))) = rx.recv() {
                        let verdict = rt
                            .block_on(provider.verify_signed_vote(&vote, &sig, &pk))
                            .expect("verify");
                        out_tx.send(verdict.is_valid()).unwrap();
                    }
                })
                .unwrap();

            let (vote, good, pk) = {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                let sk = HkPriv::from_seed([24u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let vote = HkVote::new_precommit(HkHeight::new(9), Round::new(1), NilOrVal::Nil, addr);
                let signed = rt.block_on(provider.sign_vote(vote.clone())).expect("sign");
                (vote, signed.signature, pk)
            };
            tx.send(Some((vote.clone(), good.clone(), pk.clone()))).unwrap();
            assert!(out_rx.recv().unwrap(), "the good vote verifies");
            for bad in malformed(&good) {
                tx.send(Some((vote.clone(), bad, pk.clone()))).unwrap();
                assert!(!out_rx.recv().unwrap(), "the malformed vote is Invalid, and the task answered");
            }
            tx.send(Some((vote.clone(), good.clone(), pk.clone()))).unwrap();
            assert!(out_rx.recv().unwrap(), "the task is alive and verifies the next good vote");
            tx.send(None).unwrap();
            worker.join().expect("the verifying task ended without a panic");
        });
    }

    /// v0.19.12: a proposal whose value id is not the hash of the bytes it carries is refused
    /// at verification even when the proposer's own key signed exactly those sign-bytes, and
    /// this node refuses to sign one. The honest proposal over the same id verifies.
    /// Kill: remove the id check from `verify_signed_proposal` and the mismatched proposal
    /// verifies.
    #[test]
    fn a_proposal_whose_id_is_not_the_hash_of_its_bytes_is_invalid_and_is_not_signed() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([25u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);

                let honest = HkProposal::new(
                    HkHeight::new(7),
                    Round::new(0),
                    crate::HkValue::new(Bytes::from_static(b"the bytes")),
                    Round::Nil,
                    addr,
                );
                let mut mismatched_value = crate::HkValue::new(Bytes::from_static(b"other bytes"));
                mismatched_value.id = honest.value.id();
                let mismatched =
                    HkProposal::new(HkHeight::new(7), Round::new(0), mismatched_value, Round::Nil, addr);

                // Signed with the proposer's own key over these sign-bytes.
                let sig = provider.sign(&mismatched.to_sign_bytes()).expect("sign");
                assert!(
                    hashsig_scheme::verify(&mismatched.to_sign_bytes(), &sig, &pk),
                    "the raw signature verifies"
                );
                assert!(
                    !provider.verify_signed_proposal(&mismatched, &sig, &pk).await.unwrap().is_valid(),
                    "the proposal does not"
                );
                assert!(
                    provider.sign_proposal(mismatched.clone()).await.is_err(),
                    "and this node does not sign one"
                );

                let signed = provider.sign_proposal(honest.clone()).await.expect("sign the honest one");
                assert!(provider
                    .verify_signed_proposal(&honest, &signed.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
            });
        });
    }

    /// v0.19.13: a vote or a proposal this provider has signed at a height is signed once. The
    /// same request again is answered with the same signature, which verifies, and no further
    /// one-time leaf is spent; the next step of the round, and the same value proposed in a
    /// later round, are signed on a leaf of their own. Caught mutant: sign every request anew
    /// and the second request spends a second leaf.
    #[test]
    fn a_request_signed_before_at_this_height_gets_the_same_signature_and_spends_no_leaf() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([26u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let start = provider.private_key().remaining();

                // A proposal is signed once, and the kept signature verifies.
                let value = crate::HkValue::new(Bytes::from_static(b"txs"));
                let proposal =
                    HkProposal::new(HkHeight::new(7), Round::new(0), value.clone(), Round::Nil, addr);
                let p1 = provider.sign_proposal(proposal.clone()).await.expect("sign proposal");
                let p2 = provider.sign_proposal(proposal.clone()).await.expect("sign proposal again");
                assert_eq!(p2.signature, p1.signature);
                assert_eq!(provider.private_key().remaining(), start - 1);
                assert!(provider
                    .verify_signed_proposal(&proposal, &p2.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());

                let prevote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let first = provider.sign_vote(prevote.clone()).await.expect("sign");
                assert_eq!(provider.private_key().remaining(), start - 2);
                let again = provider.sign_vote(prevote.clone()).await.expect("sign again");
                assert_eq!(again.signature, first.signature, "the same signature");
                assert_eq!(provider.private_key().remaining(), start - 2, "and no further leaf");
                assert!(provider
                    .verify_signed_vote(&prevote, &again.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());

                // The next step of the same round has a leaf of its own.
                let precommit = HkVote::new_precommit(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let other = provider.sign_vote(precommit.clone()).await.expect("sign");
                assert_ne!(other.signature, first.signature);
                assert_eq!(provider.private_key().remaining(), start - 3);
                assert!(provider
                    .verify_signed_vote(&precommit, &other.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());

                // The same value proposed in a later round is another proposal.
                let later = HkProposal::new(HkHeight::new(7), Round::new(1), value, Round::new(0), addr);
                let p3 = provider.sign_proposal(later.clone()).await.expect("sign the later round's");
                assert_ne!(p3.signature, p1.signature);
                assert_eq!(provider.private_key().remaining(), start - 4);
                assert!(provider
                    .verify_signed_proposal(&later, &p3.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());

                // What was signed earlier in the height is still answered, without a leaf.
                let p4 = provider.sign_proposal(proposal.clone()).await.expect("the kept proposal");
                assert_eq!(p4.signature, p1.signature);
                assert_eq!(provider.private_key().remaining(), start - 4);
            });
        });
    }

    /// v0.19.13: the signatures kept for reuse are those of the newest height signed for.
    /// v0.19.14: a request of an earlier height is not signed at all and spends no leaf, and
    /// the newer height's signatures stay kept through it.
    /// Caught mutant: take the sign record out of `sign_once` and the two `is_err` assertions
    /// that follow fail.
    #[test]
    fn signatures_are_kept_for_the_newest_height_signed_for() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([27u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let start = provider.private_key().remaining();

                let at_seven = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let at_eight = HkVote::new_prevote(HkHeight::new(8), Round::new(0), NilOrVal::Nil, addr);
                provider.sign_vote(at_seven.clone()).await.expect("sign");
                let eight = provider.sign_vote(at_eight.clone()).await.expect("sign");
                assert_eq!(provider.private_key().remaining(), start - 2);

                // The newer height's vote is kept.
                let eight_again = provider.sign_vote(at_eight.clone()).await.expect("sign");
                assert_eq!(eight_again.signature, eight.signature);
                assert_eq!(provider.private_key().remaining(), start - 2);

                // The earlier height is behind this seat: the vote it signed there is not
                // signed again, and no other vote is signed there either.
                assert!(provider.sign_vote(at_seven.clone()).await.is_err());
                let other_at_seven =
                    HkVote::new_precommit(HkHeight::new(7), Round::new(3), NilOrVal::Nil, addr);
                assert!(provider.sign_vote(other_at_seven).await.is_err());
                assert_eq!(provider.private_key().remaining(), start - 2, "no leaf is spent on a refusal");

                // And the newer height's signatures are kept as they were.
                let eight_once_more = provider.sign_vote(at_eight.clone()).await.expect("sign");
                assert_eq!(eight_once_more.signature, eight.signature);
                assert_eq!(provider.private_key().remaining(), start - 2);
                assert!(provider
                    .verify_signed_vote(&at_eight, &eight_once_more.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
            });
        });
    }

    /// v0.19.13: the store of kept signatures is bounded. Past the bound the oldest entry makes
    /// room and the newer ones are still answered; an earlier height is neither answered nor
    /// kept; a later height empties the store.
    #[test]
    fn signatures_kept_for_one_height_are_bounded() {
        let item = |i: usize| SignedItem::Vote(i.to_le_bytes().to_vec());
        let sig = |i: usize| HkSig(i.to_le_bytes().to_vec());
        let mut store = SignedAtHeight::new();
        for i in 0..SIGNED_AT_HEIGHT_MAX + 10 {
            assert!(store.kept(5, &item(i)).is_none());
            store.keep(5, item(i), sig(i));
            assert!(store.sigs.len() <= SIGNED_AT_HEIGHT_MAX);
            assert_eq!(store.sigs.len(), store.order.len());
        }
        assert_eq!(store.sigs.len(), SIGNED_AT_HEIGHT_MAX);
        for i in 0..10 {
            assert!(store.kept(5, &item(i)).is_none(), "the oldest entries made room");
        }
        let newest = SIGNED_AT_HEIGHT_MAX + 9;
        assert_eq!(store.kept(5, &item(newest)), Some(sig(newest)));
        assert_eq!(store.kept(5, &item(10)), Some(sig(10)), "the oldest entry still kept");

        // A kept item is not replaced.
        store.keep(5, item(newest), sig(0));
        assert_eq!(store.kept(5, &item(newest)), Some(sig(newest)));
        assert_eq!(store.sigs.len(), SIGNED_AT_HEIGHT_MAX);

        // An earlier height is neither answered nor kept.
        assert!(store.kept(4, &item(newest)).is_none());
        store.keep(4, item(0), sig(0));
        assert_eq!(store.sigs.len(), SIGNED_AT_HEIGHT_MAX);
        assert!(store.kept(5, &item(0)).is_none());

        // A later height empties the store and becomes its height.
        assert!(store.kept(6, &item(newest)).is_none());
        assert!(store.sigs.is_empty() && store.order.is_empty());
        store.keep(6, item(1), sig(1));
        assert_eq!(store.kept(6, &item(1)), Some(sig(1)));
        assert!(store.kept(5, &item(1)).is_none(), "an earlier height than the store's");
    }

    /// A directory of its own for signer state files, removed with everything in it when the
    /// test ends.
    struct TempHome(std::path::PathBuf);

    impl TempHome {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("hk-provider-test-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("a directory for the test's signer state");
            Self(dir)
        }

        fn file(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// v0.19.13: the kept signatures belong to the operational key that made them. When a
    /// rotation puts another key in the provider's handle, a request already signed at this
    /// height is signed anew under the new key, and that signature is the one kept from then
    /// on. Caught mutant: answer from the store without following the live key and the second request
    /// gets the first key's signature back.
    #[test]
    fn signatures_kept_for_reuse_are_dropped_when_the_operational_key_changes() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("rotation");
                let sk = HkPriv::from_seed([28u8; 32]);
                let old_pk = sk.public();
                let addr = address_of(&old_pk);
                let provider = HkSigningProvider::new(sk);
                let vote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let before = provider.sign_vote(vote.clone()).await.expect("sign");
                assert!(provider
                    .verify_signed_vote(&vote, &before.signature, &old_pk)
                    .await
                    .unwrap()
                    .is_valid());

                // The rotation: the same handle signs with another tree from here.
                let new_pk = provider.private_key().rotate_to([29u8; 32], home.file("epoch-1.bin"));
                assert_ne!(new_pk, old_pk);
                let fresh = provider.private_key().remaining();

                let after = provider.sign_vote(vote.clone()).await.expect("sign under the new key");
                assert_ne!(after.signature, before.signature, "a signature of the new key");
                assert!(provider
                    .verify_signed_vote(&vote, &after.signature, &new_pk)
                    .await
                    .unwrap()
                    .is_valid());
                assert!(!provider
                    .verify_signed_vote(&vote, &after.signature, &old_pk)
                    .await
                    .unwrap()
                    .is_valid());
                assert_eq!(provider.private_key().remaining(), fresh - 1, "one leaf of the new key");

                // And that signature is the one kept now.
                let again = provider.sign_vote(vote.clone()).await.expect("sign");
                assert_eq!(again.signature, after.signature);
                assert_eq!(provider.private_key().remaining(), fresh - 1);
            });
        });
    }

    /// v0.19.13: a request that cannot be signed keeps nothing. A signer that is used up
    /// answers every request with an error and the store stays empty; once a rotation has put
    /// a fresh key in the handle, a later height is signed, and kept.
    #[test]
    fn a_request_that_cannot_be_signed_keeps_nothing_and_a_later_height_signs() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("used-up");
                // A state file that is not this key's record: the attach holds the tree used up.
                let state = home.file("consensus_state.bin");
                std::fs::write(&state, b"not a signer state").unwrap();
                let sk = HkPriv::from_seed([30u8; 32]).into_persistent(state);
                assert_eq!(sk.remaining(), 0, "the signer is used up");
                let addr = address_of(&sk.public());
                let provider = HkSigningProvider::new(sk);

                let at_seven = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                assert!(provider.sign_vote(at_seven.clone()).await.is_err());
                assert!(provider.sign_vote(at_seven.clone()).await.is_err(), "and the same request again");
                // A proposal of the next round (this provider was asked for a vote in round
                // 0): the record allows it, and the used-up tree cannot sign it.
                let proposal = HkProposal::new(
                    HkHeight::new(7),
                    Round::new(1),
                    crate::HkValue::new(Bytes::from_static(b"txs")),
                    Round::Nil,
                    addr,
                );
                assert!(provider.sign_proposal(proposal).await.is_err());
                assert_eq!(provider.record().stands_at(), (7, 2), "both requests have their place in the record");
                {
                    let store = provider.signed.lock().unwrap();
                    assert!(store.sigs.is_empty() && store.order.is_empty(), "nothing is kept");
                }

                // A rotation puts a fresh key in the handle: a later height is signed, and kept.
                let new_pk = provider.private_key().rotate_to([31u8; 32], home.file("epoch-1.bin"));
                let fresh = provider.private_key().remaining();
                assert!(fresh > 0);
                let at_eight = HkVote::new_prevote(HkHeight::new(8), Round::new(0), NilOrVal::Nil, addr);
                let signed = provider.sign_vote(at_eight.clone()).await.expect("a later height signs");
                assert!(provider
                    .verify_signed_vote(&at_eight, &signed.signature, &new_pk)
                    .await
                    .unwrap()
                    .is_valid());
                let again = provider.sign_vote(at_eight.clone()).await.expect("sign");
                assert_eq!(again.signature, signed.signature);
                assert_eq!(provider.private_key().remaining(), fresh - 1);
            });
        });
    }

    /// v0.19.13: proposals that differ in one field are different proposals: at the store's
    /// item each of the five fields alone makes another item. v0.19.14: a seat signs one
    /// proposal in a round, so through the provider a second proposal for a round it has
    /// proposed in (another proof-of-lock round, another value, another proposer) is not
    /// signed and spends no leaf, while the proposal of a later round is signed on a leaf of
    /// its own and both signed ones are kept.
    /// Caught mutant: name a proposal in the sign record by its round alone and the three
    /// `is_err` assertions fail.
    #[test]
    fn a_second_proposal_in_a_round_is_not_signed_and_a_later_round_is() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([32u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let other_addr = HkAddress::new([9u8; 20]);
                assert!(other_addr != addr);
                let provider = HkSigningProvider::new(sk);
                let start = provider.private_key().remaining();

                let height = HkHeight::new(7);
                let value = crate::HkValue::new(Bytes::from_static(b"txs"));
                let same_len = crate::HkValue::new(Bytes::from_static(b"TXS"));
                let base = HkProposal::new(height, Round::new(1), value.clone(), Round::new(0), addr);
                let same_round = [
                    HkProposal::new(height, Round::new(1), value.clone(), Round::Nil, addr),
                    HkProposal::new(height, Round::new(1), same_len, Round::new(0), addr),
                    HkProposal::new(height, Round::new(1), value.clone(), Round::new(0), other_addr),
                ];
                let later = HkProposal::new(height, Round::new(2), value.clone(), Round::new(0), addr);

                let first = provider.sign_proposal(base.clone()).await.expect("sign");
                assert_eq!(provider.private_key().remaining(), start - 1);
                for (i, proposal) in same_round.iter().enumerate() {
                    assert!(
                        provider.sign_proposal(proposal.clone()).await.is_err(),
                        "variant {i}: a second proposal of the round is not signed"
                    );
                    assert_eq!(provider.private_key().remaining(), start - 1, "variant {i}: no leaf is spent");
                }

                let second = provider.sign_proposal(later.clone()).await.expect("the later round is signed");
                assert_ne!(second.signature, first.signature);
                assert!(provider
                    .verify_signed_proposal(&later, &second.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
                assert_eq!(provider.private_key().remaining(), start - 2);

                // Both are kept: asked again, each gets its signature back and no leaf is spent.
                let again = provider.sign_proposal(base.clone()).await.expect("sign");
                assert_eq!(again.signature, first.signature);
                let again = provider.sign_proposal(later.clone()).await.expect("sign");
                assert_eq!(again.signature, second.signature);
                assert_eq!(provider.private_key().remaining(), start - 2);
            });
        });

        // The store's item: each field alone makes another item.
        let item = |round: i64, pol_round: i64, id: u8, value_len: u64, proposer: u8| SignedItem::Proposal {
            round,
            pol_round,
            value_id: HkValueId::new([id; 32]),
            value_len,
            proposer: HkAddress::new([proposer; 20]),
        };
        let base = item(1, 0, 5, 3, 7);
        let others = [
            item(2, 0, 5, 3, 7),
            item(1, -1, 5, 3, 7),
            item(1, 0, 6, 3, 7),
            item(1, 0, 5, 4, 7),
            item(1, 0, 5, 3, 8),
        ];
        let mut store = SignedAtHeight::new();
        store.keep(0, base.clone(), HkSig(vec![1]));
        assert_eq!(store.kept(0, &base), Some(HkSig(vec![1])));
        for (i, other) in others.iter().enumerate() {
            assert!(store.kept(0, other).is_none(), "item {i} differs in one field");
        }
    }

    /// v0.19.14: a seat signs one vote of a type in a round. A second, different vote for a
    /// round and type this provider has signed in is not signed, whatever the vote says, and
    /// spends no leaf; neither is a vote for a round it has moved past. The votes it did sign
    /// are still answered.
    /// Caught mutant: take `record.admit` out of `sign_once` and the first `is_err` assertion
    /// fails.
    #[test]
    fn a_second_vote_in_a_round_and_step_is_not_signed() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([33u8; 32]);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let start = provider.private_key().remaining();
                let h = HkHeight::new(9);
                let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
                let w = crate::HkValue::new(Bytes::from_static(b"W")).id();

                let prevote_v = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
                let signed = provider.sign_vote(prevote_v.clone()).await.expect("the first prevote");
                assert!(provider.sign_vote(HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr)).await.is_err());
                assert!(provider
                    .sign_vote(HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(w), addr))
                    .await
                    .is_err());
                let precommit_v = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
                provider.sign_vote(precommit_v.clone()).await.expect("the precommit of the round");
                assert!(provider
                    .sign_vote(HkVote::new_precommit(h, Round::new(0), NilOrVal::Nil, addr))
                    .await
                    .is_err());
                assert_eq!(provider.private_key().remaining(), start - 2, "the refusals spent no leaf");

                // Round 2 is entered; round 1, passed over, gets no vote any more.
                provider
                    .sign_vote(HkVote::new_prevote(h, Round::new(2), NilOrVal::Nil, addr))
                    .await
                    .expect("a later round");
                assert!(provider
                    .sign_vote(HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, addr))
                    .await
                    .is_err());
                assert_eq!(provider.private_key().remaining(), start - 3);

                // The first prevote is still answered, with the signature made then.
                let again = provider.sign_vote(prevote_v.clone()).await.expect("the same vote");
                assert_eq!(again.signature, signed.signature);
                assert!(provider.verify_signed_vote(&prevote_v, &again.signature, &pk).await.unwrap().is_valid());
                assert_eq!(provider.private_key().remaining(), start - 3);
            });
        });
    }

    /// v0.19.14: the record outlives the provider. A second provider on the same record file
    /// (a node that was stopped and started) signs the vote the first one signed, on a leaf of
    /// its own, and no other vote for that round and type; it holds a precommit for a value
    /// until it has signed that precommit again; and a height the node decided is behind it
    /// for good.
    /// Caught mutant: build the second provider with `new` and its first `is_err` assertion
    /// fails.
    #[test]
    fn a_provider_started_again_holds_to_what_the_seat_signed() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("sign-record");
                let seat = sign_record::seat_id(&[1u8; 32], b"seat");
                let h = HkHeight::new(21);
                let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
                let key = || HkPriv::from_seed([34u8; 32]).into_persistent(home.file("consensus_state.bin"));
                let record = || SignRecord::open(home.file("sign_record.bin"), seat).expect("the record opens");

                let first = HkSigningProvider::with_record(key(), record());
                let pk = first.private_key().public();
                let addr = address_of(&pk);
                let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
                let precommit = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
                let s1 = first.sign_vote(prevote.clone()).await.expect("sign");
                first.sign_vote(precommit.clone()).await.expect("sign");
                drop(first);

                // The node is started again and remembers nothing of the height.
                let second = HkSigningProvider::with_record(key(), record());
                let left = second.private_key().remaining();
                assert!(second.sign_vote(HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr)).await.is_err());
                assert!(second.sign_vote(HkVote::new_precommit(h, Round::new(0), NilOrVal::Nil, addr)).await.is_err());
                // A new round is not entered while the precommit for V is not rebuilt.
                let next_round = HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, addr);
                assert!(second.sign_vote(next_round.clone()).await.is_err());
                assert_eq!(second.private_key().remaining(), left, "the refusals spent no leaf");

                // Rebuilding the height signs the same votes again, each on a new leaf.
                let s2 = second.sign_vote(prevote.clone()).await.expect("the same prevote");
                assert_ne!(s2.signature, s1.signature, "a new leaf: the first signature was not kept in memory");
                assert!(second.verify_signed_vote(&prevote, &s2.signature, &pk).await.unwrap().is_valid());
                assert!(second.sign_vote(next_round.clone()).await.is_err(), "the lock is still not rebuilt");
                second.sign_vote(precommit.clone()).await.expect("the same precommit");
                second.sign_vote(next_round.clone()).await.expect("now the height goes on");
                assert_eq!(second.private_key().remaining(), left - 3);

                // The height is decided: nothing more is signed for it, by this provider or the next.
                second.record().close_height(h.as_u64());
                assert!(second.sign_vote(prevote.clone()).await.is_err());
                drop(second);
                let third = HkSigningProvider::with_record(key(), record());
                assert!(third.sign_vote(prevote.clone()).await.is_err());
                assert!(third.sign_vote(HkVote::new_prevote(h, Round::new(5), NilOrVal::Nil, addr)).await.is_err());
                third
                    .sign_vote(HkVote::new_prevote(HkHeight::new(22), Round::new(0), NilOrVal::Nil, addr))
                    .await
                    .expect("the next height is signed");
            });
        });
    }

    /// v0.19.14: a vote or a proposal that names no round is not signed.
    #[test]
    fn a_message_without_a_round_is_not_signed() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let sk = HkPriv::from_seed([35u8; 32]);
                let addr = address_of(&sk.public());
                let provider = HkSigningProvider::new(sk);
                let start = provider.private_key().remaining();
                let vote = HkVote::new_prevote(HkHeight::new(3), Round::Nil, NilOrVal::Nil, addr);
                assert!(provider.sign_vote(vote).await.is_err());
                let proposal = HkProposal::new(
                    HkHeight::new(3),
                    Round::Nil,
                    crate::HkValue::new(Bytes::from_static(b"txs")),
                    Round::Nil,
                    addr,
                );
                assert!(provider.sign_proposal(proposal).await.is_err());
                assert_eq!(provider.private_key().remaining(), start);
            });
        });
    }

    /// The state file of a tree of `seed` after its first signature (the record at leaf 1),
    /// written at `state` through a handle of its own.
    fn write_state_at_leaf_one(seed: [u8; 32], state: &std::path::Path) {
        let writer = HkPriv::from_seed(seed).into_persistent(state.to_path_buf());
        writer.sign(b"the first signature of the tree").expect("the writer signs");
    }

    /// A request that arrives while the key handle holds no tree is answered with a refusal,
    /// never a panic: a vote, a proposal, a proposal part, a vote extension and a raw signing
    /// call each end in an error. No leaf is spent and the sign record gives no place. Once a
    /// tree is attached to the handle the same provider signs the same vote, and the signature
    /// verifies under the tree's key.
    /// Caught mutant: sign with a tree the handle does not hold and the first assertion
    /// fails; ask the sign record before the handle and the record stands at (7, 2).
    #[test]
    fn a_request_while_no_tree_is_attached_is_refused_and_takes_no_place() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("no-tree");
                let seed = [36u8; 32];
                let sk = HkPriv::from_seed_unattached(seed);
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                assert!(!provider.private_key().tree_attached());

                let vote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let proposal = HkProposal::new(
                    HkHeight::new(7),
                    Round::new(1),
                    crate::HkValue::new(Bytes::from_static(b"txs")),
                    Round::Nil,
                    addr,
                );
                assert!(provider.sign_vote(vote.clone()).await.is_err());
                assert!(provider.sign_proposal(proposal).await.is_err());
                let part = HkProposalPart::TxBatch(Bytes::from_static(b"a chunk"));
                assert!(provider.sign_proposal_part(part).await.is_err());
                assert!(provider.sign_vote_extension(Bytes::from_static(b"ext")).await.is_err());
                assert!(provider.sign(b"raw bytes").is_err());
                assert_eq!(provider.record().stands_at(), (0, 0), "a refused request takes no place in the sign record");
                assert_eq!((provider.private_key().used(), provider.private_key().remaining()), (0, 0));

                // A tree is attached to the handle: the same provider signs the same vote.
                let state = home.file("consensus_state.bin");
                write_state_at_leaf_one(seed, &state);
                let outcome = provider.private_key().attach_tree(seed, 0, state, &pk).expect("the key is the registered one");
                assert_eq!(outcome, AttachOutcome::Resumed { position: 1 });
                let signed = provider.sign_vote(vote.clone()).await.expect("the attached tree signs");
                assert!(provider.verify_signed_vote(&vote, &signed.signature, &pk).await.unwrap().is_valid());
                assert_eq!(provider.record().stands_at(), (7, 1));
                assert_eq!(provider.private_key().used(), 2);
            });
        });
    }

    /// While a hold stands on the key, the provider signs nothing: a vote it signed before the
    /// hold is not answered from the store of kept signatures, a new vote and a proposal part
    /// are refused, the sign record gives no place, the key's position does not move and its
    /// state file is not written. When the hold is lifted the provider signs again, and what it
    /// then answers verifies under the key.
    /// Caught mutant: answer from the store before the handle is asked and the first refusal
    /// is a signature; leave the hold out of the handle's signing and the proposal part is
    /// signed on a leaf.
    #[test]
    fn while_a_hold_stands_nothing_is_signed_no_leaf_is_spent_and_no_kept_signature_is_answered() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("held");
                let seed = [37u8; 32];
                let state = home.file("consensus_state.bin");
                let sk = HkPriv::from_seed(seed).into_persistent(state.clone());
                let pk = sk.public();
                let addr = address_of(&pk);
                let provider = HkSigningProvider::new(sk);
                let vote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                provider.sign_vote(vote.clone()).await.expect("sign");
                assert_eq!(provider.private_key().used(), 1);
                assert_eq!(provider.record().stands_at(), (7, 1));
                let written = std::fs::read(&state).unwrap();

                // The key that is expected for this seat is not this tree's: the key is held.
                let other_key = HkPub(vec![7u8; hk_crypto::hashsig::CONSENSUS_PK_LEN]);
                assert!(provider.private_key().attach_tree(seed, 0, state.clone(), &other_key).is_err());
                assert_eq!(provider.private_key().hold(), Hold::KeyNotRegistered { epoch: 0 });

                assert!(provider.sign_vote(vote.clone()).await.is_err(), "the kept signature is not answered");
                let precommit = HkVote::new_precommit(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                assert!(provider.sign_vote(precommit.clone()).await.is_err());
                let part = HkProposalPart::TxBatch(Bytes::from_static(b"a chunk"));
                assert!(provider.sign_proposal_part(part).await.is_err());
                assert_eq!(provider.record().stands_at(), (7, 1), "a refused request takes no place in the sign record");
                assert_eq!(provider.private_key().used(), 1, "the position does not move");
                assert_eq!(std::fs::read(&state).unwrap(), written, "the state file is not written");

                // The expected key is this tree's: the hold is lifted and the provider signs.
                let outcome = provider.private_key().attach_tree(seed, 0, state.clone(), &pk).expect("the registered key");
                assert_eq!(outcome, AttachOutcome::Resumed { position: 1 });
                assert_eq!(provider.private_key().hold(), Hold::None);
                let signed = provider.sign_vote(precommit.clone()).await.expect("the key signs again");
                assert!(provider.verify_signed_vote(&precommit, &signed.signature, &pk).await.unwrap().is_valid());
                assert_eq!(provider.private_key().used(), 2);
                let again = provider.sign_vote(vote.clone()).await.expect("the vote of before the hold");
                assert!(provider.verify_signed_vote(&vote, &again.signature, &pk).await.unwrap().is_valid());
            });
        });
    }

    /// The line for a request without a signature names its cause, and each cause has its own
    /// line and its own rate limiter: a tree that is used up; a key that is held because its
    /// state file cannot be read (with the file, the reason and the epoch); a key that is not
    /// the registered one; a handle without a tree; a state file that could not be written
    /// (with the file, the write's error, the temp file and the leaves that remain). The line
    /// of a used-up tree names what a running node does: it issues the certificate for its
    /// next key by itself, the request file asks for it, the offline command is for a node
    /// that is stopped, and a seat with a usable reserve signs on from it. The line of a state
    /// file that could not be written while no leaf remains names the record of a used-up
    /// tree, and does not say that this key signs again. And a
    /// state write that really fails is that last cause through the provider: the request ends
    /// in an error, no leaf is spent, and signing starts again by itself when the file can be
    /// written.
    /// Caught mutant: log every cause with the used-up text and the five lines are one; answer
    /// a failed write as a used-up tree and the cause is `UsedUp`.
    #[test]
    fn the_line_names_why_the_live_key_gave_no_signature() {
        let path = std::path::PathBuf::from("home").join("consensus_state.bin");
        let path_text = path.display().to_string();
        let tmp_text = path.with_extension("tmp").display().to_string();
        let held = NoSignature::NotReadable { epoch: 3, path: path.clone(), reason: "it cannot be opened".to_string() };
        let unwritten = NoSignature::StateNotWritten { path: path.clone(), error: "no space left".to_string() };
        let causes = [
            NoSignature::UsedUp,
            held.clone(),
            NoSignature::KeyNotRegistered { epoch: 3 },
            NoSignature::NoTree,
            unwritten.clone(),
            NoSignature::KeyState,
        ];

        // A used-up tree: the node issues by itself, the request file asks for it, the offline
        // command is for a stopped node, and a seat with a reserve signs on from it.
        let line = no_signature_line(&NoSignature::UsedUp, 0);
        for needle in [
            "EXHAUSTED",
            "signs on from that reserve",
            "issues the certificate for its next key by itself",
            "rotate.request",
            "`hk-node issue-rotation <HOME>` is the offline command for a home whose node is stopped",
            "refused while a node runs on the home",
        ] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        assert!(!line.contains("observer"), "{line}");
        let line = no_signature_line(&held, 0);
        for needle in ["is held", "cannot be read", "it cannot be opened", "epoch 3", path_text.as_str()] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        let line = no_signature_line(&NoSignature::KeyNotRegistered { epoch: 3 }, 0);
        assert!(line.contains("is not the key this node derives") && line.contains("epoch 3"), "{line}");
        assert!(no_signature_line(&NoSignature::NoTree, 0).contains("no signer tree is attached"));
        let line = no_signature_line(&unwritten, 31);
        for needle in ["could not be written", "no space left", "31 leaves remain", path_text.as_str(), tmp_text.as_str()] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        // The same cause with no leaf left: what could not be written is the record of a
        // used-up tree, and the line does not say that this key signs again.
        let line = no_signature_line(&unwritten, 0);
        for needle in [
            "could not be written with the record of a used-up tree",
            "no space left",
            "no ordinary leaf of this key remains",
            "signs on from that reserve",
            path_text.as_str(),
            tmp_text.as_str(),
        ] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        assert!(!line.contains("signing starts again by itself") && !line.contains("leaves remain"), "{line}");
        for (i, a) in causes.iter().enumerate() {
            for b in &causes[i + 1..] {
                assert_ne!(no_signature_line(a, 5), no_signature_line(b, 5), "{a:?} and {b:?} share a line");
                assert!(!std::ptr::eq(attempts_of(a), attempts_of(b)), "{a:?} and {b:?} share a rate limiter");
            }
        }

        // A state write that fails, through the provider.
        on_big_stack(|| {
            let home = TempHome::new("unwritten");
            let folder = home.file("state");
            std::fs::create_dir_all(&folder).unwrap();
            let state = folder.join("consensus_state.bin");
            let sk = HkPriv::from_seed([38u8; 32]).into_persistent(state.clone());
            let provider = HkSigningProvider::new(sk);
            provider.sign(b"first").expect("sign");
            let left = provider.private_key().remaining();

            std::fs::remove_dir_all(&folder).unwrap();
            assert!(provider.sign(b"second").is_err());
            match provider.private_key().sign_or_cause(b"second") {
                Err(cause @ NoSignature::StateNotWritten { .. }) => {
                    let line = no_signature_line(&cause, left);
                    assert!(line.contains("could not be written"), "{line}");
                    assert!(line.contains(&state.display().to_string()), "{line}");
                    assert!(line.contains(&format!("{left} leaves remain")), "{line}");
                }
                other => panic!("a state write into a missing folder: {other:?}"),
            }
            assert_eq!(provider.private_key().remaining(), left, "no leaf is spent");

            std::fs::create_dir_all(&folder).unwrap();
            provider.sign(b"second").expect("signing starts again by itself");
            assert_eq!(provider.private_key().remaining(), left - 1);
        });
    }

    /// A sign record that was read from its file, so it is not a new record: it stands at
    /// height 6 and holds no place.
    fn record_read_from_its_file(home: &TempHome) -> SignRecord {
        let seat = sign_record::seat_id(&[1u8; 32], b"seat");
        let path = home.file("sign_record.bin");
        SignRecord::open(path.clone(), seat)
            .expect("no file: a new record")
            .close_height_durably(5)
            .expect("the record is written");
        let record = SignRecord::open(path, seat).expect("the record reads back");
        assert_eq!(record.stands_at(), (6, 0));
        assert!(!record.starts_new_at(6) && !record.starts_new_at(8));
        record
    }

    /// The signature of a second holder of a seat's key over `vote`.
    fn signed_elsewhere(holder: &HkPriv, vote: &HkVote) -> HkSig {
        holder.sign(&vote.to_sign_bytes()).expect("the second holder signs")
    }

    /// The position in the header of the signer state file at `path`.
    fn state_header(path: &std::path::Path) -> u64 {
        let record = std::fs::read(path).unwrap();
        u64::from_le_bytes(record[..8].try_into().unwrap())
    }

    /// The evidence place: a vote or a proposal that carries this seat's address and
    /// verifies under this seat's own current key hands its leaf number to the key handle.
    /// The seat's own signatures coming back count nothing and move nothing. A signature that
    /// does not verify, a vote of another seat's address (though it verifies under this
    /// seat's key), and a vote of this seat's address under another key change nothing. A
    /// vote of a second holder of the key from leaf 300, with this node at leaf 1, is counted
    /// once as a leaf not reached, at its height, and the floor binds at once: this node's
    /// next signature uses leaf 301. Nothing else changes: no hold is set, the state file is
    /// not written by the evidence, and what was kept is still answered. The batch path and a
    /// proposal are evidence places too, each counted once.
    /// Caught mutant: take the evidence before the verify and the bad signature raises the
    /// floor; drop the address compare and the other seat's vote is counted; drop the key
    /// from the routing and the stranger's vote raises the floor; leave the batch path out
    /// and the count after the batch is 1.
    #[test]
    fn a_verified_signature_of_this_seats_own_key_from_a_leaf_not_reached_binds_the_floor_and_is_counted_once() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("evidence");
                let seed = [39u8; 32];
                let state = home.file("consensus_state.bin");
                let sk = HkPriv::from_seed(seed).into_persistent(state.clone());
                let pk = sk.public();
                let provider = HkSigningProvider::with_record(sk, record_read_from_its_file(&home));
                let addr = provider.address();
                assert_eq!(addr, address_of(&pk));
                let key = provider.private_key();
                let h = HkHeight::new(8);
                let v = crate::HkValue::new(Bytes::from_static(b"V")).id();

                // The seat's own signature coming back.
                let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
                let own = provider.sign_vote(prevote.clone()).await.expect("sign");
                assert_eq!(leaf_index(&own.signature.0), Some(0));
                for _ in 0..3 {
                    assert!(provider.verify_signed_vote(&prevote, &own.signature, &pk).await.unwrap().is_valid());
                }
                assert_eq!(provider.alarm_counts(), AlarmCounts::default(), "the seat's own signature counts nothing");
                assert_eq!((key.used(), key.position()), (1, Some(1)), "and moves nothing");

                // A second holder of the key, standing at leaf 300.
                let twin = HkPriv::from_seed(seed);
                twin.own_evidence(&pk, 299);
                let elsewhere = HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, addr);
                let sig = signed_elsewhere(&twin, &elsewhere);
                assert_eq!(leaf_index(&sig.0), Some(300));

                // What is no evidence: a signature that does not verify; a vote of another
                // seat's address; a vote of this seat's address under another key.
                let mut bad = sig.clone();
                bad.0[100] ^= 1;
                assert!(!provider.verify_signed_vote(&elsewhere, &bad, &pk).await.unwrap().is_valid());
                let of_another_seat = HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, HkAddress::new([9u8; 20]));
                let other_sig = signed_elsewhere(&twin, &of_another_seat);
                assert_eq!(leaf_index(&other_sig.0), Some(301));
                assert!(provider.verify_signed_vote(&of_another_seat, &other_sig, &pk).await.unwrap().is_valid());
                let stranger = HkPriv::from_seed([40u8; 32]);
                let stranger_pk = stranger.public();
                stranger.own_evidence(&stranger_pk, 499);
                let stranger_sig = signed_elsewhere(&stranger, &elsewhere);
                assert_eq!(leaf_index(&stranger_sig.0), Some(500));
                assert!(provider.verify_signed_vote(&elsewhere, &stranger_sig, &stranger_pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts(), AlarmCounts::default(), "none of the three is counted");
                assert_eq!((key.used(), key.position()), (1, Some(1)), "and none moves the signer");

                // The evidence: counted once, and the floor binds at once.
                assert!(provider.verify_signed_vote(&elsewhere, &sig, &pk).await.unwrap().is_valid());
                let counted = provider.alarm_counts();
                assert_eq!(
                    counted,
                    AlarmCounts { leaf_alarms: 1, leaf_alarm_height: Some(8), twin_alarms: 0, twin_alarm_height: None }
                );
                assert_eq!((key.floor(), key.used(), key.position()), (301, 1, Some(301)));
                assert_eq!(key.remaining(), hk_crypto::hashsig::CONSENSUS_CAPACITY - 301);
                assert_eq!(key.hold(), Hold::None, "the alarm sets no hold");
                assert_eq!(state_header(&state), 1, "the evidence writes nothing");

                // This node's next signature uses the leaf at the floor, and counts nothing.
                let precommit = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
                let next = provider.sign_vote(precommit.clone()).await.expect("the seat signs on");
                assert_eq!(leaf_index(&next.signature.0), Some(301));
                assert_eq!(state_header(&state), 302);
                assert!(provider.verify_signed_vote(&precommit, &next.signature, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts(), counted, "its own signature from the floor counts nothing");
                // What this node signed before the raise is still answered: the tree is the same.
                let again = provider.sign_vote(prevote.clone()).await.expect("the kept vote");
                assert_eq!(again.signature, own.signature);
                assert_eq!(key.used(), 302);

                // The batch path: one more leaf not reached, among votes that count nothing.
                twin.own_evidence(&pk, 399);
                let later = HkVote::new_precommit(h, Round::new(1), NilOrVal::Nil, addr);
                let later_sig = signed_elsewhere(&twin, &later);
                assert_eq!(leaf_index(&later_sig.0), Some(400));
                let batch = vec![
                    (prevote.clone(), own.signature.clone(), pk.clone()),
                    (later.clone(), later_sig.clone(), pk.clone()),
                    (of_another_seat.clone(), other_sig.clone(), pk.clone()),
                    (elsewhere.clone(), bad.clone(), pk.clone()),
                ];
                assert_eq!(provider.verify_signed_votes_batch(&batch).await, Some(vec![true, true, true, false]));
                let counted = provider.alarm_counts();
                assert_eq!((counted.leaf_alarms, counted.twin_alarms), (2, 0));
                assert_eq!(key.position(), Some(401));

                // A proposal is an evidence place as well.
                twin.own_evidence(&pk, 599);
                let proposal = HkProposal::new(
                    h,
                    Round::new(2),
                    crate::HkValue::new(Bytes::from_static(b"txs")),
                    Round::Nil,
                    addr,
                );
                let proposal_sig = twin.sign(&proposal.to_sign_bytes()).expect("the second holder signs");
                assert_eq!(leaf_index(&proposal_sig.0), Some(600));
                assert!(provider.verify_signed_proposal(&proposal, &proposal_sig, &pk).await.unwrap().is_valid());
                let counted = provider.alarm_counts();
                assert_eq!((counted.leaf_alarms, counted.leaf_alarm_height, counted.twin_alarms), (3, Some(8), 0));
                assert_eq!((key.position(), key.used()), (Some(601), 302));
                assert_eq!(key.hold(), Hold::None);
            });
        });
    }

    /// A second signer that moves in step is counted, and the seat's own votes are not. This
    /// node has signed a prevote and a precommit in round 0 and a prevote in round 1 of
    /// height 8. A second holder of the key signs from the same leaves: another prevote for
    /// round 0 (a taken place, another message), a precommit for round 3 (a place the record
    /// does not hold) and a vote for height 9 (above the record). Each verifies under the
    /// seat's key, none is from a leaf this node has not reached, and each is counted once as
    /// another message. The seat's own three votes count nothing. A second proposal for a
    /// round this node proposed in is counted, the batch path counts too, and a vote of a
    /// height the record has closed is not told any more.
    /// Caught mutant: compare nothing when the place is free and the round-3 precommit is not
    /// counted; judge a closed height as "no message" and the last count rises; count the
    /// seat's own votes and the count after them is 6.
    #[test]
    fn a_second_signer_in_step_is_counted_and_the_seats_own_votes_are_not() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("in-step");
                let seed = [41u8; 32];
                let sk = HkPriv::from_seed(seed).into_persistent(home.file("consensus_state.bin"));
                let pk = sk.public();
                let provider = HkSigningProvider::with_record(sk, record_read_from_its_file(&home));
                let addr = provider.address();
                let key = provider.private_key();
                let h = HkHeight::new(8);
                let v = crate::HkValue::new(Bytes::from_static(b"V")).id();

                // This node's votes: leaves 0, 1 and 2.
                let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
                let precommit = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
                let next_round = HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, addr);
                let mut own = Vec::new();
                for vote in [&prevote, &precommit, &next_round] {
                    let signed = provider.sign_vote(vote.clone()).await.expect("sign");
                    own.push((vote.clone(), signed.signature));
                }
                assert_eq!(key.used(), 3);

                // The second holder, in step: the same leaves.
                let twin = HkPriv::from_seed(seed);
                let other_prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr);
                let sig0 = signed_elsewhere(&twin, &other_prevote);
                assert_eq!(leaf_index(&sig0.0), Some(0), "the very leaf this node used for its prevote");
                assert_ne!(sig0, own[0].1);
                assert!(provider.verify_signed_vote(&other_prevote, &sig0, &pk).await.unwrap().is_valid());
                assert_eq!(
                    provider.alarm_counts(),
                    AlarmCounts { leaf_alarms: 0, leaf_alarm_height: None, twin_alarms: 1, twin_alarm_height: Some(8) },
                    "another message at a taken place"
                );

                let unheld = HkVote::new_precommit(h, Round::new(3), NilOrVal::Nil, addr);
                let sig1 = signed_elsewhere(&twin, &unheld);
                assert_eq!(leaf_index(&sig1.0), Some(1));
                assert!(provider.verify_signed_vote(&unheld, &sig1, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts().twin_alarms, 2, "a place the record does not hold");

                let ahead = HkVote::new_prevote(HkHeight::new(9), Round::new(0), NilOrVal::Nil, addr);
                let sig2 = signed_elsewhere(&twin, &ahead);
                assert_eq!(leaf_index(&sig2.0), Some(2));
                assert!(provider.verify_signed_vote(&ahead, &sig2, &pk).await.unwrap().is_valid());
                let counted = provider.alarm_counts();
                assert_eq!((counted.twin_alarms, counted.twin_alarm_height), (3, Some(9)), "a height above the record's");

                // The seat's own votes coming back count nothing, and nothing has moved.
                for (vote, signature) in &own {
                    assert!(provider.verify_signed_vote(vote, signature, &pk).await.unwrap().is_valid());
                }
                assert_eq!(provider.alarm_counts(), counted);
                assert_eq!((counted.leaf_alarms, key.used(), key.position()), (0, 3, Some(3)));
                assert_eq!(key.hold(), Hold::None);

                // A second proposal for a round this node proposed in.
                let proposal =
                    HkProposal::new(h, Round::new(2), crate::HkValue::new(Bytes::from_static(b"txs")), Round::Nil, addr);
                let signed_proposal = provider.sign_proposal(proposal.clone()).await.expect("sign the proposal");
                assert_eq!(key.used(), 4);
                let other_proposal =
                    HkProposal::new(h, Round::new(2), crate::HkValue::new(Bytes::from_static(b"TXS")), Round::Nil, addr);
                let sig3 = twin.sign(&other_proposal.to_sign_bytes()).expect("the second holder signs");
                assert_eq!(leaf_index(&sig3.0), Some(3));
                assert!(provider.verify_signed_proposal(&other_proposal, &sig3, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts().twin_alarms, 4, "another proposal in a round this node proposed in");
                assert!(provider
                    .verify_signed_proposal(&proposal, &signed_proposal.signature, &pk)
                    .await
                    .unwrap()
                    .is_valid());
                assert_eq!(provider.alarm_counts().twin_alarms, 4, "its own proposal counts nothing");

                // The batch path counts the same way.
                let batch = vec![
                    (other_prevote.clone(), sig0.clone(), pk.clone()),
                    (own[0].0.clone(), own[0].1.clone(), pk.clone()),
                ];
                assert_eq!(provider.verify_signed_votes_batch(&batch).await, Some(vec![true, true]));
                assert_eq!(provider.alarm_counts().twin_alarms, 5);

                // The height is decided: what was signed there is no longer told.
                provider.record().close_height(8);
                assert!(provider.verify_signed_vote(&other_prevote, &sig0, &pk).await.unwrap().is_valid());
                assert!(provider.verify_signed_vote(&unheld, &sig1, &pk).await.unwrap().is_valid());
                let counted = provider.alarm_counts();
                assert_eq!((counted.leaf_alarms, counted.twin_alarms), (0, 5));
            });
        });
    }

    /// The alarm is quiet for the height at which a new sign record starts, and the floor
    /// rises there all the same. A provider on a new record (kept in memory), before its
    /// first place: a vote of a second holder from leaf 300 is not counted, and the signer
    /// stands at 301 afterwards. The record's first place is given at height 8: at that
    /// height neither a leaf not reached nor another message is counted, then and later. At
    /// height 9 both are counted.
    /// Caught mutant: count whatever the record's start and the first evidence is counted;
    /// skip the evidence itself while quiet and the signer still stands at leaf 0.
    #[test]
    fn the_alarm_is_quiet_for_the_height_at_which_a_new_sign_record_starts_and_the_floor_rises_all_the_same() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let seed = [42u8; 32];
                let sk = HkPriv::from_seed(seed);
                let pk = sk.public();
                let provider = HkSigningProvider::new(sk);
                let addr = provider.address();
                let key = provider.private_key();
                let (eight, nine) = (HkHeight::new(8), HkHeight::new(9));
                let w = crate::HkValue::new(Bytes::from_static(b"W")).id();

                // The second holder: one early signature from leaf 0, for a vote of height 9.
                let twin = HkPriv::from_seed(seed);
                let conflict_nine = HkVote::new_prevote(nine, Round::new(0), NilOrVal::Val(w), addr);
                let conflict_sig = signed_elsewhere(&twin, &conflict_nine);
                assert_eq!(leaf_index(&conflict_sig.0), Some(0));

                // Before the record's first place: quiet, and the floor rises.
                assert!(provider.record().starts_new_at(8));
                twin.own_evidence(&pk, 299);
                let early = HkVote::new_prevote(eight, Round::new(5), NilOrVal::Nil, addr);
                let early_sig = signed_elsewhere(&twin, &early);
                assert_eq!(leaf_index(&early_sig.0), Some(300));
                assert!(provider.verify_signed_vote(&early, &early_sig, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts(), AlarmCounts::default(), "quiet before the first place");
                assert_eq!((key.floor(), key.position()), (301, Some(301)), "the floor rises all the same");

                // The record starts at height 8.
                let own = HkVote::new_prevote(eight, Round::new(6), NilOrVal::Nil, addr);
                let signed = provider.sign_vote(own.clone()).await.expect("sign");
                assert_eq!(leaf_index(&signed.signature.0), Some(301));
                assert!(provider.record().starts_new_at(8) && !provider.record().starts_new_at(9));

                // Height 8: a leaf not reached is not counted, and neither is another message.
                twin.own_evidence(&pk, 399);
                let ahead = HkVote::new_precommit(eight, Round::new(6), NilOrVal::Nil, addr);
                let ahead_sig = signed_elsewhere(&twin, &ahead);
                assert_eq!(leaf_index(&ahead_sig.0), Some(400));
                assert!(provider.verify_signed_vote(&ahead, &ahead_sig, &pk).await.unwrap().is_valid());
                assert!(provider.verify_signed_vote(&early, &early_sig, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts(), AlarmCounts::default(), "quiet at the height the record starts at");
                assert_eq!(key.position(), Some(401));

                // Height 9: this node signs there, and both signs are counted.
                let own_nine = HkVote::new_prevote(nine, Round::new(0), NilOrVal::Nil, addr);
                let signed_nine = provider.sign_vote(own_nine.clone()).await.expect("sign");
                assert_eq!(leaf_index(&signed_nine.signature.0), Some(401));
                assert!(provider.verify_signed_vote(&conflict_nine, &conflict_sig, &pk).await.unwrap().is_valid());
                assert_eq!(
                    provider.alarm_counts(),
                    AlarmCounts { leaf_alarms: 0, leaf_alarm_height: None, twin_alarms: 1, twin_alarm_height: Some(9) }
                );
                twin.own_evidence(&pk, 499);
                let ahead_nine = HkVote::new_precommit(nine, Round::new(0), NilOrVal::Nil, addr);
                let ahead_nine_sig = signed_elsewhere(&twin, &ahead_nine);
                assert_eq!(leaf_index(&ahead_nine_sig.0), Some(500));
                assert!(provider.verify_signed_vote(&ahead_nine, &ahead_nine_sig, &pk).await.unwrap().is_valid());
                assert_eq!(
                    provider.alarm_counts(),
                    AlarmCounts { leaf_alarms: 1, leaf_alarm_height: Some(9), twin_alarms: 1, twin_alarm_height: Some(9) }
                );

                // Height 8 stays the height the record started at: still quiet there.
                twin.own_evidence(&pk, 599);
                let late = HkVote::new_precommit(eight, Round::new(7), NilOrVal::Nil, addr);
                let late_sig = signed_elsewhere(&twin, &late);
                assert_eq!(leaf_index(&late_sig.0), Some(600));
                assert!(provider.verify_signed_vote(&late, &late_sig, &pk).await.unwrap().is_valid());
                assert_eq!(provider.alarm_counts().leaf_alarms, 1);
                assert_eq!(key.position(), Some(601), "and the floor rises there as everywhere");
            });
        });
    }

    /// The store of kept signatures follows the tree, not the position alone. At the store:
    /// a signature kept under the mark of one tree is answered while the live tree has that
    /// mark, and is gone when the live tree has another swap count at the same position
    /// (two trees that both stand at 1,024). Through the provider: two trees are born at
    /// 1,024; the first signs a vote and stands at 1,025; the second, whose state file says
    /// 1,025 too, is swapped in at the very position the store noted. The same request is
    /// then signed anew by the second tree, from its leaf 1,025: the answer verifies under
    /// the second key and not under the first.
    /// Caught mutant: follow the position alone and the request after the swap is answered
    /// with the first tree's signature, which does not verify under the second key.
    #[test]
    fn a_signature_kept_from_one_tree_is_never_answered_for_another_tree_at_the_same_position() {
        // The store itself: two marks at position 1,024 that differ in the swap count only.
        let item = SignedItem::Vote(b"a vote".to_vec());
        let first_tree = TreeMark { swaps: 4, position: 1_024 };
        let second_tree = TreeMark { swaps: 5, position: 1_024 };
        let mut store = SignedAtHeight::new();
        store.follow_key(first_tree);
        store.keep(0, item.clone(), HkSig(vec![1]));
        store.follow_key(first_tree);
        assert_eq!(store.kept(0, &item), Some(HkSig(vec![1])), "the same tree: the kept signature is answered");
        store.follow_key(second_tree);
        assert_eq!(store.kept(0, &item), None, "another tree at the same position: nothing is answered");
        assert!(store.sigs.is_empty() && store.order.is_empty(), "the store is emptied at the swap");
        store.keep(0, item.clone(), HkSig(vec![2]));
        store.follow_key(second_tree);
        assert_eq!(store.kept(0, &item), Some(HkSig(vec![2])));
        store.follow_key(TreeMark { swaps: 5, position: 1_025 });
        assert_eq!(store.kept(0, &item), None, "the same tree at another position: something else signed with it");

        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let home = TempHome::new("two-trees");
                let (seed_a, seed_b) = ([43u8; 32], [44u8; 32]);
                let (path_a, path_b) = (home.file("consensus_state.bin"), home.file("consensus_state_e1.bin"));

                // Both trees are born at 1,024. The second one has made one signature since.
                let (newborn_a, _) = hk_crypto::hashsig::generate_consensus(&seed_a);
                assert!(newborn_a.create_main_at_birth(&path_a).expect("the first tree's state file is born"));
                let (mut tree_b, key_b) = hk_crypto::hashsig::generate_consensus(&seed_b);
                assert!(tree_b.create_main_at_birth(&path_b).expect("the second tree's state file is born"));
                assert_eq!(tree_b.attach_state(path_b.clone(), 0), AttachOutcome::Resumed { position: 1_024 });
                tree_b.sign(b"one signature of the second tree").expect("the second tree signs");
                drop(tree_b);
                let pk_b = HkPub(key_b.0);
                assert_eq!((state_header(&path_a), state_header(&path_b)), (1_024, 1_025));

                let sk = HkPriv::from_seed_unattached(seed_a);
                let pk_a = sk.public();
                assert_eq!(sk.attach_tree(seed_a, 0, path_a.clone(), &pk_a), Ok(AttachOutcome::Resumed { position: 1_024 }));
                let provider = HkSigningProvider::new(sk);
                let addr = provider.address();
                let key = provider.private_key();

                // The first tree signs the vote and keeps the signature.
                let vote = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
                let first = provider.sign_vote(vote.clone()).await.expect("the first tree signs");
                assert_eq!(leaf_index(&first.signature.0), Some(1_024));
                assert!(hashsig_scheme::verify(&vote.to_sign_bytes(), &first.signature, &pk_a));
                let again = provider.sign_vote(vote.clone()).await.expect("the kept vote");
                assert_eq!(again.signature, first.signature);
                assert_eq!(key.used(), 1_025);

                // The swap: the second tree stands exactly where the first one stood.
                assert_eq!(key.attach_tree(seed_b, 1, path_b.clone(), &pk_b), Ok(AttachOutcome::Resumed { position: 1_025 }));
                assert_eq!(key.used(), 1_025, "the same position as the tree before");

                let after = provider.sign_vote(vote.clone()).await.expect("the second tree signs");
                assert_ne!(after.signature, first.signature, "no kept signature of the first tree is answered");
                assert!(hashsig_scheme::verify(&vote.to_sign_bytes(), &after.signature, &pk_b), "under the second key");
                assert!(!hashsig_scheme::verify(&vote.to_sign_bytes(), &after.signature, &pk_a));
                assert_eq!(leaf_index(&after.signature.0), Some(1_025));
                assert_eq!((key.used(), state_header(&path_b)), (1_026, 1_026));

                // And that signature is the one kept for the second tree.
                let kept = provider.sign_vote(vote.clone()).await.expect("the kept vote");
                assert_eq!(kept.signature, after.signature);
                assert_eq!(key.used(), 1_026);
            });
        });
    }

    /// The line of a counted sign names what was seen, and it is limited: the line for a leaf
    /// not reached carries the height, the leaf, where this node's signer stood and where it
    /// signs from now; the line for another message carries the height, the round, the step
    /// and whether the record holds another message or none; both say that the sign is only
    /// counted and reported. A line is logged for the first sign of a kind and for every
    /// hundredth after it.
    #[test]
    fn the_line_of_a_counted_sign_names_what_was_seen_and_is_limited() {
        let line = leaf_not_reached_line(8, 300, 1, 301);
        for needle in ["height 8", "from leaf 300", "stood at leaf 1", "from leaf 301", "stop it now", "counted and reported only"] {
            assert!(line.contains(needle), "`{needle}` missing from: {line}");
        }
        let other = another_message_line(8, 2, Step::Precommit, Known::Other);
        for needle in ["height 8", "round 2", "Precommit", "holds another message", "Stop the second node", "counted and reported only"] {
            assert!(other.contains(needle), "`{needle}` missing from: {other}");
        }
        let none = another_message_line(9, 0, Step::Proposal, Known::Nothing);
        assert!(none.contains("holds no message") && none.contains("height 9") && none.contains("Proposal"), "{none}");
        assert_ne!(line, other);

        let logged: Vec<u64> = (1..=250u64).filter(|count| logs_alarm(*count)).collect();
        assert_eq!(logged, vec![1, 101, 201]);
    }

    // ── A seat that signs from its reserve ───────────────────────────────────────────────

    use crate::hashsig_scheme::{NotReserveOnly, ReserveRaises, ReserveState};
    use crate::sign_record::Held;
    use hk_crypto::hashsig::{self, ReserveRecord};

    /// The seat every sign record of these tests belongs to.
    fn test_seat() -> [u8; 32] {
        sign_record::seat_id(&[1u8; 32], b"seat")
    }

    /// The two files of a newborn tree of `seed` at `epoch` in the folder `seat` of `home`:
    /// its main state file at the birth position, and its reserve file with the record
    /// `record` answers for the record of a tree born live. Answers the two paths and the
    /// tree's key. One key generation.
    fn seat_files(
        home: &TempHome,
        seed: [u8; 32],
        epoch: u64,
        record: impl FnOnce(ReserveRecord) -> ReserveRecord,
    ) -> (std::path::PathBuf, std::path::PathBuf, HkPub) {
        let folder = home.file("seat");
        std::fs::create_dir_all(&folder).unwrap();
        let (tree, pk) = hashsig::generate_consensus(&seed);
        let main_name =
            if epoch == 0 { "consensus_state.bin".to_string() } else { format!("consensus_state_e{epoch}.bin") };
        let main = folder.join(main_name);
        let reserve = folder.join(hashsig::reserve_file_name(epoch));
        assert!(tree.create_main_at_birth(&main).expect("the main state file is born"));
        let born = record(ReserveRecord::born_live(epoch, &pk.0));
        assert!(hashsig::create_reserve(&reserve, &born).expect("the reserve file is born"));
        (main, reserve, HkPub(pk.0))
    }

    /// End the main cursor of the handle's tree: its floor is raised to the end of the tree,
    /// and the next request, which gets no signature, writes the record of a used-up tree.
    fn end_main(sk: &HkPriv, pk: &HkPub) {
        assert_eq!(sk.raise_floor_of(pk, hashsig::CONSENSUS_CAPACITY), Some(hashsig::CONSENSUS_CAPACITY));
        assert!(sk.sign(b"a request behind the last leaf").is_none());
        assert_eq!(sk.remaining(), 0);
    }

    /// A handle for the epoch-0 tree of `seed`, attached from its two files, with its main
    /// cursor at its end: the seat is reserve-only.
    fn reserve_only_seat(seed: [u8; 32], main: &std::path::Path, pk: &HkPub) -> HkPriv {
        let sk = HkPriv::from_seed_unattached(seed);
        assert_eq!(sk.attach_tree(seed, 0, main.to_path_buf(), pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
        end_main(&sk, pk);
        assert_eq!(sk.reserve_only(), Ok(()));
        sk
    }

    /// The record the reserve file at `path` holds.
    fn reserve_record(path: &std::path::Path) -> ReserveRecord {
        ReserveRecord::decode(&std::fs::read(path).unwrap()).expect("a whole reserve record")
    }

    /// Start `provider`'s stall clock at an instant and give it the stall time of step
    /// timeouts of 2 s each (12 s). Answers an instant 13 s later: the chain stands then.
    fn make_the_chain_stand(provider: &HkSigningProvider) -> Instant {
        let decided = Instant::now();
        provider.stall_clock().decided_at(decided);
        let two = Duration::from_secs(2);
        provider.stall_clock().set_stall_time(crate::stall_time(two, two, two));
        assert_eq!(provider.stall_clock().stall_time(), Some(Duration::from_secs(12)));
        decided + Duration::from_secs(13)
    }

    /// Note the signature `sig` of the tree with the key `key` over `bytes`: it verifies
    /// under that key, and its (key, leaf) pair was not seen before. Answers the leaf.
    fn note_leaf(used: &mut std::collections::HashSet<(Vec<u8>, u64)>, key: &HkPub, bytes: &[u8], sig: &HkSig) -> u64 {
        assert!(hashsig_scheme::verify(bytes, sig, key), "the signature verifies under the tree's key");
        let leaf = leaf_index(&sig.0).expect("a consensus signature has a leaf number");
        assert!(used.insert((key.0.clone(), leaf)), "leaf {leaf} of one key signed twice");
        leaf
    }

    /// Sign `vote` through `provider` at `now` and note its leaf (`note_leaf`).
    fn sign_noted(
        provider: &HkSigningProvider,
        now: Instant,
        used: &mut std::collections::HashSet<(Vec<u8>, u64)>,
        key: &HkPub,
        vote: &HkVote,
    ) -> u64 {
        let signed = provider.sign_vote_at(now, vote.clone()).expect("this vote is signed");
        note_leaf(used, key, &vote.to_sign_bytes(), &signed.signature)
    }

    /// The rules of a reserve-only seat, over every kind of place. A place the record holds
    /// is judged by rule 2 alone: another message is refused; the same message in the newest
    /// round is a repeat (a lock is named as one), whatever the marks, the clock and the
    /// leaves say, and a repeat that is no lock is refused once the budget has ended unless
    /// this process keeps the signature it made for it; the same message in an earlier
    /// round is refused, and only a lock
    /// that this process has not rebuilt is handed to the record without a signature. A
    /// height below the record's and a free place below a taken one are refused, marked or
    /// not. A free place: nothing with no leaf left; a marked value is signed with no wait
    /// and no budget; an unmarked one is refused while the chain moves, refused when the
    /// budget is spent, and signed for a standing chain otherwise.
    /// Caught mutant: ask rule 1 before the look (a marked vote of an earlier round is
    /// signed); repeat an earlier round's vote that is no lock; sign an earlier round's lock
    /// instead of handing it over; charge a marked value to the budget (refused at budget
    /// 0); sign for a standing chain past the budget, or while the chain moves.
    #[test]
    fn the_rules_of_a_reserve_only_seat_judge_a_held_place_by_what_the_record_holds_and_a_free_one_by_the_marks_and_the_clock(
    ) {
        let digest = [7u8; 32];
        let facts = |place: PlaceView, marked: bool, standing: bool, leaves_left: u64, budget_left: u64| ReserveFacts {
            place,
            digest,
            marked,
            standing,
            leaves_left,
            budget_left,
            kept_here: false,
        };
        let held = |digest: [u8; 32], lock: bool, newest_round: bool, carried: bool| PlaceView::Held {
            held: Held { digest, lock, newest_round },
            carried,
        };
        // Every setting of the inputs that are not the place.
        let mut settings = Vec::new();
        for marked in [false, true] {
            for standing in [false, true] {
                for leaves_left in [0u64, 5] {
                    for budget_left in [0u64, 5] {
                        settings.push((marked, standing, leaves_left, budget_left));
                    }
                }
            }
        }
        for (marked, standing, leaves, budget) in settings {
            let rule = |place: PlaceView| reserve_rule(&facts(place, marked, standing, leaves, budget));
            let case = format!("marked {marked}, standing {standing}, {leaves} leaves, budget {budget}");

            // A place the record holds: rule 2 alone.
            for (lock, newest, carried) in
                [(false, false, false), (false, true, false), (true, false, true), (true, true, true), (true, true, false)]
            {
                assert_eq!(
                    rule(held([8u8; 32], lock, newest, carried)),
                    ReserveVerdict::Refuse(ReserveRefused::AnotherMessage),
                    "{case}"
                );
            }
            for carried in [false, true] {
                // A repeat that is no lock needs budget (no signature of it is kept here).
                let repeat = if budget == 0 {
                    ReserveVerdict::Refuse(ReserveRefused::RepeatPastBudget)
                } else {
                    ReserveVerdict::Sign(ReserveCharge::Repeat { lock: false })
                };
                assert_eq!(rule(held(digest, false, true, carried)), repeat, "{case}");
                assert_eq!(
                    reserve_rule(&ReserveFacts {
                        kept_here: true,
                        ..facts(held(digest, false, true, carried), marked, standing, leaves, budget)
                    }),
                    ReserveVerdict::Sign(ReserveCharge::Repeat { lock: false }),
                    "{case}: a signature kept by this process takes no leaf"
                );
                assert_eq!(
                    rule(held(digest, true, true, carried)),
                    ReserveVerdict::Sign(ReserveCharge::Repeat { lock: true }),
                    "{case}"
                );
                assert_eq!(
                    rule(held(digest, false, false, carried)),
                    ReserveVerdict::Refuse(ReserveRefused::EarlierRound),
                    "{case}: a vote of an earlier round is not signed again"
                );
            }
            assert_eq!(rule(held(digest, true, false, true)), ReserveVerdict::RebuildOnly, "{case}");
            assert_eq!(
                rule(held(digest, true, false, false)),
                ReserveVerdict::Refuse(ReserveRefused::EarlierRound),
                "{case}: a lock this process has rebuilt"
            );

            // Places the record refuses whatever is asked.
            assert_eq!(rule(PlaceView::BelowHeight), ReserveVerdict::Refuse(ReserveRefused::BelowHeight), "{case}");
            assert_eq!(rule(PlaceView::BelowLastPlace), ReserveVerdict::Refuse(ReserveRefused::BelowLastPlace), "{case}");

            // A free place: rules 1 and 3.
            let expected = if leaves == 0 {
                ReserveVerdict::Refuse(ReserveRefused::ReserveSpent)
            } else if marked {
                ReserveVerdict::Sign(ReserveCharge::Marked)
            } else if !standing {
                ReserveVerdict::Refuse(ReserveRefused::ChainMoves)
            } else if budget == 0 {
                ReserveVerdict::Refuse(ReserveRefused::BudgetSpent)
            } else {
                ReserveVerdict::Sign(ReserveCharge::Standing)
            };
            assert_eq!(rule(PlaceView::Free), expected, "{case}");
        }

        // The edges, written out.
        let free = |marked, standing, leaves, budget| reserve_rule(&facts(PlaceView::Free, marked, standing, leaves, budget));
        assert_eq!(free(true, false, 1, 0), ReserveVerdict::Sign(ReserveCharge::Marked), "marked: no wait, no budget");
        assert_eq!(free(false, true, 256, 0), ReserveVerdict::Refuse(ReserveRefused::BudgetSpent));
        assert_eq!(free(false, true, 257, 1), ReserveVerdict::Sign(ReserveCharge::Standing), "the last budget leaf");
        assert_eq!(free(false, false, 1_024, 768), ReserveVerdict::Refuse(ReserveRefused::ChainMoves));
        assert_eq!(free(true, true, 0, 0), ReserveVerdict::Refuse(ReserveRefused::ReserveSpent));
    }

    /// Until the node feeds the marks and the stall clock, a reserve-only seat signs no new
    /// place: a nil vote and a vote for a value are refused however long ago the last
    /// decision was, no place is taken and the reserve file is unchanged. A clock that is
    /// started signs nothing before the stall time has passed (a proposal that comes 3 s
    /// after a decision takes no place: nothing waits), and signs the vote at 13 s: the
    /// sign record, read from a file that stood two heights lower, moves to the height of
    /// the request, and the leaf is charged to the budget. A place below the one that was
    /// signed is refused with no leaf. When the node decides again an unmarked place is
    /// refused; when its value is then marked the next request for the same vote is signed
    /// at once, with no budget. A mark holds for its height only, and emptied marks sign
    /// nothing. A proposal part, a vote extension and a raw signing call are never signed
    /// from the reserve.
    /// Caught mutant: let an unstarted clock stand; compare the stall time with the wall
    /// clock of the test instead of the instant handed in; ask the sign record before the
    /// rule (the record stands at height 8 after the first refusals); look a mark up by the
    /// value alone; route `sign` to the reserve.
    #[test]
    fn until_the_node_feeds_the_marks_and_the_stall_clock_a_reserve_only_seat_signs_no_new_place() {
        on_big_stack(|| {
            let home = TempHome::new("reserve-rules");
            let seed = [81u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let sk = reserve_only_seat(seed, &main, &pk);
            let provider = HkSigningProvider::with_record(sk, record_read_from_its_file(&home));
            let addr = provider.address();
            let h = HkHeight::new(8);
            let s = Duration::from_secs;
            let t0 = Instant::now();
            let born = std::fs::read(&reserve).unwrap();
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
            let prevote_nil = HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr);
            let prevote_v = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);

            // Nothing is fed: rules 1 and 3 never apply.
            assert!(provider.marks().is_empty() && provider.stall_clock().last_decision().is_none());
            assert!(provider.sign_vote_at(t0 + s(3_600), prevote_nil.clone()).is_err());
            assert!(provider.sign_vote_at(t0 + s(3_600), prevote_v.clone()).is_err());
            assert_eq!(provider.record().stands_at(), (6, 0), "a refusal of the rule takes no place");
            assert_eq!(std::fs::read(&reserve).unwrap(), born);

            // The clock is started; without a stall time it still opens nothing.
            provider.stall_clock().decided_at(t0);
            assert!(provider.sign_vote_at(t0 + s(3_600), prevote_nil.clone()).is_err(), "no stall time is set");
            provider.stall_clock().set_stall_time(crate::stall_time(s(2), s(2), s(2)));

            // The chain moves: nothing of an unmarked value is signed, and nothing waits.
            let proposal =
                HkProposal::new(h, Round::new(0), crate::HkValue::new(Bytes::from_static(b"txs")), Round::Nil, addr);
            assert!(provider.sign_proposal_at(t0 + s(3), proposal.clone()).is_err());
            assert!(provider.sign_vote_at(t0 + s(3), prevote_nil.clone()).is_err());
            assert!(provider.sign_vote_at(t0 + Duration::from_millis(11_999), prevote_nil.clone()).is_err());
            assert_eq!(provider.record().stands_at(), (6, 0));
            assert_eq!(std::fs::read(&reserve).unwrap(), born);

            // Rule 3: the chain stands.
            let signed = provider.sign_vote_at(t0 + s(13), prevote_nil.clone()).expect("the chain stands");
            assert!(hashsig_scheme::verify(&prevote_nil.to_sign_bytes(), &signed.signature, &pk));
            assert_eq!(leaf_index(&signed.signature.0), Some(0));
            assert_eq!(provider.record().stands_at(), (8, 1), "the record moves to the height of the request");
            let view = provider.reserve_view();
            assert_eq!((view.cursor, view.budget_used, view.marked_spent, view.repeat_spent), (1, 1, 0, 0));
            assert_eq!(reserve_record(&reserve).cursor(), 1);
            // The proposal of that round now lies below the place that was signed.
            assert!(provider.sign_proposal_at(t0 + s(13), proposal.clone()).is_err());
            assert_eq!((provider.record().stands_at(), provider.reserve_view().cursor), ((8, 1), 1));

            // The node decides again: an unmarked place is refused.
            provider.stall_clock().decided_at(t0 + s(14));
            let precommit_v = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
            assert!(provider.sign_vote_at(t0 + s(15), precommit_v.clone()).is_err(), "unmarked, and the chain moves");
            assert_eq!(provider.record().stands_at(), (8, 1));

            // Rule 1: the mark arrives, and the next request for that vote is signed at once.
            assert!(provider.marks().mark(8, v));
            let signed = provider.sign_vote_at(t0 + s(15), precommit_v.clone()).expect("a marked value");
            assert!(hashsig_scheme::verify(&precommit_v.to_sign_bytes(), &signed.signature, &pk));
            assert_eq!(leaf_index(&signed.signature.0), Some(1));
            let view = provider.reserve_view();
            assert_eq!((view.cursor, view.budget_used, view.marked_spent), (2, 1, 1), "no budget for a marked value");
            assert_eq!(provider.record().stands_at(), (8, 2));

            // A mark holds for its height, and emptied marks sign nothing.
            let next_height = HkVote::new_prevote(HkHeight::new(9), Round::new(0), NilOrVal::Val(v), addr);
            assert!(provider.sign_vote_at(t0 + s(15), next_height).is_err());
            provider.marks().clear();
            let later_round = HkVote::new_prevote(h, Round::new(1), NilOrVal::Val(v), addr);
            assert!(provider.sign_vote_at(t0 + s(15), later_round).is_err());
            assert_eq!((provider.record().stands_at(), provider.reserve_view().cursor), ((8, 2), 2));

            // Proposal parts, vote extensions and raw bytes never reach the reserve.
            let bytes = std::fs::read(&reserve).unwrap();
            assert!(provider.sign(b"raw bytes").is_err());
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let part = HkProposalPart::TxBatch(Bytes::from_static(b"a chunk"));
                assert!(provider.sign_proposal_part(part).await.is_err());
                assert!(provider.sign_vote_extension(Bytes::from_static(b"ext")).await.is_err());
            });
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);
        });
    }

    /// The budget's edge, and what goes on behind it. With 767 leaves charged the next vote
    /// of a standing chain is signed (768). The one after it, and the one after that, are
    /// refused before the sign record is asked: no place, and the reserve file is unchanged.
    /// A marked value is still signed, with no charge to the budget. In the same process a
    /// vote signed before is answered with the signature made then and no leaf. In a later
    /// process, with the record read from its file, a repeat that is no lock is refused by
    /// the rule (nothing is written), and the newest round's lock is signed
    /// again and counted as a lock repeat. After the one release a vote of the standing
    /// chain is signed again.
    /// Caught mutant: a budget of 769; charge the budget before the sign record is asked
    /// (the refused votes move the file); charge a marked value to the budget; refuse the
    /// lock repeat with the budget.
    #[test]
    fn the_budget_of_a_standing_chain_ends_at_its_last_leaf_and_marked_values_and_the_newest_lock_go_on() {
        on_big_stack(|| {
            let home = TempHome::new("reserve-budget");
            let seed = [82u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |mut record| {
                for _ in 0..hashsig::RESERVE_BUDGET - 1 {
                    record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
                }
                record
            });
            let sk = reserve_only_seat(seed, &main, &pk);
            let provider = HkSigningProvider::with_record(sk.clone(), record_read_from_its_file(&home));
            let now = make_the_chain_stand(&provider);
            let addr = provider.address();
            let h = HkHeight::new(8);
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
            assert_eq!((provider.reserve_view().budget_used, provider.reserve_view().budget_left), (767, 1));

            // 767: the last budget leaf.
            let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr);
            let first = provider.sign_vote_at(now, prevote.clone()).expect("the last budget leaf");
            assert_eq!(leaf_index(&first.signature.0), Some(767));
            let view = provider.reserve_view();
            assert_eq!((view.budget_used, view.budget_left, view.left), (768, 0, 256));

            // 768 and 769: refused before the sign record, nothing written.
            let bytes = std::fs::read(&reserve).unwrap();
            let precommit_nil = HkVote::new_precommit(h, Round::new(0), NilOrVal::Nil, addr);
            let prevote_r1 = HkVote::new_prevote(h, Round::new(1), NilOrVal::Nil, addr);
            assert!(provider.sign_vote_at(now, precommit_nil.clone()).is_err(), "the budget is spent");
            assert!(provider.sign_vote_at(now, prevote_r1.clone()).is_err(), "and stays spent");
            assert_eq!(provider.record().stands_at(), (8, 1), "refused before the sign record: no place");
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // A marked value is still signed: here a precommit for it, a lock.
            assert!(provider.marks().mark(8, v));
            let lock = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
            let locked = provider.sign_vote_at(now, lock.clone()).expect("a marked value, with the budget spent");
            assert!(hashsig_scheme::verify(&lock.to_sign_bytes(), &locked.signature, &pk));
            assert_eq!(leaf_index(&locked.signature.0), Some(768));
            let view = provider.reserve_view();
            assert_eq!((view.cursor, view.budget_used, view.marked_spent), (769, 768, 1));

            // In one process a request signed before costs no leaf.
            let bytes = std::fs::read(&reserve).unwrap();
            let again = provider.sign_vote_at(now, prevote.clone()).expect("the kept signature");
            assert_eq!(again.signature, first.signature);
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // A later process: the store is empty and the record is read from its file.
            drop(provider);
            let record = SignRecord::open(home.file("sign_record.bin"), test_seat()).expect("the record reads back");
            let provider = HkSigningProvider::with_record(sk.clone(), record);
            let now = make_the_chain_stand(&provider);
            assert!(provider.sign_vote_at(now, prevote.clone()).is_err(), "a repeat that is no lock, the budget spent");
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes, "refused by the rule: nothing is written");
            let relocked = provider.sign_vote_at(now, lock.clone()).expect("the newest round's lock is signed again");
            assert!(hashsig_scheme::verify(&lock.to_sign_bytes(), &relocked.signature, &pk));
            assert_ne!(relocked.signature, locked.signature);
            assert_eq!(leaf_index(&relocked.signature.0), Some(769));
            let view = provider.reserve_view();
            assert_eq!((view.lock_repeats, view.repeat_spent, view.budget_used, view.marked_spent), (1, 1, 768, 1));

            // The release: the standing chain is signed for again.
            assert!(provider.sign_vote_at(now, prevote_r1.clone()).is_err());
            let view = provider.private_key().release_reserve().expect("the one release");
            assert_eq!((view.budget_left, view.released), (64, true));
            let after = provider.sign_vote_at(now, prevote_r1.clone()).expect("released leaves sign");
            assert_eq!(leaf_index(&after.signature.0), Some(770));
            let view = provider.reserve_view();
            assert_eq!((view.budget_used, view.budget_left, view.left), (769, 63, 253));
        });
    }

    /// The order of a reserve signature against the sign record and the store. A vote the
    /// reserve signed is answered ten more times with the same signature and no leaf. While
    /// the record is silenced nothing is answered, the kept signature neither (the record is
    /// asked before the store), and nothing is charged; the same holds while the record's
    /// file cannot be written, and the vote is signed once it can. Another message at a held
    /// place, a place below the last one and a height below the record's are refused with
    /// no leaf. In a later process a lock of an earlier round blocks a new place until it is
    /// rebuilt: the new place is refused by the record and nothing is charged; the lock
    /// itself is handed to the record and gets no signature and no leaf; the new place is
    /// then signed, and the lock, asked once more, is refused. A verified signature of this
    /// seat's key from a reserve leaf the cursor had not reached moves the cursor in the
    /// file to the leaf after it plus 8; the seat's own reserve signature coming back moves
    /// nothing.
    /// Caught mutant: answer from the store before the record is asked (the silenced
    /// request is a signature); write the reserve file before the record is asked (the
    /// refused requests move the file); sign the earlier round's lock (the cursor moves by
    /// one more leaf); apply evidence with no margin (the file reads 41).
    #[test]
    fn a_request_the_sign_record_refuses_charges_nothing_and_a_vote_signed_before_costs_no_second_leaf() {
        on_big_stack(|| {
            let home = TempHome::new("reserve-admit");
            let seed = [83u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let sk = reserve_only_seat(seed, &main, &pk);
            let record_folder = home.file("record");
            std::fs::create_dir_all(&record_folder).unwrap();
            let record_path = record_folder.join("sign_record.bin");
            let record = SignRecord::open(record_path.clone(), test_seat()).expect("a new record");
            let provider = HkSigningProvider::with_record(sk.clone(), record);
            let now = make_the_chain_stand(&provider);
            let addr = provider.address();
            let h = HkHeight::new(8);
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
            let file = || std::fs::read(&reserve).unwrap();

            // Signed once, answered ten times, one leaf.
            let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr);
            let first = provider.sign_vote_at(now, prevote.clone()).expect("the reserve signs");
            assert_eq!(leaf_index(&first.signature.0), Some(0));
            let bytes = file();
            for _ in 0..10 {
                let again = provider.sign_vote_at(now, prevote.clone()).expect("the kept signature");
                assert_eq!(again.signature, first.signature);
            }
            assert_eq!(file(), bytes, "one leaf for eleven requests");

            // A silenced record: nothing is answered, the kept signature neither.
            let precommit = HkVote::new_precommit(h, Round::new(0), NilOrVal::Nil, addr);
            assert!(provider.record().silence());
            assert!(provider.sign_vote_at(now, prevote.clone()).is_err(), "the record is asked before the store");
            assert!(provider.sign_vote_at(now, precommit.clone()).is_err());
            assert_eq!(file(), bytes, "nothing is charged for a request the sign record refuses");
            provider.record().lift_silence();

            // The record's file cannot be written: no new place, nothing charged.
            std::fs::remove_dir_all(&record_folder).unwrap();
            assert!(provider.sign_vote_at(now, precommit.clone()).is_err());
            assert_eq!(file(), bytes);
            std::fs::create_dir_all(&record_folder).unwrap();
            let second = provider.sign_vote_at(now, precommit.clone()).expect("the record is written again");
            assert_eq!(leaf_index(&second.signature.0), Some(1));

            // Another message at a held place, a place below the last, a height below.
            let bytes = file();
            let other = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
            assert!(provider.sign_vote_at(now, other).is_err());
            let proposal =
                HkProposal::new(h, Round::new(0), crate::HkValue::new(Bytes::from_static(b"txs")), Round::Nil, addr);
            assert!(provider.sign_proposal_at(now, proposal).is_err());
            let below = HkVote::new_prevote(HkHeight::new(5), Round::new(0), NilOrVal::Nil, addr);
            assert!(provider.sign_vote_at(now, below).is_err());
            assert_eq!(file(), bytes);
            assert_eq!(provider.record().stands_at(), (8, 2));

            // A lock in round 1 (a marked value) and a vote in round 2, the newest round.
            assert!(provider.marks().mark(8, v));
            let lock = HkVote::new_precommit(h, Round::new(1), NilOrVal::Val(v), addr);
            let locked = provider.sign_vote_at(now, lock.clone()).expect("a marked value");
            assert_eq!(leaf_index(&locked.signature.0), Some(2));
            let newest = HkVote::new_prevote(h, Round::new(2), NilOrVal::Nil, addr);
            let signed = provider.sign_vote_at(now, newest.clone()).expect("the chain stands");
            assert_eq!(leaf_index(&signed.signature.0), Some(3));

            // A later process: the lock of round 1 is read from the file and not rebuilt.
            drop(provider);
            let record = SignRecord::open(record_path.clone(), test_seat()).expect("the record reads back");
            let provider = HkSigningProvider::with_record(sk.clone(), record);
            let now = make_the_chain_stand(&provider);
            let bytes = file();
            let new_place = HkVote::new_precommit(h, Round::new(2), NilOrVal::Nil, addr);
            assert!(provider.sign_vote_at(now, new_place.clone()).is_err(), "the record refuses: a lock is not rebuilt");
            assert_eq!(file(), bytes, "nothing is charged");
            assert!(provider.sign_vote_at(now, lock.clone()).is_err(), "an earlier round's lock gets no signature");
            assert_eq!(file(), bytes, "and no leaf");
            let signed = provider.sign_vote_at(now, new_place.clone()).expect("the lock is rebuilt: a new place is given");
            assert_eq!(leaf_index(&signed.signature.0), Some(4));
            let bytes = file();
            assert!(provider.sign_vote_at(now, lock.clone()).is_err(), "a rebuilt lock of an earlier round");
            assert_eq!(file(), bytes);

            // Evidence: a signature of this key from reserve leaf 40, which the cursor (5)
            // has not reached, verified by this provider.
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let elsewhere = HkPriv::from_seed(seed);
                assert_eq!(elsewhere.raise_floor_of(&pk, 40), Some(40));
                let seen = HkVote::new_prevote(h, Round::new(9), NilOrVal::Nil, addr);
                let foreign = elsewhere.sign(&seen.to_sign_bytes()).expect("the second holder signs");
                assert_eq!(leaf_index(&foreign.0), Some(40));
                assert_eq!(provider.reserve_view().cursor, 5);
                assert!(provider.verify_signed_vote(&seen, &foreign, &pk).await.unwrap().is_valid());
                assert_eq!(reserve_record(&reserve).cursor(), 49, "the leaf after the evidence plus 8, in the file");
                // The seat's own reserve signature coming back moves nothing.
                assert!(provider.verify_signed_vote(&new_place, &signed.signature, &pk).await.unwrap().is_valid());
                assert_eq!(reserve_record(&reserve).cursor(), 49);
                // Nor does an earlier one: the cursor never falls.
                assert!(provider.verify_signed_vote(&prevote, &first.signature, &pk).await.unwrap().is_valid());
                assert_eq!(reserve_record(&reserve).cursor(), 49);
            });
            let next = HkVote::new_prevote(h, Round::new(3), NilOrVal::Nil, addr);
            let signed = provider.sign_vote_at(now, next).expect("the reserve signs above the evidence");
            assert_eq!(leaf_index(&signed.signature.0), Some(49));
        });
    }

    /// Fifty new starts of a provider over one sign record that holds votes for a marked
    /// value in rounds 0 and 3, a lock in round 3 and a vote in round 7, the newest round.
    /// At every start the replay asks for each of them again, with the marks set and the
    /// chain standing: the votes of rounds 0 and 3 get no signature (a place the record
    /// holds is never judged by the marks or the clock), the lock of round 3 is rebuilt in
    /// the record and gets no signature, and only the vote of the newest round is signed
    /// again, charged to the budget. So fifty starts cost fifty budget leaves, each leaf
    /// once, and the leaves the budget does not reach are as many as before.
    ///
    /// Every start is a start from the home: a NEW key handle is built from the seed and
    /// attached to the two files of the tree (so the reserve's signer is built from its
    /// file and has taken no leaf itself), the sign record is read from its file, and the
    /// provider is new. And every signature the seat has made so far comes back to that
    /// start through the verify call, as a replay and the seat's peers hand them back: each
    /// of them used a leaf below the cursor the reserve file holds, so none of them raises
    /// the cursor and the reserve file is not written for them.
    /// Caught mutant: judge a held place by the marks (four leaves a start, none charged);
    /// sign an earlier round's lock; leave a repeat uncharged (the kept leaves shrink);
    /// raise the reserve's cursor for a leaf of an earlier start (nine leaves a start in
    /// place of one, and the kept leaves shrink).
    #[test]
    fn fifty_new_starts_over_a_record_with_a_lock_and_a_newest_round_cost_one_budget_leaf_each() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let home = TempHome::new("reserve-starts");
            let seed = [84u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let first = reserve_only_seat(seed, &main, &pk);
            let record_path = home.file("sign_record.bin");
            let marks = OwnMarks::new();
            let clock = StallClock::new();
            // A start: the sign record read from its file, and a new provider on `handle`.
            let start = |handle: HkPriv| {
                let record = SignRecord::open(record_path.clone(), test_seat()).expect("the record reads back");
                HkSigningProvider::with_reserve_inputs(handle, record, marks.clone(), clock.clone())
            };
            // A new key handle, built from the home: the tree and its reserve from their files.
            let handle_from_the_home = || {
                let handle = HkPriv::from_seed_unattached(seed);
                assert_eq!(handle.attach_tree(seed, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
                assert_eq!(handle.reserve_only(), Ok(()));
                handle
            };
            let provider = start(first);
            let now = make_the_chain_stand(&provider);
            let addr = provider.address();
            let h = HkHeight::new(8);
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
            assert!(marks.mark(8, v));
            let mut used = std::collections::HashSet::new();
            // Every signature this seat has made, with its vote.
            let mut made: Vec<(HkVote, HkSig)> = Vec::new();

            let round_0 = HkVote::new_prevote(h, Round::new(0), NilOrVal::Val(v), addr);
            let round_3 = HkVote::new_prevote(h, Round::new(3), NilOrVal::Val(v), addr);
            let lock_3 = HkVote::new_precommit(h, Round::new(3), NilOrVal::Val(v), addr);
            let round_7 = HkVote::new_prevote(h, Round::new(7), NilOrVal::Val(v), addr);
            for (vote, leaf) in [(&round_0, 0u64), (&round_3, 1), (&lock_3, 2), (&round_7, 3)] {
                let signed = provider.sign_vote_at(now, vote.clone()).expect("a marked value is signed");
                assert_eq!(note_leaf(&mut used, &pk, &vote.to_sign_bytes(), &signed.signature), leaf);
                made.push((vote.clone(), signed.signature.clone()));
            }
            let before = provider.reserve_view();
            assert_eq!((before.cursor, before.marked_spent, before.budget_used), (4, 4, 0));
            drop(provider);

            for started in 0..50u64 {
                let handle = handle_from_the_home();
                let provider = start(handle.clone());
                // Everything the seat signed before this start comes back verified.
                let bytes = std::fs::read(&reserve).unwrap();
                rt.block_on(async {
                    for (vote, signature) in &made {
                        assert!(provider.verify_signed_vote(vote, signature, &pk).await.unwrap().is_valid());
                    }
                });
                assert_eq!(
                    (handle.reserve_floor(), handle.reserve_raises()),
                    (0, ReserveRaises::default()),
                    "start {started}: the seat's own past asks nothing of the reserve's cursor"
                );
                for vote in [&round_0, &round_3, &lock_3] {
                    assert!(provider.sign_vote_at(now, vote.clone()).is_err(), "start {started}: an earlier round");
                }
                assert_eq!(
                    std::fs::read(&reserve).unwrap(),
                    bytes,
                    "start {started}: no leaf for the seat's own past and none for an earlier round"
                );
                let signed = provider.sign_vote_at(now, round_7.clone()).expect("the newest round is signed again");
                assert_eq!(
                    note_leaf(&mut used, &pk, &round_7.to_sign_bytes(), &signed.signature),
                    4 + started,
                    "start {started}"
                );
                made.push((round_7.clone(), signed.signature.clone()));
                // The lock is rebuilt: the record gives a place above it without refusing.
                assert_eq!(
                    provider.record().place_view(8, 3, Step::Precommit),
                    PlaceView::Held { held: Held { digest: SignedItem::Vote(lock_3.to_sign_bytes().to_vec()).digest(8), lock: true, newest_round: false }, carried: false },
                    "start {started}"
                );
            }
            let after = reserve_record(&reserve);
            assert_eq!(
                (after.cursor(), after.budget_used(), after.repeat_spent(), after.marked_spent(), after.lock_repeats()),
                (54, 50, 50, 4, 0)
            );
            assert_eq!(after.left() - after.budget_left(), before.left - before.budget_left, "the kept leaves are untouched");
            assert_eq!((after.kept(), after.left(), after.budget_left()), (252, 970, 718));
            assert_eq!(used.len(), 54);
        });
    }

    /// While the reserve file cannot be written nothing is signed. The request has passed
    /// the sign record by then, so the record holds its place, with that message's name and
    /// no signature made; the reserve's cursor and counts have not moved, and asking again
    /// changes nothing. When the file can be written the place is signed for the SAME
    /// message only: another message there is refused, and the message of the place is
    /// signed once, with the leaf the refused request would have used, charged as a repeat.
    /// Caught mutant: sign before the reserve file is written (the refused request answers
    /// a signature); give the place to another message later.
    #[test]
    fn while_the_reserve_file_cannot_be_written_nothing_is_signed_and_the_place_is_signed_later_for_the_same_message_only() {
        on_big_stack(|| {
            let home = TempHome::new("reserve-unwritten");
            let seed = [85u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let sk = reserve_only_seat(seed, &main, &pk);
            let provider = HkSigningProvider::with_record(sk, record_read_from_its_file(&home));
            let now = make_the_chain_stand(&provider);
            let addr = provider.address();
            let h = HkHeight::new(8);
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();
            let prevote = HkVote::new_prevote(h, Round::new(0), NilOrVal::Nil, addr);
            let first = provider.sign_vote_at(now, prevote.clone()).expect("the reserve signs");
            assert_eq!(leaf_index(&first.signature.0), Some(0));
            let before = provider.reserve_view();

            // The folder of the reserve file is gone: the write fails.
            std::fs::remove_dir_all(home.file("seat")).unwrap();
            let precommit = HkVote::new_precommit(h, Round::new(0), NilOrVal::Nil, addr);
            assert!(provider.sign_vote_at(now, precommit.clone()).is_err(), "no signature without the file's write");
            assert_eq!(provider.record().stands_at(), (8, 2), "the sign record gave the place before the write");
            assert_eq!(provider.reserve_view(), before, "the reserve has not moved");
            assert!(provider.sign_vote_at(now, precommit.clone()).is_err());
            assert_eq!((provider.record().stands_at(), provider.reserve_view()), ((8, 2), before));

            // The file can be written again.
            std::fs::create_dir_all(home.file("seat")).unwrap();
            let other = HkVote::new_precommit(h, Round::new(0), NilOrVal::Val(v), addr);
            assert!(provider.sign_vote_at(now, other).is_err(), "the place is this message's alone");
            let signed = provider.sign_vote_at(now, precommit.clone()).expect("the same message, once");
            assert!(hashsig_scheme::verify(&precommit.to_sign_bytes(), &signed.signature, &pk));
            assert_eq!(leaf_index(&signed.signature.0), Some(1), "the leaf of the refused request, used once");
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used(), record.repeat_spent()), (2, 2, 1), "charged as a repeat");
            assert_eq!(provider.sign_vote_at(now, precommit.clone()).expect("kept").signature, signed.signature);
            assert_eq!(reserve_record(&reserve).cursor(), 2);
        });
    }

    /// A signature kept from one cursor of a tree is never answered for the other. The
    /// store alone: what the main cursor made is dropped when the reserve is to answer, and
    /// what the reserve made is dropped when the main cursor is to answer. Through the
    /// provider: the main cursor signs a vote with its last leaf, in the same process the
    /// seat is reserve-only, and the same vote asked again is signed by the reserve, with a
    /// reserve leaf and charged as a repeat, not answered with the main cursor's signature;
    /// asked once more it is answered with the reserve's signature and no leaf.
    /// Caught mutant: let the store follow the tree alone (the second request answers the
    /// signature from leaf 32,767).
    #[test]
    fn a_signature_kept_from_one_cursor_of_a_tree_is_never_answered_for_the_other() {
        let item = SignedItem::Vote(b"a vote".to_vec());
        let mark = TreeMark { swaps: 3, position: 1_030 };
        let mut store = SignedAtHeight::new();
        store.follow_key(mark);
        store.follow_cursor(Cursor::Main);
        assert!(store.kept(8, &item).is_none());
        store.keep(8, item.clone(), HkSig(vec![1]));
        store.follow_key(mark);
        store.follow_cursor(Cursor::Main);
        assert_eq!(store.kept(8, &item), Some(HkSig(vec![1])), "the same cursor is answered");
        store.follow_key(mark);
        store.follow_cursor(Cursor::Reserve);
        assert_eq!(store.kept(8, &item), None, "the main cursor's signature is not answered for the reserve");
        store.keep(8, item.clone(), HkSig(vec![2]));
        store.follow_cursor(Cursor::Reserve);
        assert_eq!(store.kept(8, &item), Some(HkSig(vec![2])));
        store.follow_cursor(Cursor::Main);
        assert_eq!(store.kept(8, &item), None, "the reserve's signature is not answered for the main cursor");

        on_big_stack(|| {
            let home = TempHome::new("reserve-cursors");
            let seed = [86u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(seed);
            assert_eq!(sk.attach_tree(seed, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let last = hashsig::CONSENSUS_CAPACITY - 1;
            assert_eq!(sk.raise_floor_of(&pk, last), Some(last));
            let provider = HkSigningProvider::with_record(sk.clone(), record_read_from_its_file(&home));
            let now = make_the_chain_stand(&provider);
            let prevote = HkVote::new_prevote(HkHeight::new(8), Round::new(0), NilOrVal::Nil, provider.address());

            let by_main = provider.sign_vote_at(now, prevote.clone()).expect("the main cursor's last leaf");
            assert_eq!(leaf_index(&by_main.signature.0), Some(last));
            assert_eq!((sk.remaining(), sk.reserve_only()), (0, Ok(())), "the seat is reserve-only now");
            assert_eq!(reserve_record(&reserve).cursor(), 0);

            let by_reserve = provider.sign_vote_at(now, prevote.clone()).expect("the reserve repeats the newest round");
            assert_ne!(by_reserve.signature, by_main.signature, "not the main cursor's signature");
            assert!(hashsig_scheme::verify(&prevote.to_sign_bytes(), &by_reserve.signature, &pk));
            assert_eq!(leaf_index(&by_reserve.signature.0), Some(0));
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used(), record.repeat_spent()), (1, 1, 1));

            let again = provider.sign_vote_at(now, prevote.clone()).expect("the kept signature of the reserve");
            assert_eq!(again.signature, by_reserve.signature);
            assert_eq!(reserve_record(&reserve).cursor(), 1);
        });
    }

    /// The lines of a reserve-only seat. The refusal line of one reason is given once per
    /// height, and of the heights only for the first and every hundredth after it. The line
    /// for a standing chain is given at the first such signature and then once a minute,
    /// with the number of signatures since the line before; every instant is handed in. The
    /// line a seat gets when it becomes reserve-only names the epoch, what it signs, the
    /// stall time, and what is left as leaves and as rounds; without a stall clock it says
    /// so. Every reason of a refusal has its own text and its own thinning.
    /// Caught mutant: log every refusal; give the standing line at every signature; two
    /// reasons with one index.
    #[test]
    fn the_lines_of_a_reserve_only_seat_are_thinned_and_say_what_is_left() {
        let mut line = RefusalLine::default();
        let mut logged = Vec::new();
        for height in 50..=350u64 {
            if line.logs(height) {
                logged.push(height);
            }
            assert!(!line.logs(height), "one line per height at most");
        }
        assert_eq!(logged, vec![50, 150, 250, 350]);

        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut standing = StandingLine::default();
        assert_eq!(standing.signed(t0), Some(1));
        assert_eq!(standing.signed(t0 + s(6)), None);
        assert_eq!(standing.signed(t0 + s(59)), None);
        assert_eq!(standing.signed(t0 + s(60)), Some(3));
        assert_eq!(standing.signed(t0 + s(61)), None);
        assert_eq!(standing.signed(t0 + s(121)), Some(2));

        let view = ReserveView {
            state: ReserveState::Live,
            epoch: 4,
            sealed: true,
            reserve_only: true,
            cursor: 300,
            left: 724,
            budget_left: 500,
            budget_used: 268,
            marked_spent: 20,
            repeat_spent: 12,
            lock_repeats: 0,
            released: false,
        };
        let told = reserve_only_line(&view, Some(s(12)));
        for needle in [
            "epoch 4",
            "its own rotation certificate",
            "newest round",
            "decided nothing for 12 s",
            "724 reserve leaves",
            "500 of them",
            "about 250 rounds",
        ] {
            assert!(told.contains(needle), "`{needle}` missing from: {told}");
        }
        let unfed = reserve_only_line(&view, None);
        assert!(unfed.contains("stall clock is not started") && !unfed.contains("decided nothing for"), "{unfed}");
        // The line names the stall time in effect, whatever it is.
        assert!(told.contains("no sooner than 12 s after"), "{told}");
        let slower = reserve_only_line(&view, Some(s(18)));
        assert!(
            slower.contains("decided nothing for 18 s") && slower.contains("no sooner than 18 s after"),
            "{slower}"
        );
        assert!(!slower.contains("12") && !told.contains("18"), "no number of a stall time that is not in effect");

        let refused = reserve_refused_line(9, 2, Step::Prevote, ReserveRefused::ChainMoves, &view, 236);
        for needle in [
            "height 9",
            "round 2",
            "Prevote",
            "724 reserve leaves",
            "500 of them",
            "236 are kept",
            "no place in the sign record",
        ] {
            assert!(refused.contains(needle), "`{needle}` missing from: {refused}");
        }
        // A budget that has ended before it is spent: the words hold, and the numbers say why.
        let kept_only = ReserveView { cursor: 768, left: 256, budget_left: 0, budget_used: 700, marked_spent: 0, ..view };
        for why in [ReserveRefused::BudgetSpent, ReserveRefused::RepeatPastBudget] {
            let ended = reserve_refused_line(9, 2, Step::Prevote, why, &kept_only, 256);
            for needle in ["budget", "has ended", "256 reserve leaves are left", "0 of them", "256 are kept"] {
                assert!(ended.contains(needle), "`{needle}` missing from: {ended}");
            }
            assert!(!ended.contains("budget is spent") && !ended.contains("chain is spent"), "{ended}");
        }
        let reasons = [
            ReserveRefused::BelowHeight,
            ReserveRefused::AnotherMessage,
            ReserveRefused::EarlierRound,
            ReserveRefused::BelowLastPlace,
            ReserveRefused::ReserveSpent,
            ReserveRefused::ChainMoves,
            ReserveRefused::BudgetSpent,
            ReserveRefused::RepeatPastBudget,
        ];
        assert_eq!(reasons.len(), RESERVE_REASONS);
        for (i, a) in reasons.iter().enumerate() {
            assert!(a.reason() < RESERVE_REASONS);
            for b in &reasons[i + 1..] {
                assert_ne!(a.to_string(), b.to_string(), "{a:?} and {b:?} share a text");
                assert_ne!(a.reason(), b.reason(), "{a:?} and {b:?} share a thinning");
            }
        }

        let minute = standing_line(7, &view);
        for needle in ["signed 7 votes or proposals", "500 budget leaves", "about 250 rounds", "724 reserve leaves"] {
            assert!(minute.contains(needle), "`{needle}` missing from: {minute}");
        }
        assert_eq!(
            NotReserveOnly::MainSigns.to_string(),
            "the ordinary leaves of the seat's key can sign, or their end is not in the signer state file yet"
        );
    }

    /// No leaf of a key signs twice, over a run that mixes the main cursor, the three rules
    /// of the reserve, evidence, new starts (the handle's tree and its reserve built again
    /// from the files, the record read from its file, an empty store) and a swap of the
    /// tree. Every signature verifies under the key of the tree that made it and its
    /// (key, leaf) pair is noted: none is seen twice. The reserve's leaves come from its
    /// file's cursor across every start, and the two trees' files end where the run left
    /// them.
    /// Caught mutant: build the reserve side at cursor 0 at an attach (leaf 0 of the first
    /// tree signs again after the first new start); keep the reserve side across a swap
    /// (the second tree's first reserve signature does not verify under its key).
    #[test]
    fn no_leaf_of_a_key_signs_twice_over_a_run_of_the_rules_new_starts_and_a_swap_of_the_tree() {
        on_big_stack(|| {
            let home = TempHome::new("reserve-run");
            let master = [87u8; 32];
            let (main_0, reserve_0, pk_0) = seat_files(&home, master, 0, |born| born);
            let seed_1 = crate::op_seed(&master, 1);
            let (main_1, reserve_1, pk_1) = seat_files(&home, seed_1, 1, |born| born);
            let record_path = home.file("sign_record.bin");
            let marks = OwnMarks::new();
            let clock = StallClock::new();
            let decided = Instant::now();
            clock.decided_at(decided);
            clock.set_stall_time(crate::stall_time(Duration::from_secs(2), Duration::from_secs(2), Duration::from_secs(2)));
            let now = decided + Duration::from_secs(13);
            let provider_on = |sk: &HkPriv| {
                let record = SignRecord::open(record_path.clone(), test_seat()).expect("the record reads back");
                HkSigningProvider::with_reserve_inputs(sk.clone(), record, marks.clone(), clock.clone())
            };
            let mut used = std::collections::HashSet::new();
            let h8 = HkHeight::new(8);
            let v = crate::HkValue::new(Bytes::from_static(b"V")).id();

            // Start 1: the main cursor of the first tree signs, then ends.
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main_0.clone(), &pk_0), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let provider = provider_on(&sk);
            let addr = provider.address();
            let prevote = |height: HkHeight, round: u32, value: NilOrVal<HkValueId>| {
                HkVote::new_prevote(height, Round::new(round), value, addr)
            };
            let precommit = |height: HkHeight, round: u32, value: NilOrVal<HkValueId>| {
                HkVote::new_precommit(height, Round::new(round), value, addr)
            };
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 0, NilOrVal::Nil)), 1_024);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 0, NilOrVal::Nil)), 1_025);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 1, NilOrVal::Nil)), 1_026);
            end_main(&sk, &pk_0);

            // The reserve: a repeat of the newest round, a vote of the standing chain, and a
            // marked value with its lock.
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 1, NilOrVal::Nil)), 0);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 1, NilOrVal::Nil)), 1);
            assert!(marks.mark(8, v));
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 2, NilOrVal::Val(v))), 2);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 2, NilOrVal::Val(v))), 3);
            drop(provider);

            // Start 2: the tree and its reserve are built again from the files.
            assert_eq!(sk.attach_tree(master, 0, main_0.clone(), &pk_0), Ok(AttachOutcome::UsedUp));
            let provider = provider_on(&sk);
            assert!(provider.sign_vote_at(now, prevote(h8, 0, NilOrVal::Nil)).is_err(), "an earlier round");
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 2, NilOrVal::Val(v))), 4);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 2, NilOrVal::Val(v))), 5);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 3, NilOrVal::Nil)), 6);
            // Evidence of a reserve leaf the cursor has not reached: the next leaf is behind it.
            assert_eq!(sk.own_evidence(&pk_0, 20), Evidence::Reserve { leaf: 20, cursor: 29 });
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 3, NilOrVal::Nil)), 29);
            drop(provider);

            // Start 3: again from the files. The lock of round 2 is rebuilt without a leaf.
            assert_eq!(sk.attach_tree(master, 0, main_0.clone(), &pk_0), Ok(AttachOutcome::UsedUp));
            let provider = provider_on(&sk);
            assert!(provider.sign_vote_at(now, precommit(h8, 2, NilOrVal::Val(v))).is_err(), "an earlier round's lock");
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &prevote(h8, 3, NilOrVal::Nil)), 30);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_0, &precommit(h8, 3, NilOrVal::Nil)), 31);
            assert_eq!(reserve_record(&reserve_0).cursor(), 32);

            // The swap: the seat's next tree becomes the handle's tree.
            assert_eq!(sk.attach_tree(seed_1, 1, main_1.clone(), &pk_1), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let h9 = HkHeight::new(9);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_1, &prevote(h9, 0, NilOrVal::Nil)), 1_024);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_1, &precommit(h9, 0, NilOrVal::Nil)), 1_025);
            end_main(&sk, &pk_1);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_1, &prevote(h9, 1, NilOrVal::Nil)), 0);
            drop(provider);

            // Start 4: a new handle, built from the second tree's files.
            let later = HkPriv::from_seed_unattached(master);
            assert_eq!(later.attach_tree(seed_1, 1, main_1.clone(), &pk_1), Ok(AttachOutcome::UsedUp));
            let provider = provider_on(&later);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_1, &prevote(h9, 1, NilOrVal::Nil)), 1);
            assert_eq!(sign_noted(&provider, now, &mut used, &pk_1, &precommit(h9, 1, NilOrVal::Nil)), 2);

            assert_eq!(used.len(), 18);
            assert_eq!(used.iter().filter(|(key, _)| *key == pk_0.0).count(), 13);
            assert_eq!(reserve_record(&reserve_0).cursor(), 32, "the first tree's reserve file is where the swap left it");
            assert_eq!(reserve_record(&reserve_1).cursor(), 3);
        });
    }

    /// A repeat that is no lock is refused by the rule once the budget has ended, before the
    /// sign record is asked. The rule alone: a held place of the newest round that is no
    /// lock is refused with a budget of 0, signed again while budget is left, signed again
    /// when this process keeps the signature it made for it (no leaf is needed), and a lock
    /// is repeated after the budget. Through the provider, with the last budget leaf spent:
    /// in the same process the kept vote is answered and the sign record counts the
    /// request; in a later process, which keeps no signature, the same vote is refused, the
    /// sign record counts neither an allowed nor a refused request, and nothing is written.
    /// Caught mutant: ask the sign record first (it counts one allowed request for each
    /// request that gets no signature); refuse a vote this process keeps.
    #[test]
    fn a_repeat_that_is_no_lock_is_refused_before_the_sign_record_is_asked_once_the_budget_has_ended() {
        let digest = [7u8; 32];
        let facts = |lock: bool, budget_left: u64, kept_here: bool| ReserveFacts {
            place: PlaceView::Held { held: Held { digest, lock, newest_round: true }, carried: false },
            digest,
            marked: false,
            standing: true,
            leaves_left: 256,
            budget_left,
            kept_here,
        };
        let repeat = |lock: bool| ReserveVerdict::Sign(ReserveCharge::Repeat { lock });
        assert_eq!(reserve_rule(&facts(false, 0, false)), ReserveVerdict::Refuse(ReserveRefused::RepeatPastBudget));
        assert_eq!(reserve_rule(&facts(false, 1, false)), repeat(false), "budget is left");
        assert_eq!(reserve_rule(&facts(false, 0, true)), repeat(false), "kept by this process: no leaf is needed");
        assert_eq!(reserve_rule(&facts(true, 0, false)), repeat(true), "a lock is repeated after the budget");

        on_big_stack(|| {
            let home = TempHome::new("reserve-repeat");
            let seed = [88u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |mut record| {
                for _ in 0..hashsig::RESERVE_BUDGET - 1 {
                    record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
                }
                record
            });
            let sk = reserve_only_seat(seed, &main, &pk);
            let provider = HkSigningProvider::with_record(sk.clone(), record_read_from_its_file(&home));
            let now = make_the_chain_stand(&provider);
            let prevote = HkVote::new_prevote(HkHeight::new(8), Round::new(0), NilOrVal::Nil, provider.address());
            let first = provider.sign_vote_at(now, prevote.clone()).expect("the last budget leaf");
            assert_eq!(leaf_index(&first.signature.0), Some(767));
            assert_eq!((provider.reserve_view().budget_left, provider.record().allowed_since_lift()), (0, 1));

            // In the same process the vote is kept: it is answered, and the record counts it.
            let again = provider.sign_vote_at(now, prevote.clone()).expect("the kept signature");
            assert_eq!(again.signature, first.signature);
            assert_eq!(provider.record().allowed_since_lift(), 2);
            drop(provider);

            // A later process keeps no signature: the rule refuses, the record is not asked.
            let record = SignRecord::open(home.file("sign_record.bin"), test_seat()).expect("the record reads back");
            let provider = HkSigningProvider::with_record(sk.clone(), record);
            let now = make_the_chain_stand(&provider);
            let bytes = std::fs::read(&reserve).unwrap();
            for _ in 0..3 {
                assert!(provider.sign_vote_at(now, prevote.clone()).is_err(), "no lock, and the budget has ended");
            }
            assert_eq!(provider.record().allowed_since_lift(), 0, "the sign record was not asked");
            assert_eq!(provider.record().refused_asks().total(), 0);
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes, "nothing is written");
        });
    }

    /// A floor at the end of the tree goes into the state file through the main cursor
    /// before the reserve signs. A verified signature of this seat's key from the last leaf
    /// of its tree leaves the main cursor with no leaf, in memory: the state file still
    /// says 1,024 and the seat is not reserve-only. The next vote goes to the main cursor:
    /// it gets no signature, the state file then records the tree as used up, and no
    /// reserve leaf was taken. The same vote, asked again, is signed from the reserve as a
    /// repeat of the place the sign record holds.
    /// Caught mutant: let a floor at the end make the seat reserve-only (the first vote is
    /// signed from reserve leaf 0 while the state file still says 1,024).
    #[test]
    fn a_floor_at_the_end_of_the_tree_is_written_by_the_main_cursors_next_request_before_the_reserve_signs() {
        on_big_stack(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let home = TempHome::new("reserve-end-floor");
            let seed = [89u8; 32];
            let (main, reserve, pk) = seat_files(&home, seed, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(seed);
            assert_eq!(sk.attach_tree(seed, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let provider = HkSigningProvider::with_record(sk.clone(), record_read_from_its_file(&home));
            let now = make_the_chain_stand(&provider);
            let addr = provider.address();
            let end = hashsig::CONSENSUS_CAPACITY;

            // A signature of this seat's key from the last leaf of its tree, verified here.
            let elsewhere = HkPriv::from_seed(seed);
            assert_eq!(elsewhere.raise_floor_of(&pk, end - 1), Some(end - 1));
            let seen = HkVote::new_prevote(HkHeight::new(7), Round::new(0), NilOrVal::Nil, addr);
            let foreign = signed_elsewhere(&elsewhere, &seen);
            assert_eq!(leaf_index(&foreign.0), Some(end - 1));
            rt.block_on(async {
                assert!(provider.verify_signed_vote(&seen, &foreign, &pk).await.unwrap().is_valid());
            });
            assert_eq!((sk.remaining(), sk.used(), state_header(&main)), (0, 1_024, 1_024));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));

            // The next vote goes to the main cursor, which writes the end of its tree.
            let prevote = HkVote::new_prevote(HkHeight::new(8), Round::new(0), NilOrVal::Nil, addr);
            assert!(provider.sign_vote_at(now, prevote.clone()).is_err(), "the main cursor has no leaf to sign with");
            assert_eq!((sk.used(), state_header(&main)), (end, end), "the state file records the tree as used up");
            assert_eq!(reserve_record(&reserve).cursor(), 0, "no reserve leaf before the state file was written");
            assert_eq!(provider.record().stands_at(), (8, 1), "the vote has its place in the sign record");

            // Asked again, the vote is signed from the reserve, as a repeat of that place.
            assert_eq!(sk.reserve_only(), Ok(()));
            let signed = provider.sign_vote_at(now, prevote.clone()).expect("the reserve signs the vote");
            assert!(hashsig_scheme::verify(&prevote.to_sign_bytes(), &signed.signature, &pk));
            assert_eq!(leaf_index(&signed.signature.0), Some(0));
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used(), record.repeat_spent()), (1, 1, 1));
        });
    }
}
