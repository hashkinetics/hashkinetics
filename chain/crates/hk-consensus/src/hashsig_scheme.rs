//! HkHashScheme — the hash-based consensus signing scheme (P1 gate 1, Stage 1).
//!
//! Implements Malachite's `SigningScheme` over `hk-crypto::hashsig` (stateful LMS/HSS
//! signatures on SHAKE-256). This is the scheme that replaces stock Ed25519 for
//! consensus votes; Stage 1 builds and unit-tests it standalone (the node is untouched
//! and stays green). Stage 2 sets `HkContext::SigningScheme = HkHashScheme` and rewires
//! the provider/codec/genesis/keyfile (see docs/HASHSIG-CONSENSUS-SWAP.md).
//!
//! Trait-bound notes:
//! - `Signature` wraps LMS sig bytes in a newtype so it gets Clone/Eq/Ord (hbs-lms's
//!   own Signature type has none of these).
//! - `PrivateKey` is a **non-cloning handle**: a shared slot (`Arc<Mutex<..>>`) + the 32-byte
//!   seed. Cloning shares the slot and the signer in it (never forks leaf state); the mutex
//!   serializes a validator's own signing — which is exactly what one-time-leaf safety requires.
//!
//! The slot: the handle's shared state is the signer it signs with (or none: no tree is
//! attached), a hold, and a floor. A hold keeps the key silent: while one stands the handle
//! signs nothing and spends no leaf. There are two: the state file of the seat's tree is there
//! and the tree could not be attached to it (`Hold::NotReadable`: the file cannot be read, or
//! the record of a used-up tree that an attach under a floor at the end of the tree writes
//! first could not be written; `retry_attach` lifts the hold in the same process once the
//! attach goes through), and the key the chain registers
//! for the seat is not the key of the tree this node derives (`Hold::KeyNotRegistered`). The
//! floor is a lower bound on the position of the slot's tree. It lives in the slot, outside
//! the signer, so it can rise while no tree is attached (`raise_floor`), and every attach made
//! through the slot (`attach_tree`, `retry_attach`) resumes at or above it.
//!
//! Evidence (`HkPriv::own_evidence`). A signature that verifies under the key of the slot's
//! tree names the leaf it used (`hk_crypto::hashsig::leaf_index`): that leaf is spent, whoever
//! made the signature and whatever the state file says. Evidence is routed BY KEY: the call
//! takes the key the signature verified under, and a key that is not the slot's tree's
//! changes nothing. For the slot's tree the floor rises to the leaf after the evidence, it
//! binds the attached tree at once (the next signature is made at or above it, and the state
//! file holds that position first: `HashSigner::raise_floor`), and it is kept in the slot
//! while the key is held or no tree is attached. A leaf inside the reserve's range of a tree
//! that was born with a reserve does not move the main floor: it is answered as the cursor
//! the reserve must rise to, a value for whoever keeps that cursor.
//!
//! What the evidence rule covers is said in `hk_crypto::hashsig`'s module text, with what it
//! does NOT cover: leaves spent after the last evidence, an image of the whole home until
//! later blocks are synced, and the reserve's cursor beyond what the next paragraph says.
//!
//! The reserve side of the slot. A tree made by this release keeps its first
//! `hk_crypto::hashsig::RESERVE_LEAVES` leaves under a cursor of their own, in the reserve
//! file beside its main state file (`hk_crypto::hashsig::reserve_file_name`). `attach_tree`
//! looks at that file, with the one reader, BEFORE it attaches the main state file, and
//! keeps what it found in the slot: the signer of the reserve when the file is whole, live
//! and this tree's, and otherwise the word for what stands there (`ReserveState`). Four
//! things follow from it:
//! - The guard on the main position. While a reserve file of the tree is live, or is there
//!   and cannot be judged (it cannot be read, or it is damaged), the main state file is
//!   attached with a floor of `MAIN_BIRTH_POSITION`: a main position below the reserve's end
//!   is refused, the tree resumes at the first leaf behind the reserve, and no main
//!   signature uses a leaf the reserve's cursor may have used.
//! - RESERVE-ONLY (`HkPriv::reserve_only`). The reserve signs only while ALL of these hold,
//!   looked at under one lock with the signature: the key is the one that was registered
//!   for the seat at the attach (no `Hold::KeyNotRegistered` stands); the main cursor cannot
//!   sign (its tree is used up or retired, with the end of the tree as its WRITTEN position,
//!   or its state file is held because it cannot be read); the reserve file is
//!   usable (a pending birth record is not: a tree that is born and not written is not
//!   reserve-only); and THE SEAL holds: this process has seen the main state path of the
//!   tree hold a durable entry (the file it read, the record of a used-up tree, an entry it
//!   could not read). An attach that found nothing at the main path does not seal. So
//!   whenever a reserve signature leaves this node, an earlier release started on the same
//!   home resumes behind the reserve or signs nothing. A floor that stands at the end of
//!   the tree above a lower written position does not make the seat reserve-only: the next
//!   request goes to the main cursor, which writes the record of a used-up tree and signs
//!   nothing, and only then does the reserve take over. The same holds at an attach: a key
//!   that is held only because that record could not be written to a state file that was
//!   read (`HkPriv::held_for_end_write`) is not reserve-only. It signs nothing, from its
//!   reserve neither, until a retry of the attach has written the record.
//! - Evidence inside the reserve's range is applied here: for a leaf AT OR ABOVE the cursor
//!   that the reserve's record holds, the cursor of the reserve rises to the leaf after the
//!   evidence plus `RESERVE_EVIDENCE_MARGIN`, in the reserve file first, before the reserve
//!   signs again, and never down. A leaf BELOW that cursor is behind it already and asks
//!   nothing: that is every leaf this home's reserve took or passed, in this process or in
//!   an earlier one. The raises that were written are counted (`HkPriv::reserve_raises`).
//! - A main state file that itself stands inside the reserve's range, beside a reserve file
//!   that guards the main position: the cursor of the reserve is raised to that position
//!   before the reserve signs (`HkPriv::attach_tree`), with one `error!` line. The raise is
//!   made whenever that position was read, whatever the attach then answers: also for an
//!   attach that ends held, and for a file the attach does not answer as this key's state
//!   (the line says which).
//!
//! WHAT the reserve signs is not decided here: the signing provider judges every request
//! by its rules and by the sign record first (`crate::provider`), and only then asks this
//! handle for a leaf (`HkPriv::sign_reserve`). What the reserve does not cover is said in
//! `hk_crypto::hashsig`'s module text.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use malachitebft_core_types::SigningScheme;

use hk_crypto::hash::shake256_32;
pub use hk_crypto::hashsig::AttachOutcome;
use hk_crypto::hashsig::{
    self, HashSigPublic, HashSigner, NoReserve, ReserveCharge, ReserveClass, ReserveRefusal, ReserveSignRefusal,
    SignRefusal,
};

use crate::context::DOM_VALIDATOR_ADDR;
use crate::HkAddress;

/// LMS/HSS signature bytes — a consensus signature is exactly
/// `hk_crypto::hashsig::CONSENSUS_SIG_LEN` = 9,140 bytes (RZ-1: `verify` refuses any other
/// length before parsing). Newtype for the Clone/Eq/Ord bounds.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HkSig(pub Vec<u8>);

impl From<Vec<u8>> for HkSig {
    fn from(v: Vec<u8>) -> Self {
        HkSig(v)
    }
}

/// LMS/HSS public key bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HkPub(pub Vec<u8>);

/// Why a handle's key is held silent (`HkPriv::hold`). While a hold stands the handle signs
/// nothing and spends no leaf, whatever tree it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// No hold: the handle signs with the tree it holds, when it holds one.
    None,
    /// The state file of the seat's tree (`epoch`) is at `path` and the tree could not be
    /// attached to it; `reason` says why. Either the file could not be read, or it was read
    /// and the record of a used-up tree, which an attach under a floor at the end of the tree
    /// writes first, could not be written to it (`AttachOutcome::NotReadable` is the answer
    /// to both). The file was not copied or renamed, and no tree is attached. The tree waits
    /// in the slot: `HkPriv::retry_attach` makes the same attach again and lifts the hold
    /// once it goes through. Which of the two causes holds the key is answered by
    /// `HkPriv::held_for_end_write`: a key held for the write signs nothing at all, a key
    /// whose file cannot be read can sign from its reserve (`HkPriv::reserve_only`).
    NotReadable { epoch: u64, path: PathBuf, reason: String },
    /// The key the chain registers for this seat at `epoch` is not the key of the tree this
    /// node derives for it. No file of that tree was opened, and the handle keeps what it
    /// held. An `HkPriv::attach_tree` whose key matches lifts the hold.
    KeyNotRegistered { epoch: u64 },
}

/// The error value of `HkPriv::attach_tree`: the tree built from the seed does not have the
/// key that was expected. Nothing was opened and nothing was swapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyNotRegistered {
    /// The epoch the attach was asked for.
    pub epoch: u64,
    /// The key of the tree the seed gives.
    pub derived: HkPub,
    /// The key the caller expected (the one the validator set registers for the seat).
    pub expected: HkPub,
}

impl std::fmt::Display for KeyNotRegistered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the key registered for this seat at epoch {} is not the key this node derives for that epoch; no state \
             file was opened and the signer is unchanged",
            self.epoch
        )
    }
}

impl std::error::Error for KeyNotRegistered {}

/// Why a handle gave no signature (`HkPriv::sign_or_cause`). In every case nothing was
/// released and no leaf was spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoSignature {
    /// No tree is attached to the handle and no hold stands: a handle built without a tree
    /// before its first attach, or after an attach that found no state file.
    NoTree,
    /// `Hold::NotReadable` stands.
    NotReadable { epoch: u64, path: PathBuf, reason: String },
    /// `Hold::KeyNotRegistered` stands.
    KeyNotRegistered { epoch: u64 },
    /// The attached tree is used up (every leaf spent, or the tree was retired).
    UsedUp,
    /// The state file at `path` could not be written with the next position (`error` is the
    /// write's own), so no signature was released; the next request uses the same leaf.
    StateNotWritten { path: PathBuf, error: String },
    /// The attached tree's key state could not be opened or advanced.
    KeyState,
}

impl std::fmt::Display for NoSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoSignature::NoTree => write!(
                f,
                "no signer tree is attached to this node's consensus key, so it signs nothing; no leaf is spent"
            ),
            NoSignature::NotReadable { epoch, path, reason } => write!(
                f,
                "this seat's key (epoch {epoch}) is held because its signer state file {} cannot be read, or the \
                 record of a used-up tree cannot be written to it ({reason}); nothing is signed and no leaf is spent. \
                 Keep the file as it is and make it and its folder readable and writable for the user this node runs \
                 as (chown or chmod), with free space in the home; the hold ends once the file has been read and \
                 attached, and no restart is needed",
                path.display()
            ),
            NoSignature::KeyNotRegistered { epoch } => write!(
                f,
                "the key the chain registers for this seat at epoch {epoch} is not the key this node derives for that \
                 epoch; this seat signs nothing and spends no leaf until a rotation to a key of this node commits"
            ),
            NoSignature::UsedUp => write!(f, "the signer tree is used up"),
            NoSignature::StateNotWritten { path, error } => write!(
                f,
                "the signer state file {} could not be written ({error}; temp file {}). Free space or give the home \
                 to this node's user; signing starts again by itself",
                path.display(),
                path.with_extension("tmp").display()
            ),
            NoSignature::KeyState => write!(f, "the signer tree's key state could not be opened or advanced"),
        }
    }
}

/// How far above the leaf after the evidence the cursor of a reserve is asked to rise
/// (`Evidence::Reserve`): 8 leaves.
pub const RESERVE_EVIDENCE_MARGIN: u64 = 8;

/// What `HkPriv::own_evidence` did with the leaf number of a signature that verified under
/// a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The key is not the key of the slot's tree (or the slot stands for no tree yet):
    /// nothing was done.
    NotThisTree,
    /// The number is no leaf of a consensus tree (at or above
    /// `hk_crypto::hashsig::CONSENSUS_CAPACITY`): nothing was done.
    NoLeaf,
    /// The leaf belongs to the main range of the slot's tree: it lies at or above
    /// `hk_crypto::hashsig::RESERVE_LEAVES`, or the tree has no reserve. The main floor is
    /// now at least the leaf after it. `floor` is the slot's floor after the call and
    /// `raised` says whether this call moved it. `stood_at` is the leaf the attached tree
    /// would have signed with next, read before the call; `None` while no tree is attached
    /// (the key is held, or its state file was not found).
    Main { leaf: u64, stood_at: Option<u64>, floor: u64, raised: bool },
    /// The leaf lies in the reserve's range (below `hk_crypto::hashsig::RESERVE_LEAVES`) of a
    /// tree that was born with a reserve. The main floor did not move. The cursor of the
    /// reserve must rise to `cursor`: the leaf after the evidence plus
    /// `RESERVE_EVIDENCE_MARGIN`, and the end of the reserve at most. The slot keeps the
    /// highest value asked for (`HkPriv::reserve_floor`), and the handle applies it to the
    /// reserve file itself (`HkPriv::settle_reserve_evidence`, and before every reserve
    /// signature): a caller writes no reserve file for it. A leaf BELOW the cursor that the
    /// record of the reserve holds is answered with the same value and asks nothing: it is
    /// behind the cursor already (a leaf the reserve of this home took or passed, in this
    /// process or in an earlier one), and the slot keeps nothing for it.
    Reserve { leaf: u64, cursor: u64 },
}

/// How long `HkPriv::settle_reserve_evidence` waits after a write of the reserve file that
/// failed before it tries that write again: 10 seconds.
pub const RESERVE_WRITE_RETRY: Duration = Duration::from_secs(10);

/// Is the line for a reserve file that could not be written with a raised cursor given for
/// the failure that follows `earlier` earlier ones? For the first and for every hundredth
/// after it.
fn logs_reserve_write_failure(earlier: u64) -> bool {
    earlier % 100 == 0
}

/// The raises of a reserve's cursor that this process wrote for the slot's tree
/// (`HkPriv::reserve_raises`): raises that charge nothing, made for leaves that are known to
/// be spent without the reserve's own record (a verified signature from a reserve leaf at or
/// above the cursor; a main state file that stood inside the reserve's range). Counted when
/// the reserve file holds the higher cursor; 0 again when the slot turns to another tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReserveRaises {
    /// How many raises were written.
    pub raises: u64,
    /// How many leaves the cursor passed in them, in all: leaves no signature of this
    /// process used.
    pub leaves: u64,
}

impl Evidence {
    /// Did the evidence name a leaf the attached tree had not reached: a leaf of the main
    /// range at or above the leaf the tree would have signed with next? Then this process
    /// did not make that signature with the tree it holds. False while no tree is attached
    /// (there is no position to compare with) and for every other answer.
    pub fn leaf_not_reached(&self) -> bool {
        matches!(self, Evidence::Main { leaf, stood_at: Some(position), .. } if leaf >= position)
    }
}

/// Which tree a handle holds and where it stands (`HkPriv::tree_mark`), for a caller that
/// keeps something a tree made. `swaps` counts the swaps of the handle's tree: it rises
/// whenever an attach or a rotation puts a tree into the handle or takes one out, so two
/// marks with one `swaps` are marks of one tree. `position` is the tree's written position
/// (`HkPriv::used`), 0 while no tree is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeMark {
    pub swaps: u64,
    pub position: u64,
}

/// The two signs of a second signer that a node counts (`HkPriv::count_alarm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondSigner {
    /// A signature of this seat's own key used a leaf the tree of this process had not
    /// reached.
    LeafNotReached,
    /// A signature of this seat's own key stands at a place where this seat's sign record
    /// holds another message, or none.
    AnotherMessage,
}

/// The counts of `HkPriv::count_alarm`, per process: how often each sign of a second signer
/// was counted, and the height of the last one. Read-only (`HkPriv::alarm_counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlarmCounts {
    /// `SecondSigner::LeafNotReached`, counted.
    pub leaf_alarms: u64,
    /// The height of the last one; `None` before the first.
    pub leaf_alarm_height: Option<u64>,
    /// `SecondSigner::AnotherMessage`, counted.
    pub twin_alarms: u64,
    /// The height of the last one; `None` before the first.
    pub twin_alarm_height: Option<u64>,
}

/// What a handle found at the reserve file of its tree (`HkPriv::reserve_view`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveState {
    /// No reserve file was looked for: no tree was attached through `HkPriv::attach_tree`
    /// yet, or the tree was put into the handle by `rotate_to` or `into_persistent`, which
    /// know no reserve.
    NotLooked,
    /// Nothing stands at the reserve file's path.
    Absent,
    /// Whole, live and this tree's: the reserve signs when the seat is reserve-only.
    Live,
    /// The tree's birth record, not made live.
    Pending,
    /// A record that is closed for good.
    Void,
    /// A whole record of that epoch that carries another key's id.
    AnotherKey,
    /// A file that is short, damaged or the record of another epoch.
    Unusable,
    /// An entry that could not be read. It is read again by
    /// `HkPriv::look_at_reserve_again` and by `HkPriv::retry_attach`.
    NotReadable,
}

impl ReserveState {
    /// The word for this state in a status field: `none`, `live`, `pending`, `void`,
    /// `unusable` or `unreadable`.
    pub fn as_str(self) -> &'static str {
        match self {
            ReserveState::NotLooked | ReserveState::Absent => "none",
            ReserveState::Live => "live",
            ReserveState::Pending => "pending",
            ReserveState::Void => "void",
            ReserveState::AnotherKey | ReserveState::Unusable => "unusable",
            ReserveState::NotReadable => "unreadable",
        }
    }

    /// Does a reserve file in this state guard the main position: is it live, or is it
    /// there without a verdict (it cannot be read, or it is damaged), so that leaves below
    /// `hk_crypto::hashsig::RESERVE_LEAVES` may have been used under its cursor?
    fn guards_main_position(self) -> bool {
        matches!(self, ReserveState::Live | ReserveState::NotReadable | ReserveState::Unusable)
    }
}

/// Why a seat is not reserve-only (`HkPriv::reserve_only`): which of the conditions does not
/// hold, the first one in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReserveOnly {
    /// `Hold::KeyNotRegistered` stands: the key is not the one the chain registers for the
    /// seat, and it signs nothing, from its reserve neither.
    KeyNotRegistered,
    /// No tree is attached and no hold stands: no state file was found at the main path.
    NoTree,
    /// The main cursor can sign, or the end of its tree is not its written position yet (a
    /// floor stands at the end above it): every request goes to the main cursor, whose next
    /// request writes that position before it answers that the tree is used up. It is also
    /// the answer while the key is held only because that position could not be written at
    /// an attach (`HkPriv::held_for_end_write`): the retry of the attach writes it.
    MainSigns,
    /// The seal does not hold: this process has not seen the main state path of the tree
    /// hold a durable entry.
    NotSealed,
    /// The reserve file is not usable; the state says what stands there.
    NoReserve(ReserveState),
}

impl std::fmt::Display for NotReserveOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotReserveOnly::KeyNotRegistered => {
                write!(f, "the key is not the one the chain registers for this seat")
            }
            NotReserveOnly::NoTree => write!(f, "no state file of the seat's tree was found"),
            NotReserveOnly::MainSigns => write!(
                f,
                "the ordinary leaves of the seat's key can sign, or their end is not in the signer state file yet"
            ),
            NotReserveOnly::NotSealed => {
                write!(f, "this process has not seen a main state file of the seat's tree")
            }
            NotReserveOnly::NoReserve(state) => write!(f, "the seat's tree has no usable reserve file ({})", state.as_str()),
        }
    }
}

/// Why the reserve of a handle's tree gave nothing (`HkPriv::sign_reserve`,
/// `HkPriv::release_reserve`). No signature left the handle in any of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoReserveLeaf {
    /// The seat is not reserve-only. Nothing was written and no leaf was spent.
    NotReserveOnly(NotReserveOnly),
    /// The record of the reserve gave no leaf, or no release, or the signer of the reserve
    /// asked it for none. Nothing was written. No leaf: the reserve is spent
    /// (`ReserveRefusal::Spent`); its budget is spent (`ReserveRefusal::BudgetSpent`); the
    /// budget is not spent and the leaves that are left are the kept ones
    /// (`ReserveRefusal::KeptLeaves`, with the leaves left and the leaves kept); the lock
    /// repeats are made (`ReserveRefusal::LockRepeatsSpent`); the key state did not open at
    /// the leaf, which is not spent (`ReserveRefusal::KeyNotOpened`); the key state failed
    /// `hk_crypto::hashsig::RESERVE_KEY_FAILURES` times in a row and no further leaf is
    /// tried (`ReserveRefusal::KeyHeld`). No release: it was made
    /// (`ReserveRefusal::Released`); or fewer than `hk_crypto::hashsig::RESERVE_RELEASE`
    /// leaves are left, and the release is NOT made and stays to be made
    /// (`ReserveRefusal::TooFewLeft`, with the leaves left).
    Record(ReserveRefusal),
    /// The reserve file could not be written, so nothing was signed and no leaf was spent;
    /// the next request takes the same leaf.
    NotWritten { path: PathBuf, error: String },
    /// The reserve file holds the cursor behind `leaf` and no signature could be made with
    /// it. The leaf is given up.
    KeyState { leaf: u64 },
    /// The reserve file holds the cursor behind `leaf`, and the signature that was made
    /// carries another leaf number or none. It was dropped. The leaf is given up.
    AnotherLeaf { leaf: u64, found: Option<u64> },
}

impl std::fmt::Display for NoReserveLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoReserveLeaf::NotReserveOnly(why) => write!(f, "the reserve does not sign: {why}"),
            NoReserveLeaf::Record(why) => write!(f, "{why}"),
            NoReserveLeaf::NotWritten { path, error } => write!(
                f,
                "the reserve file {} could not be written ({error}; temp file {}), so nothing was signed and no \
                 reserve leaf was spent. Free space or give the home to this node's user; the reserve signs again \
                 by itself",
                path.display(),
                path.with_extension("tmp").display()
            ),
            NoReserveLeaf::KeyState { leaf } => write!(
                f,
                "the key state of the reserve could not be opened or advanced at leaf {leaf}; that leaf is given up"
            ),
            NoReserveLeaf::AnotherLeaf { leaf, found } => write!(
                f,
                "the signature made for reserve leaf {leaf} carries {}; it was dropped and that leaf is given up",
                match found {
                    Some(found) => format!("leaf number {found}"),
                    None => "no leaf number".to_string(),
                }
            ),
        }
    }
}

impl From<ReserveSignRefusal> for NoReserveLeaf {
    fn from(refusal: ReserveSignRefusal) -> Self {
        match refusal {
            ReserveSignRefusal::Record(why) => NoReserveLeaf::Record(why),
            ReserveSignRefusal::NotWritten { path, error } => NoReserveLeaf::NotWritten { path, error },
            ReserveSignRefusal::KeyState { leaf } => NoReserveLeaf::KeyState { leaf },
            ReserveSignRefusal::AnotherLeaf { leaf, found } => NoReserveLeaf::AnotherLeaf { leaf, found },
        }
    }
}

/// The reserve of a handle's tree as it stands (`HkPriv::reserve_view`). Read-only numbers
/// for status fields and texts; every count is 0 unless the state is `ReserveState::Live`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveView {
    /// What stands at the reserve file of the handle's tree.
    pub state: ReserveState,
    /// The epoch of the tree the reserve file was looked for; 0 while none was.
    pub epoch: u64,
    /// The seal: this process has seen the main state path of the tree hold a durable entry.
    pub sealed: bool,
    /// The seat is reserve-only: every condition of `HkPriv::reserve_only` holds.
    pub reserve_only: bool,
    /// The reserve leaf the next reserve signature uses.
    pub cursor: u64,
    /// The reserve leaves that are left.
    pub left: u64,
    /// How many more leaves can be charged to the budget (never more than `left`).
    pub budget_left: u64,
    /// The leaves charged to the budget so far.
    pub budget_used: u64,
    /// The leaves spent for marked values.
    pub marked_spent: u64,
    /// The leaves spent for repeats, charged to the budget or not.
    pub repeat_spent: u64,
    /// The lock repeats made after the budget was spent.
    pub lock_repeats: u64,
    /// The one release has been made.
    pub released: bool,
}

impl ReserveView {
    /// The budget that is left, as rounds of a standing chain: a round takes two leaves of
    /// a seat (a prevote and a precommit).
    pub fn rounds_left(&self) -> u64 {
        self.budget_left / 2
    }
}

/// The reserve side of a slot: what `HkPriv::attach_tree` found at the reserve file of the
/// slot's tree, and the signer of the reserve when the file is usable.
struct ReserveSide {
    /// The epoch the reserve file was looked for.
    epoch: u64,
    /// The path the reserve file is asked at: the name of `epoch` beside the main state
    /// file. `None` while no reserve file was looked for.
    path: Option<PathBuf>,
    /// The tree's key as its key generation left it, kept only while the reserve file could
    /// not be read: a later look builds the signer from it.
    key: Option<hashsig::ReserveKey>,
    /// The signer of the reserve; `Some` exactly while `state` is `ReserveState::Live`.
    signer: Option<Box<hashsig::ReserveSigner>>,
    /// What the last look found.
    state: ReserveState,
    /// The line for a seat that became reserve-only has been given for this tree
    /// (`HkPriv::note_reserve_only`).
    told: bool,
    /// When `HkPriv::settle_reserve_evidence` last failed to write the reserve file with a
    /// raised cursor; `None` when it never did, and again once a raise was written.
    write_failed: Option<Instant>,
    /// How many such writes have failed since this side was made: its line is given for
    /// the first and for every hundredth (`logs_reserve_write_failure`).
    write_failures: u64,
}

impl ReserveSide {
    /// No reserve file was looked for.
    fn none() -> Self {
        ReserveSide {
            epoch: 0,
            path: None,
            key: None,
            signer: None,
            state: ReserveState::NotLooked,
            told: false,
            write_failed: None,
            write_failures: 0,
        }
    }

    /// The reserve side of the tree `tree` of `epoch` whose main state file is asked at
    /// `main_path`: the reserve file is the one of that epoch in the same folder, and it is
    /// looked at once, here. `key` is the tree's key as its key generation left it.
    fn beside(main_path: &std::path::Path, epoch: u64, key: Option<hashsig::ReserveKey>, tree: &HkPub) -> Self {
        let path = main_path.parent().map(|home| home.join(hashsig::reserve_file_name(epoch)));
        let mut side = ReserveSide { epoch, path, key, ..ReserveSide::none() };
        side.look(tree);
        side
    }

    /// Read the reserve file through the one reader (`hk_crypto::hashsig::read_reserve`) for
    /// the tree `tree`, and keep what it says. Only the class "usable" builds the signer.
    /// Nothing is done when a signer stands already, or when no key is kept to build one
    /// from. Nothing is written in any case.
    fn look(&mut self, tree: &HkPub) {
        if self.signer.is_some() {
            return;
        }
        let (Some(path), Some(key)) = (self.path.as_ref(), self.key.take()) else {
            return;
        };
        match hashsig::read_reserve(path, self.epoch, &tree.0) {
            ReserveClass::Usable { real, record } => match key.signer(real, record) {
                Ok(signer) => {
                    self.signer = Some(Box::new(signer));
                    self.state = ReserveState::Live;
                }
                Err(_) => self.state = ReserveState::Unusable,
            },
            ReserveClass::NotReadable(_) => {
                self.key = Some(key);
                self.state = ReserveState::NotReadable;
            }
            ReserveClass::NoReserve(why) => {
                self.state = match why {
                    NoReserve::Absent => ReserveState::Absent,
                    NoReserve::Unusable { .. } => ReserveState::Unusable,
                    NoReserve::AnotherKey { .. } => ReserveState::AnotherKey,
                    NoReserve::Void { .. } => ReserveState::Void,
                    NoReserve::Pending { .. } => ReserveState::Pending,
                };
            }
        }
    }
}

/// The floor a main state file is attached with: the slot's own floor, and the first leaf
/// behind the reserve when a reserve file of the tree guards the main position
/// (`ReserveState::guards_main_position`) and the slot's floor lies below it
/// (`hk_crypto::hashsig::main_position_allowed`). An attach never resumes below its floor,
/// so a main position inside the reserve's range is refused: the tree resumes at
/// `MAIN_BIRTH_POSITION`.
fn main_attach_floor(floor: u64, reserve: ReserveState) -> u64 {
    if hashsig::main_position_allowed(floor, reserve.guards_main_position()) {
        floor
    } else {
        hashsig::MAIN_BIRTH_POSITION
    }
}

/// The position the main state file at `path` holds by itself, whatever floor an attach is
/// made with: the higher of the position in its header (the first 8 bytes, little-endian)
/// and the leaf counter at the front of the key state behind it (8 bytes, big-endian), the
/// two numbers an attach resumes from. Read through the one reader
/// (`hk_crypto::hashsig::read_state_entry`); nothing is written. `None` when the path names
/// nothing, when the entry could not be read, and for fewer than 16 bytes. The bytes are not
/// judged here: the caller uses the number whatever the attach behind it answers, and its
/// line says what that attach said of the bytes (`MainFileWord`).
fn main_file_position(path: &std::path::Path) -> Option<u64> {
    let hashsig::StateEntry::Bytes { bytes, .. } = hashsig::read_state_entry(path) else {
        return None;
    };
    let header = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
    let counter = u64::from_be_bytes(bytes.get(8..16)?.try_into().ok()?);
    Some(header.max(counter))
}

/// Is the main state file read by itself (`main_file_position`) before it is attached with
/// the floor `floor`? While a reserve file in the state `reserve` guards the main position:
/// the guard of the reserve needs the file's own position. And under a floor at the end of
/// the tree: an attach of a file that was read can then end held for a write
/// (`attach_held_for_end_write`).
fn reads_main_file_first(floor: u64, reserve: ReserveState) -> bool {
    reserve.guards_main_position() || floor >= hashsig::CONSENSUS_CAPACITY
}

/// Is an attach that answered `outcome` held for a WRITE, and not for a read? The classed
/// attach answers `AttachOutcome::NotReadable` for an entry it could not read, and also for
/// a file it read as this key's state below the end of the tree when the floor stands at the
/// end and the record of a used-up tree could not be written. `floor` is the floor the attach
/// was made with and `own_position` what the read before the attach gave
/// (`main_file_position`). The answer is true when the attach ended held under a floor at the
/// end of the tree over a file that was read just before it: the classed attach holds a file
/// it has read for nothing but that write.
fn attach_held_for_end_write(outcome: &AttachOutcome, floor: u64, own_position: Option<u64>) -> bool {
    matches!(outcome, AttachOutcome::NotReadable(_)) && own_position.is_some() && floor >= hashsig::CONSENSUS_CAPACITY
}

/// What an attach said of the bytes of a main state file whose own position is handed to
/// `Slot::raise_reserve_over_main_file`: the line of that raise says no more than this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MainFileWord {
    /// The attach resumed the tree from the file: its bytes are this key's state.
    Resumed,
    /// The attach read the bytes as this key's state below the end of the tree and ended
    /// held, because the floor stands at the end of the tree and the record of a used-up
    /// tree could not be written to the file (`attach_held_for_end_write`).
    EndNotWritten,
    /// Every other answer (used up, retired, gone, not readable): the attach did not say
    /// that the bytes are this key's state.
    NotSaid,
}

impl MainFileWord {
    /// The word for the answer `outcome` of an attach; `end_not_written` is
    /// `attach_held_for_end_write` of that attach.
    fn of(outcome: &AttachOutcome, end_not_written: bool) -> Self {
        match outcome {
            AttachOutcome::Resumed { .. } => MainFileWord::Resumed,
            AttachOutcome::NotReadable(_) if end_not_written => MainFileWord::EndNotWritten,
            _ => MainFileWord::NotSaid,
        }
    }
}

/// A tree whose state file could not be attached, kept with the epoch and the path it was
/// asked for until `HkPriv::retry_attach` can attach it. It is never attached and never
/// signs while it waits.
struct Waiting {
    signer: HashSigner,
    epoch: u64,
    path: PathBuf,
    /// The cause of the hold is a WRITE and not a read (`attach_held_for_end_write`): the
    /// file was read as this key's state, and what could not be done is the write of the
    /// record of a used-up tree. Set anew by every attach that ends held.
    end_not_written: bool,
}

/// The shared state of a handle (see the module docs).
struct Slot {
    /// The tree the handle signs with; `None` while no tree is attached.
    signer: Option<HashSigner>,
    /// Why the key is held silent, if it is.
    hold: Hold,
    /// A lower bound on the position of the slot's tree (`tree`). It only rises for one tree
    /// and starts again at 0 when the slot turns to another tree.
    floor: u64,
    /// The public key of the tree the floor belongs to: the tree that is attached, or the one
    /// that waits, or the one whose state file was last looked for. `None` before the first
    /// attach of a handle built without a tree.
    tree: Option<HkPub>,
    /// The tree of a `Hold::NotReadable`, for the retry.
    waiting: Option<Waiting>,
    /// Was the slot's tree (`tree`) born with a reserve (`HkPriv::set_reserve`)? False until
    /// the caller says so, and false again when the slot turns to another tree.
    reserve: bool,
    /// The highest cursor that evidence asked of the reserve of the slot's tree
    /// (`Evidence::Reserve`); 0 when none did, and 0 again when the slot turns to another
    /// tree.
    reserve_floor: u64,
    /// The raises of the reserve's cursor that this process wrote for the slot's tree
    /// (`ReserveRaises`); nothing counted when the slot turns to another tree.
    reserve_raises: ReserveRaises,
    /// How often the handle's tree was swapped (`TreeMark::swaps`). It only rises.
    swaps: u64,
    /// The signs of a second signer counted in this process (`HkPriv::count_alarm`). They
    /// belong to the process, not to a tree: a swap keeps them.
    alarms: AlarmCounts,
    /// The reserve side of the slot's tree (`ReserveSide`): what `attach_tree` found at the
    /// tree's reserve file, with the signer of the reserve when the file is usable. It is
    /// made anew at every `attach_tree` whose key matches, and it is empty for a tree that
    /// `rotate_to` or `into_persistent` put into the handle.
    reserve_side: ReserveSide,
    /// THE SEAL: this process has seen the main state path of the slot's tree hold a durable
    /// entry (an attach that read the file, found the record of a used-up tree or retired a
    /// damaged file, or found an entry it could not read). False after an attach that found
    /// nothing at the path, and for a tree `rotate_to` put into the handle.
    sealed: bool,
}

impl Slot {
    /// A slot as a handle begins it: this signer (or none) for this tree (or none), no hold,
    /// a floor of 0, no reserve known, no swap, nothing counted, no reserve file looked for
    /// and no seal.
    fn begin(signer: Option<HashSigner>, tree: Option<HkPub>) -> Self {
        Slot {
            signer,
            hold: Hold::None,
            floor: 0,
            tree,
            waiting: None,
            reserve: false,
            reserve_floor: 0,
            reserve_raises: ReserveRaises::default(),
            swaps: 0,
            alarms: AlarmCounts::default(),
            reserve_side: ReserveSide::none(),
            sealed: false,
        }
    }

    /// Is the seat RESERVE-ONLY (`HkPriv::reserve_only`)? `Err` names the first condition
    /// that does not hold.
    fn reserve_only(&self) -> Result<(), NotReserveOnly> {
        let main_cannot_sign = match (&self.hold, &self.signer) {
            (Hold::KeyNotRegistered { .. }, _) => return Err(NotReserveOnly::KeyNotRegistered),
            // Held: the state file is there and the tree could not be attached to it. A file
            // that cannot be read counts: its main cursor cannot sign. A file that was read
            // and waits only for the record of a used-up tree does not count: the end of the
            // tree is not its written position yet, and the retry of the attach writes it
            // before the reserve takes over.
            (Hold::NotReadable { .. }, _) => !self.held_for_end_write(),
            // Used up or retired, as the state file records it: no leaf of the main range is
            // left AND the written position is the end of the tree. A floor that stands at
            // the end above a lower written position does not count: the main cursor is
            // asked first, and its next request writes the record of a used-up tree before
            // it answers that the tree is used up.
            (Hold::None, Some(signer)) => signer.remaining() == 0 && signer.used() >= signer.position(),
            (Hold::None, None) => return Err(NotReserveOnly::NoTree),
        };
        if !main_cannot_sign {
            return Err(NotReserveOnly::MainSigns);
        }
        if !self.sealed {
            return Err(NotReserveOnly::NotSealed);
        }
        if self.reserve_side.signer.is_none() {
            return Err(NotReserveOnly::NoReserve(self.reserve_side.state));
        }
        Ok(())
    }

    /// Is the key held for a WRITE and not for a read (`HkPriv::held_for_end_write`): does a
    /// tree wait in the slot whose last attach read the state file and could not write the
    /// record of a used-up tree to it?
    fn held_for_end_write(&self) -> bool {
        self.waiting.as_ref().map_or(false, |waiting| waiting.end_not_written)
    }

    /// The reserve of the slot's tree as it stands (`ReserveView`).
    fn reserve_view(&self) -> ReserveView {
        let side = &self.reserve_side;
        let mut view = ReserveView {
            state: side.state,
            epoch: side.epoch,
            sealed: self.sealed,
            reserve_only: self.reserve_only().is_ok(),
            cursor: 0,
            left: 0,
            budget_left: 0,
            budget_used: 0,
            marked_spent: 0,
            repeat_spent: 0,
            lock_repeats: 0,
            released: false,
        };
        if let Some(signer) = side.signer.as_ref() {
            let record = signer.record();
            view.cursor = record.cursor();
            view.left = record.left();
            view.budget_left = record.budget_left();
            view.budget_used = record.budget_used();
            view.marked_spent = record.marked_spent();
            view.repeat_spent = record.repeat_spent();
            view.lock_repeats = record.lock_repeats();
            view.released = record.is_released();
        }
        view
    }

    /// The slot turns to a tree with another key than the one it stood for: what belonged to
    /// the old tree (its floor, what is known of its reserve) starts again.
    fn forget_tree(&mut self) {
        self.floor = 0;
        self.reserve = false;
        self.reserve_floor = 0;
        self.reserve_raises = ReserveRaises::default();
    }

    /// Raise the cursor of the reserve to the value that was asked of it (`reserve_floor`),
    /// in the reserve file first. `None` while no signer of the reserve stands: the value
    /// is kept. `Some(Ok)` with the cursor as the file holds it after the call; nothing is
    /// written when the cursor already stood at or above the value, and a raise that was
    /// written is counted (`reserve_raises`). `Some(Err)` when the file could not be
    /// written: the cursor is where it was, and the value is kept.
    fn settle_reserve_floor(&mut self) -> Option<std::io::Result<u64>> {
        let asked = self.reserve_floor;
        let signer = self.reserve_side.signer.as_mut()?;
        let before = signer.record().cursor();
        match signer.raise_to(asked) {
            Ok(raised) => {
                let cursor = signer.record().cursor();
                self.reserve_side.write_failed = None;
                if raised {
                    self.reserve_raises.raises = self.reserve_raises.raises.saturating_add(1);
                    self.reserve_raises.leaves =
                        self.reserve_raises.leaves.saturating_add(cursor.saturating_sub(before));
                }
                Some(Ok(cursor))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// THE GUARD OF THE RESERVE against a main state file inside its range. `own` is the
    /// position the main state file at `path` held by itself (`main_file_position`), read
    /// before an attach, and `word` what that attach then said of the file's bytes
    /// (`MainFileWord`). The raise is made whatever the attach answered: a leaf is passed on
    /// the word of the file's own numbers, also where the attach ended held or did not
    /// answer the bytes as this key's state. Nothing is done unless that position lies above
    /// 0 and below `hk_crypto::hashsig::RESERVE_LEAVES` while a reserve file of the tree
    /// guards the main position (`ReserveState::guards_main_position`): a main
    /// state file of a tree with a reserve is born behind the reserve, so such a file counts
    /// every leaf below its position as used through the main cursor. Then the cursor of the
    /// reserve is asked to stand at that position or above it (`reserve_floor`), which
    /// stands in front of every reserve signature, the raise is written to the reserve file
    /// at once when a signer of the reserve stands, and one `error!` line says so. The line
    /// says what is known of the file: that it is this key's state only where the attach
    /// answered so, and that the ordinary leaves resume only where the tree was resumed.
    fn raise_reserve_over_main_file(
        &mut self,
        own: Option<u64>,
        word: MainFileWord,
        epoch: u64,
        path: &std::path::Path,
    ) {
        let Some(own) = own else {
            return;
        };
        if own == 0 || own >= hashsig::RESERVE_LEAVES || !self.reserve_side.state.guards_main_position() {
            return;
        }
        self.reserve_floor = self.reserve_floor.max(own);
        let written = match self.settle_reserve_floor() {
            Some(Ok(cursor)) => format!("the reserve file holds the cursor {cursor} now"),
            Some(Err(e)) => format!(
                "the reserve file could not be written with it ({e}), and the reserve signs nothing until it is"
            ),
            None => "it is kept by this process and written before the reserve signs".to_string(),
        };
        let line = match word {
            MainFileWord::Resumed => format!(
                "the consensus signer state file {} of this seat's key (epoch {epoch}) stands at position {own}, \
                 inside the range of the tree's reserve (the leaves below {}), beside a reserve file that is {}: \
                 the leaves below {own} count as used. The ordinary leaves resume at leaf {} or above, and the \
                 cursor of the reserve is raised to {own} before the reserve signs: {written}",
                path.display(),
                hashsig::RESERVE_LEAVES,
                self.reserve_side.state.as_str(),
                hashsig::MAIN_BIRTH_POSITION
            ),
            MainFileWord::EndNotWritten => format!(
                "the consensus signer state file {} of this seat's key (epoch {epoch}) stands at position {own}, \
                 inside the range of the tree's reserve (the leaves below {}), beside a reserve file that is {}: \
                 the leaves below {own} count as used. The floor of the tree stands at its end and the record of \
                 a used-up tree could not be written to that file, so the ordinary leaves sign nothing, and the \
                 cursor of the reserve is raised to {own} before the reserve signs: {written}",
                path.display(),
                hashsig::RESERVE_LEAVES,
                self.reserve_side.state.as_str()
            ),
            MainFileWord::NotSaid => format!(
                "the consensus signer state file {} at the state path of this seat's key (epoch {epoch}) holds \
                 the position {own}, inside the range of the tree's reserve (the leaves below {}), beside a \
                 reserve file that is {}. The attach did not answer that the file's bytes are this key's state, \
                 and the leaves below {own} count as used all the same. The cursor of the reserve is raised to \
                 {own} before the reserve signs: {written}",
                path.display(),
                hashsig::RESERVE_LEAVES,
                self.reserve_side.state.as_str()
            ),
        };
        tracing::error!(epoch, "{}", line);
    }

    /// The slot's own reason to give no signature, before any tree is asked: a hold, or no
    /// tree at all.
    fn silent_cause(&self) -> Option<NoSignature> {
        match &self.hold {
            Hold::NotReadable { epoch, path, reason } => {
                Some(NoSignature::NotReadable { epoch: *epoch, path: path.clone(), reason: reason.clone() })
            }
            Hold::KeyNotRegistered { epoch } => Some(NoSignature::KeyNotRegistered { epoch: *epoch }),
            Hold::None if self.signer.is_none() => Some(NoSignature::NoTree),
            Hold::None => None,
        }
    }
}

/// Consensus private key: the seed (for deterministic public/network derivation), the
/// cached public key (keygen is expensive — do it once), and a shared slot that holds the
/// state-advancing signer (see the module docs). `Clone` shares the slot — it never forks
/// leaf state.
#[derive(Clone)]
pub struct HkPriv {
    pub seed: [u8; 32],
    pubkey: HkPub,
    slot: Arc<Mutex<Slot>>,
}

impl HkPriv {
    /// Build a consensus key from a 32-byte seed (HSS tree of
    /// `hk_crypto::hashsig::CONSENSUS_CAPACITY` = 2^15 = 32,768 one-time signatures —
    /// ~10.9K heights at ~3 sigs/height; staging incident #1 burned one to exactly zero).
    /// One keygen; the public key is cached (all later `public()` calls are free). The handle
    /// holds the seed's tree from the start, with no hold and a floor of 0.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (signer, pk) = hashsig::generate_consensus(&seed);
        let pubkey = HkPub(pk.0);
        let slot = Slot::begin(Some(signer), Some(pubkey.clone()));
        Self { seed, pubkey, slot: Arc::new(Mutex::new(slot)) }
    }

    /// A handle for `seed` that holds NO tree: it signs nothing (`sign` answers `None`,
    /// `remaining` and `used` answer 0) until `attach_tree` attaches one. One keygen, for the
    /// public key of the seed's own tree, which `public()` answers as for `from_seed`. A floor
    /// raised before the first attach is handed to that attach.
    pub fn from_seed_unattached(seed: [u8; 32]) -> Self {
        let (_, pk) = hashsig::generate_consensus(&seed);
        let slot = Slot::begin(None, None);
        Self { seed, pubkey: HkPub(pk.0), slot: Arc::new(Mutex::new(slot)) }
    }

    /// Attach a durable state file to this key's signer and adopt any state already on
    /// disk (reserve-then-sign; survives restarts without leaf reuse). Call once, on the
    /// single signer that advances this tree — the consensus engine's provider. A damaged or
    /// foreign file retires the tree as used up with one `error!` line while the node keeps
    /// running (`attach_state_file`). On a handle that holds no tree
    /// (`from_seed_unattached`) this builds the seed's own tree and attaches it, as `rotate_to`
    /// does.
    pub fn into_persistent(self, path: std::path::PathBuf) -> Self {
        let mut attached = false;
        if let Some(signer) = self.slot.lock().unwrap().signer.as_mut() {
            attach_state_file(signer, path.clone());
            attached = true;
        }
        if !attached {
            self.rotate_to(self.seed, path);
        }
        self
    }

    /// The public key (cached; deterministic from the seed).
    pub fn public(&self) -> HkPub {
        self.pubkey.clone()
    }

    /// Signatures remaining before this tree is exhausted (rotate via the root then); 0 while
    /// no tree is attached.
    pub fn remaining(&self) -> u64 {
        self.slot.lock().unwrap().signer.as_ref().map_or(0, |signer| signer.remaining())
    }

    /// Signatures this tree has already produced — the leaf position it resumed at plus
    /// everything signed since, or the capacity for a tree attached used up (HR-7, v0.19.12:
    /// the node logs it right after the attach); 0 while no tree is attached.
    pub fn used(&self) -> u64 {
        self.slot.lock().unwrap().signer.as_ref().map_or(0, |signer| signer.used())
    }

    /// Sign, advancing state. Persist-before-release lives inside `HashSigner::sign`. `None`
    /// while a hold stands and while no tree is attached: nothing is signed and no leaf is
    /// spent (`sign_or_cause` is the same call with the cause).
    pub fn sign(&self, msg: &[u8]) -> Option<HkSig> {
        self.sign_or_cause(msg).ok()
    }

    /// `sign`, with the cause when no signature is given (`NoSignature`). The hold and the
    /// tree are looked at and the signature is made under one lock of the slot: a hold that
    /// stands when this call takes the lock lets no signature out.
    pub fn sign_or_cause(&self, msg: &[u8]) -> Result<HkSig, NoSignature> {
        self.sign_marked(msg).map(|(sig, _)| sig)
    }

    /// `sign_or_cause`, with the mark of the tree that made the signature (`TreeMark`), read
    /// under the same lock of the slot right after the signature: the swap count of that
    /// tree and its position behind the signature. A caller that keeps the signature keeps
    /// the mark with it, and knows by the mark whether a later request meets the same tree.
    ///
    /// A signature made here shows that the key state of the tree works: a signer of the
    /// same tree's reserve that had stopped taking leaves after failures of its key state
    /// (`hk_crypto::hashsig::ReserveSigner::is_key_held`) tries a leaf again at its next
    /// request.
    pub fn sign_marked(&self, msg: &[u8]) -> Result<(HkSig, TreeMark), NoSignature> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if let Some(cause) = slot.silent_cause() {
            return Err(cause);
        }
        let swaps = slot.swaps;
        let Some(signer) = slot.signer.as_mut() else {
            return Err(NoSignature::NoTree);
        };
        let sig = signer.sign_or_cause(msg).map(HkSig).map_err(|refusal| match refusal {
            SignRefusal::UsedUp => NoSignature::UsedUp,
            SignRefusal::KeyState => NoSignature::KeyState,
            SignRefusal::StateNotWritten { path, error } => NoSignature::StateNotWritten { path, error },
        })?;
        let mark = TreeMark { swaps, position: signer.used() };
        // The main cursor of this tree made a signature: the row of key-state failures of
        // the same tree's reserve ends.
        if let Some(reserve) = slot.reserve_side.signer.as_mut() {
            reserve.clear_key_failures();
        }
        Ok((sig, mark))
    }

    /// The mark of the tree the handle holds now (`TreeMark`): its swap count, and its
    /// written position (0 while no tree is attached). Read-only, under one lock.
    pub fn tree_mark(&self) -> TreeMark {
        let slot = self.slot.lock().unwrap();
        TreeMark { swaps: slot.swaps, position: slot.signer.as_ref().map_or(0, |signer| signer.used()) }
    }

    /// The slot's own reason to give no signature, if it has one: a hold that stands, or no
    /// tree attached. `None` when the handle would ask its tree (which can still be used up).
    /// Read-only.
    pub fn silent_cause(&self) -> Option<NoSignature> {
        self.slot.lock().unwrap().silent_cause()
    }

    /// The hold on this handle's key (`Hold::None` when there is none). Read-only.
    pub fn hold(&self) -> Hold {
        self.slot.lock().unwrap().hold.clone()
    }

    /// Is the key held for a WRITE and not for a read? True while a `Hold::NotReadable`
    /// stands whose last attach (`attach_tree` or `retry_attach`) read the state file, was
    /// made with a floor at the end of the tree, and could not write the record of a used-up
    /// tree to the file. Such a key signs nothing, from its reserve neither
    /// (`reserve_only` answers `NotReserveOnly::MainSigns`), until a retry of the attach has
    /// written the record. False for every other hold, a state file that cannot be read
    /// included, and while no hold stands. Read-only.
    pub fn held_for_end_write(&self) -> bool {
        self.slot.lock().unwrap().held_for_end_write()
    }

    /// The floor of the slot's tree (`raise_floor`). Read-only.
    pub fn floor(&self) -> u64 {
        self.slot.lock().unwrap().floor
    }

    /// Is a tree attached to the handle? False for a handle built without one until an attach
    /// resumes or retires a tree, false while a state file could not be read, and false after
    /// an attach that found no state file. Read-only.
    pub fn tree_attached(&self) -> bool {
        self.slot.lock().unwrap().signer.is_some()
    }

    /// Raise the floor of the slot's tree to `leaf` when it is lower, and answer the floor as
    /// it stands then. The floor never falls for one tree. It is kept while a hold stands and
    /// while no tree is attached, and it is handed to the next attach made through the slot
    /// (`attach_tree` for the same tree, `retry_attach`), which never resumes below it.
    /// This call takes no key and only records the floor in the slot: it does not move a tree
    /// that is attached. Evidence of a spent leaf goes through `own_evidence`, which is
    /// routed by key and binds the attached tree at once.
    pub fn raise_floor(&self, leaf: u64) -> u64 {
        let mut slot = self.slot.lock().unwrap();
        slot.floor = slot.floor.max(leaf);
        slot.floor
    }

    /// Evidence that a leaf is spent: a signature that VERIFIED under `key` carries the leaf
    /// number `leaf` (`hk_crypto::hashsig::leaf_index`). The caller has verified the
    /// signature; this call checks none. It is routed by key and answers what it did
    /// (`Evidence`):
    ///
    /// - `key` is not the key of the slot's tree: nothing (`Evidence::NotThisTree`). A
    ///   signature of an earlier tree of this seat, or of any other key, moves nothing.
    /// - `leaf` is no leaf of a consensus tree: nothing (`Evidence::NoLeaf`).
    /// - A leaf below `hk_crypto::hashsig::RESERVE_LEAVES` of a tree that was born with a
    ///   reserve (`set_reserve` said so, or this handle found a reserve file of the tree that
    ///   is live or that it could not judge): the main floor does not move. The answer is the
    ///   cursor the reserve must rise to, the leaf after the evidence plus
    ///   `RESERVE_EVIDENCE_MARGIN` (`Evidence::Reserve`), and the slot keeps the highest such
    ///   value (`reserve_floor`). The handle applies that value itself: the reserve file
    ///   holds a cursor at or above it before the reserve signs again (`sign_reserve`), and
    ///   `settle_reserve_evidence` writes it at once. One kind of leaf asks nothing of the
    ///   cursor and is not kept: a leaf BELOW the cursor that the record of the reserve
    ///   holds. It is behind the cursor already: the seat's own reserve signature coming
    ///   back, made by this process or by an earlier one on this home, or a leaf the cursor
    ///   was raised over. So a new process that sees its home's earlier reserve signatures
    ///   again raises nothing for them. While the handle knows no record of the reserve
    ///   (its file could not be read or judged) every leaf is kept.
    /// - Every other leaf (at or above `RESERVE_LEAVES`, or a tree with no reserve): the
    ///   main floor rises to the leaf after the evidence when it stands lower
    ///   (`Evidence::Main`). The raise BINDS AT ONCE: a tree that is attached takes the floor
    ///   in the same call, so its next signature is made at or above the floor, with the
    ///   state file holding that position first, and no signature is made while that write
    ///   fails (`HashSigner::raise_floor`). While the key is held or no tree is attached the
    ///   floor is kept in the slot, and the attach or the retry that comes resumes at or
    ///   above it. A floor that reaches the end of the tree leaves the attached tree with no
    ///   leaf to sign with, and it is not in the state file yet: the next request to the
    ///   main cursor writes the record of a used-up tree, and until then the seat is not
    ///   reserve-only (`reserve_only`).
    ///
    /// A leaf below the position is the seat's own past: the floor may rise in the slot, and
    /// the tree's position, already above it, does not move. This call writes nothing, makes
    /// no rotation due and lifts no hold.
    pub fn own_evidence(&self, key: &HkPub, leaf: u64) -> Evidence {
        if leaf >= hashsig::CONSENSUS_CAPACITY {
            return Evidence::NoLeaf;
        }
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if slot.tree.as_ref() != Some(key) {
            return Evidence::NotThisTree;
        }
        // A tree has a reserve when the caller said so (`set_reserve`), and also when this
        // handle itself found a reserve file of the tree that is live or that it could not
        // judge (`ReserveState::guards_main_position`).
        let has_reserve = slot.reserve || slot.reserve_side.state.guards_main_position();
        if has_reserve && leaf < hashsig::RESERVE_LEAVES {
            let cursor = (leaf + 1 + RESERVE_EVIDENCE_MARGIN).min(hashsig::RESERVE_LEAVES);
            // A leaf below the cursor that the record of the reserve holds is behind the
            // cursor already, as a leaf below the position is for the main range: the
            // reserve gives no leaf below its cursor, so the evidence asks nothing. That is
            // every leaf the reserve signer of this process took itself, and every leaf an
            // earlier process of this home took or passed. A leaf at or above the cursor was
            // spent without this home's record of the reserve: it asks for the leaf after it
            // plus the margin. While no record is known to the handle (the reserve file
            // could not be read or judged) there is no cursor to compare with, and every
            // leaf asks.
            let behind =
                slot.reserve_side.signer.as_ref().map_or(false, |signer| leaf < signer.record().cursor());
            if !behind {
                slot.reserve_floor = slot.reserve_floor.max(cursor);
            }
            return Evidence::Reserve { leaf, cursor };
        }
        let stood_at = slot.signer.as_ref().map(|signer| signer.position());
        let before = slot.floor;
        let floor = before.max(leaf + 1);
        slot.floor = floor;
        if let Some(signer) = slot.signer.as_mut() {
            signer.raise_floor(floor);
        }
        Evidence::Main { leaf, stood_at, floor, raised: floor > before }
    }

    /// Raise the main floor of the tree with the key `key` to `floor` when it stands lower,
    /// and answer the floor as it stands then. It binds the attached tree at once, as
    /// `own_evidence` does, and is kept in the slot while no tree is attached. `None`, with
    /// nothing done, when `key` is not the key of the slot's tree. For a caller that knows a
    /// bound on the main position that is not the leaf of a signature (the first leaf behind
    /// a reserve, or the end of the tree). It writes nothing and lifts no hold.
    pub fn raise_floor_of(&self, key: &HkPub, floor: u64) -> Option<u64> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if slot.tree.as_ref() != Some(key) {
            return None;
        }
        let floor = slot.floor.max(floor);
        slot.floor = floor;
        if let Some(signer) = slot.signer.as_mut() {
            signer.raise_floor(floor);
        }
        Some(floor)
    }

    /// Say whether the tree with the key `key` was born with a reserve (its first
    /// `hk_crypto::hashsig::RESERVE_LEAVES` leaves under a cursor of their own, its main
    /// state file born behind them). Answers whether `key` is the key of the slot's tree;
    /// when it is not, nothing is recorded. The word decides one thing only: where
    /// `own_evidence` routes a leaf below `RESERVE_LEAVES`. It is false for every tree until
    /// this call says otherwise, and false again when the slot turns to another tree.
    pub fn set_reserve(&self, key: &HkPub, born_with_reserve: bool) -> bool {
        let mut slot = self.slot.lock().unwrap();
        if slot.tree.as_ref() != Some(key) {
            return false;
        }
        slot.reserve = born_with_reserve;
        true
    }

    /// Was the slot's tree said to be born with a reserve (`set_reserve`)? Read-only.
    pub fn has_reserve(&self) -> bool {
        self.slot.lock().unwrap().reserve
    }

    /// The highest cursor that was asked of the reserve of the slot's tree: by evidence
    /// (`Evidence::Reserve`, for a leaf at or above the cursor of the reserve's record), or
    /// by a main state file that stood inside the reserve's range (`attach_tree`); 0 when
    /// nothing has. Read-only: the handle raises the reserve's cursor to this value itself.
    pub fn reserve_floor(&self) -> u64 {
        self.slot.lock().unwrap().reserve_floor
    }

    /// The key of the tree the slot stands for: the tree that is attached, or the one that
    /// waits, or the one whose state file was last looked for; `None` before the first attach
    /// of a handle built without a tree. It is the key `own_evidence` routes by. Read-only.
    pub fn tree_key(&self) -> Option<HkPub> {
        self.slot.lock().unwrap().tree.clone()
    }

    /// The leaf the attached tree signs with next: the higher of its written position and
    /// its floor, and the capacity for a tree that is used up. `None` while no tree is
    /// attached. Read-only.
    pub fn position(&self) -> Option<u64> {
        self.slot.lock().unwrap().signer.as_ref().map(|signer| signer.position())
    }

    /// Count one sign of a second signer at `height` and answer how many of that kind this
    /// process has counted, this one included. Counting is all it does: no floor moves, no
    /// hold is set, no rotation becomes due and nothing is written.
    pub fn count_alarm(&self, kind: SecondSigner, height: u64) -> u64 {
        let mut slot = self.slot.lock().unwrap();
        let alarms = &mut slot.alarms;
        match kind {
            SecondSigner::LeafNotReached => {
                alarms.leaf_alarms = alarms.leaf_alarms.saturating_add(1);
                alarms.leaf_alarm_height = Some(height);
                alarms.leaf_alarms
            }
            SecondSigner::AnotherMessage => {
                alarms.twin_alarms = alarms.twin_alarms.saturating_add(1);
                alarms.twin_alarm_height = Some(height);
                alarms.twin_alarms
            }
        }
    }

    /// The signs of a second signer this process has counted (`count_alarm`). Read-only.
    pub fn alarm_counts(&self) -> AlarmCounts {
        self.slot.lock().unwrap().alarms
    }

    /// Is this seat RESERVE-ONLY: may it sign from the reserve of its tree, and from nothing
    /// else? `Ok` only while ALL of these hold; `Err` names the first that does not:
    /// - no `Hold::KeyNotRegistered` stands: the key was the registered one at its attach;
    /// - the main cursor cannot sign: the attached tree has no leaf of its main range left
    ///   (used up, retired) AND the end of the tree is its WRITTEN position, or its state
    ///   file is held because it cannot be read (`Hold::NotReadable`); a handle without a
    ///   tree and without a hold (no state file was found) is not reserve-only. A tree whose
    ///   floor stands at the end
    ///   above a lower written position is answered `NotReserveOnly::MainSigns`: its next
    ///   request goes to the main cursor, which writes the record of a used-up tree to the
    ///   state file and gives no signature, and the seat is reserve-only from then on. A key
    ///   that is held only because that record could not be written at an attach
    ///   (`held_for_end_write`) is answered `NotReserveOnly::MainSigns` too: it signs
    ///   nothing, and the seat is reserve-only once a retry of the attach has written it;
    /// - the seal holds: this process has seen the main state path hold a durable entry;
    /// - the reserve file is usable: whole, live and this tree's. A pending birth record, a
    ///   void, damaged or foreign file and a file that cannot be read are not.
    ///
    /// Read-only. `sign_reserve` looks at the same conditions again under the lock it signs
    /// under, so an answer of this call that has grown old lets no signature out.
    pub fn reserve_only(&self) -> Result<(), NotReserveOnly> {
        self.slot.lock().unwrap().reserve_only()
    }

    /// The reserve of the handle's tree as it stands: the word for its file, the seal,
    /// whether the seat is reserve-only, the leaves and the budget that are left, and what
    /// was spent for marked values and for repeats (`ReserveView`). Read-only.
    pub fn reserve_view(&self) -> ReserveView {
        self.slot.lock().unwrap().reserve_view()
    }

    /// Note that the seat was found reserve-only. `Some` with the reserve's view the FIRST
    /// time this is called for a tree while the seat is reserve-only, `None` at every later
    /// call for that tree and while the seat is not reserve-only: the caller gives its one
    /// line per tree on `Some`. An attach of a tree starts this again.
    pub fn note_reserve_only(&self) -> Option<ReserveView> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if slot.reserve_side.told || slot.reserve_only().is_err() {
            return None;
        }
        slot.reserve_side.told = true;
        Some(slot.reserve_view())
    }

    /// Sign `msg` with the next leaf of the RESERVE of the handle's tree, charged to
    /// `charge`. `Ok` carries the signature and the reserve leaf it used.
    ///
    /// Under one lock of the slot, in this order: the seat must be reserve-only
    /// (`reserve_only`; otherwise nothing is done); the cursor that evidence has asked for
    /// (`reserve_floor`) is written to the reserve file when the cursor stands below it;
    /// then the one call of the reserve's signer takes the leaf, writes the record with the
    /// cursor behind it and the charge, makes the signature and reads its leaf number back
    /// (`hk_crypto::hashsig::ReserveSigner::sign`). While the reserve file cannot be written
    /// nothing is signed and no leaf is spent.
    ///
    /// A key state that fails `hk_crypto::hashsig::RESERVE_KEY_FAILURES` times in a row
    /// makes the reserve's signer take no further leaf
    /// (`NoReserveLeaf::Record(ReserveRefusal::KeyHeld)`). Its one line about that is
    /// written here as an `error!`, once, at the failure that completes the row. The row
    /// ends when the main cursor of the same tree makes a signature (`sign_marked`), and a
    /// new attach of the tree builds the reserve's signer anew.
    ///
    /// This call decides nothing about WHAT may be signed from a reserve: its one caller is
    /// the signing provider of this crate, after its rules and after the sign record allowed
    /// the request, which is why it is not reachable from outside the crate. It never signs
    /// with a leaf of the main range, and `sign`, `sign_or_cause` and `sign_marked` never
    /// reach the reserve.
    pub(crate) fn sign_reserve(&self, charge: ReserveCharge, msg: &[u8]) -> Result<(HkSig, u64), NoReserveLeaf> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        slot.reserve_only().map_err(NoReserveLeaf::NotReserveOnly)?;
        let state = slot.reserve_side.state;
        let settled = slot.settle_reserve_floor();
        let Some(signer) = slot.reserve_side.signer.as_mut() else {
            return Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::NoReserve(state)));
        };
        if let Some(Err(e)) = settled {
            return Err(NoReserveLeaf::NotWritten { path: signer.path().to_path_buf(), error: e.to_string() });
        }
        match signer.sign(charge, msg) {
            Ok((signature, leaf)) => Ok((HkSig(signature), leaf)),
            Err(refusal) => {
                // The one line of a row of key-state failures that ended the taking of
                // leaves, handed out by the signer once.
                if let Some(report) = signer.take_key_report() {
                    tracing::error!("{}", report);
                }
                Err(refusal.into())
            }
        }
    }

    /// Write the cursor that evidence has asked of the reserve (`reserve_floor`) into the
    /// reserve file now, when the cursor stands below it. `Some` with the cursor as the file
    /// holds it after the call; `None` when the tree has no usable reserve file, and when
    /// the file could not be written (the same raise is made before the next reserve
    /// signature, which is not made while it fails). The cursor never falls. It needs no
    /// reserve-only seat: the cursor of a reserve that is not signing rises too.
    ///
    /// A write that fails is not tried again by this call for `RESERVE_WRITE_RETRY` (10 s):
    /// until then the answer is `None` with nothing tried, however often the call is made.
    /// Its `error!` line is given for the first failure and for every hundredth after it.
    /// A raise that asks nothing new (the cursor stands at or above the value) is answered
    /// without a write at any time. The instant of the call is the one it is made at
    /// (`settle_reserve_evidence_at` takes it as an argument).
    pub fn settle_reserve_evidence(&self) -> Option<u64> {
        self.settle_reserve_evidence_at(Instant::now())
    }

    /// `settle_reserve_evidence`, with the instant of the call handed in: the wait after a
    /// failed write is measured against it, and nothing else reads it.
    pub fn settle_reserve_evidence_at(&self, now: Instant) -> Option<u64> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        let asked = slot.reserve_floor;
        let cursor = slot.reserve_side.signer.as_ref()?.record().cursor();
        if asked <= cursor {
            return Some(cursor);
        }
        if let Some(failed) = slot.reserve_side.write_failed {
            let waited = now.checked_duration_since(failed).map_or(false, |passed| passed >= RESERVE_WRITE_RETRY);
            if !waited {
                return None;
            }
        }
        match slot.settle_reserve_floor()? {
            Ok(cursor) => Some(cursor),
            Err(e) => {
                let side = &mut slot.reserve_side;
                side.write_failed = Some(now);
                let earlier = side.write_failures;
                side.write_failures = earlier.saturating_add(1);
                if logs_reserve_write_failure(earlier) {
                    if let Some(signer) = side.signer.as_ref() {
                        tracing::error!(
                            failures = earlier + 1,
                            "the reserve file {} could not be written with the cursor {asked} that is asked of it, \
                             by a signature of this seat's key from a reserve leaf or by a main state file inside \
                             the reserve's range ({e}; temp file {}); the reserve signs nothing until it can be \
                             written. This line is given for the first such failure and for every hundredth after \
                             it, and this write is tried again at most once in {} s",
                            signer.path().display(),
                            signer.path().with_extension("tmp").display(),
                            RESERVE_WRITE_RETRY.as_secs()
                        );
                    }
                }
                None
            }
        }
    }

    /// The raises of the reserve's cursor that this process wrote for the handle's tree
    /// (`ReserveRaises`): how many, and how many leaves the cursor passed in them. A raise
    /// charges nothing to the budget, so these leaves are what evidence cost the reserve
    /// beside the counts of `reserve_view`. Read-only.
    pub fn reserve_raises(&self) -> ReserveRaises {
        self.slot.lock().unwrap().reserve_raises
    }

    /// The leaves the budget of the handle's reserve does not reach, as its record stands
    /// (`hk_crypto::hashsig::ReserveRecord::kept`): no leaf is charged to the budget while
    /// no more leaves are left than this. 0 while the tree has no usable reserve file.
    /// Read-only.
    pub fn reserve_kept(&self) -> u64 {
        self.slot.lock().unwrap().reserve_side.signer.as_ref().map_or(0, |signer| signer.record().kept())
    }

    /// THE RELEASE of kept leaves: `hk_crypto::hashsig::RESERVE_RELEASE` (64) of the leaves
    /// the budget does not reach move to the budget of this tree's reserve. It is made ONCE
    /// per tree and it is durable: the reserve file holds it before this returns, so a later
    /// process finds it made and a second call is refused
    /// (`NoReserveLeaf::Record(ReserveRefusal::Released)`). Refused too while the tree has no
    /// usable reserve file, while a `Hold::KeyNotRegistered` stands, and while the file
    /// cannot be written (nothing changed). `Ok` carries the view after the release. The
    /// seat need not be reserve-only.
    ///
    /// While fewer than 64 leaves of the reserve are left the release is refused with the
    /// leaves that are left (`NoReserveLeaf::Record(ReserveRefusal::TooFewLeft { left })`):
    /// nothing is written, the release is NOT made, and it stays to be made for this tree.
    pub fn release_reserve(&self) -> Result<ReserveView, NoReserveLeaf> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if matches!(slot.hold, Hold::KeyNotRegistered { .. }) {
            return Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::KeyNotRegistered));
        }
        let state = slot.reserve_side.state;
        let Some(signer) = slot.reserve_side.signer.as_mut() else {
            return Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::NoReserve(state)));
        };
        signer.release()?;
        Ok(slot.reserve_view())
    }

    /// Read the reserve file of the handle's tree again when the last look could not read it
    /// (`ReserveState::NotReadable`), and answer what stands there now. For every other
    /// state nothing is read and the state is answered as it is: a reserve file that was
    /// absent, pending, void, damaged or another key's when the tree was attached gives no
    /// reserve to that attach, whatever stands at its path later; an `attach_tree` looks
    /// anew. Nothing is written.
    pub fn look_at_reserve_again(&self) -> ReserveState {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if slot.reserve_side.state == ReserveState::NotReadable {
            if let Some(tree) = slot.tree.clone() {
                slot.reserve_side.look(&tree);
            }
        }
        slot.reserve_side.state
    }

    /// Make the tree of `seed` the handle's tree, but only when it is the tree with the key
    /// `expected` (the key the validator set registers for this seat at `epoch`). `seed` is
    /// the tree's own seed (`op_seed(master, epoch)`), `path` its state file.
    ///
    /// ONE key generation, then the compare, BEFORE any file is opened and before the handle
    /// is touched:
    /// - The keys differ: `Err(KeyNotRegistered)`. Nothing at `path` was opened, read or
    ///   created, the handle keeps the tree it held, and `Hold::KeyNotRegistered` stands from
    ///   now on, so that tree signs nothing either.
    /// - The keys are equal: the tree is attached with the classed attach
    ///   (`HashSigner::attach_state`) and the slot's floor, and the outcome sets the slot.
    ///   Resumed, used up or damaged (retired, one `error!` line): this tree is the handle's
    ///   tree and no hold stands. No state file at `path`: no tree is attached and no hold
    ///   stands; nothing was created, and what an absent file means is the caller's to
    ///   decide. The file cannot be read: no tree is attached, nothing was written, the tree
    ///   waits in the slot and `Hold::NotReadable` stands until `retry_attach` lifts it. The
    ///   same hold stands when the file was read, the floor lies at the end of the tree, and
    ///   the record of a used-up tree could not be written to the file
    ///   (`AttachOutcome::NotReadable` with the write's error): `AttachOutcome::UsedUp` is
    ///   answered only once the file holds that record. The slot keeps which of the two it
    ///   is (`held_for_end_write`): a key held for that write is not reserve-only and signs
    ///   nothing until a retry has written the record, while a key whose file cannot be read
    ///   can sign from its reserve.
    ///   In every one of these the tree the handle held before is gone from it.
    ///
    /// The floor belongs to a tree: an attach of the tree the slot already stood for keeps
    /// the floor (and so does the first attach of a handle built without a tree); an attach of
    /// another tree starts its floor at 0.
    ///
    /// The reserve of the tree. When the keys are equal, and before the main state file is
    /// attached, the reserve file of `epoch` in the folder of `path`
    /// (`hk_crypto::hashsig::reserve_file_name`) is read through the one reader; it is never
    /// written here. What it holds is kept in the slot (`reserve_view`). While that file is
    /// live, or is there and cannot be judged (not readable, damaged), the main state file
    /// is attached with a floor of `hk_crypto::hashsig::MAIN_BIRTH_POSITION`: a main position
    /// below the end of the reserve is refused, and the tree resumes at the first leaf
    /// behind the reserve. The seal of the tree is set by every outcome but an absent main
    /// state file.
    ///
    /// The guard works for the reserve too. A main state file of a tree with a reserve is
    /// born behind the reserve, so a file of this key that itself stands at a position P
    /// below the end of the reserve counts the leaves below P as used through the main
    /// cursor. Beside a reserve file that guards the main position, the cursor of the
    /// reserve is then raised to P: in the reserve file at once when it is live, and in any
    /// case before the reserve signs (the value stands in front of every reserve signature,
    /// like the one evidence asks for). One `error!` line says what was found and done.
    /// The raise is made whenever P was read at the main state path, whatever the attach
    /// then answered: also where it ended held, and for a file the attach did not answer as
    /// this key's state (a floor at the end of the tree, a file that was retired). The line
    /// calls the file this key's only where the attach answered so.
    pub fn attach_tree(
        &self,
        seed: [u8; 32],
        epoch: u64,
        path: PathBuf,
        expected: &HkPub,
    ) -> Result<AttachOutcome, KeyNotRegistered> {
        let (mut signer, pk) = hashsig::generate_consensus(&seed);
        let derived = HkPub(pk.0);
        if derived != *expected {
            {
                let mut slot = self.slot.lock().unwrap();
                slot.hold = Hold::KeyNotRegistered { epoch };
                slot.waiting = None;
            }
            tracing::error!(
                epoch,
                "the key registered for this seat at epoch {epoch} is not the key this node derives for that epoch: \
                 this seat's key signs nothing until a rotation to a key of this node commits; no state file was opened"
            );
            return Err(KeyNotRegistered { epoch, derived, expected: expected.clone() });
        }
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if matches!(&slot.tree, Some(key) if *key != derived) {
            slot.forget_tree();
        }
        slot.tree = Some(derived.clone());
        slot.waiting = None;
        // Whatever the outcome below, the tree the handle held is gone from it: a swap.
        slot.swaps += 1;
        // The reserve side of this tree, made anew from its file. The tree's key is cut for
        // the reserve here, from the tree as its key generation left it, and the reserve
        // file beside the main state file is looked at BEFORE the main state file is
        // attached: a reserve file that guards the main position sets the floor of that
        // attach to the first leaf behind the reserve (`main_attach_floor`).
        slot.reserve_side = ReserveSide::beside(&path, epoch, signer.reserve_key(&derived.0), &derived);
        let floor = main_attach_floor(slot.floor, slot.reserve_side.state);
        // While a reserve file guards the main position, and under a floor at the end of the
        // tree, the position the main state file holds by itself is read before the attach
        // (which can write the file, and answers only where the tree stands under its floor).
        let reads_first = reads_main_file_first(floor, slot.reserve_side.state);
        let own_position = if reads_first { main_file_position(&path) } else { None };
        let outcome = signer.attach_state(path.clone(), floor);
        // The seal: every outcome but an absent file has shown a durable entry at the path.
        slot.sealed = !matches!(outcome, AttachOutcome::Absent);
        // Is an attach that ended held held for a write, and not for a read?
        let end_not_written = attach_held_for_end_write(&outcome, floor, own_position);
        // A main state file that stood inside the reserve's range: the cursor of the reserve
        // is raised to its position before anything signs, whatever the attach answered, so
        // also where the attach ended held.
        slot.raise_reserve_over_main_file(own_position, MainFileWord::of(&outcome, end_not_written), epoch, &path);
        match &outcome {
            AttachOutcome::Resumed { .. } | AttachOutcome::UsedUp => {
                slot.signer = Some(signer);
                slot.hold = Hold::None;
            }
            AttachOutcome::Damaged => {
                if let Some(report) = signer.take_damage_report() {
                    tracing::error!("{}", report);
                }
                slot.signer = Some(signer);
                slot.hold = Hold::None;
            }
            AttachOutcome::Absent => {
                slot.signer = None;
                slot.hold = Hold::None;
            }
            AttachOutcome::NotReadable(reason) => {
                tracing::error!(
                    epoch,
                    "the consensus signer state file {} cannot be read, or the record of a used-up tree cannot be \
                     written to it ({reason}). This node signs with a key only from a state file it has read and \
                     attached, so this seat's key (epoch {epoch}) signs nothing and no tree is attached. Keep the \
                     file as it is and make it and its folder readable and writable for the user this node runs as \
                     (chown or chmod), with free space in the home; no restart is needed",
                    path.display()
                );
                slot.signer = None;
                slot.hold = Hold::NotReadable { epoch, path: path.clone(), reason: reason.clone() };
                slot.waiting = Some(Waiting { signer, epoch, path, end_not_written });
            }
        }
        Ok(outcome)
    }

    /// Read the state file of a held tree again. `None` when no `Hold::NotReadable` stands
    /// (nothing is done). Otherwise the tree that waits in the slot is attached with the
    /// classed attach and the slot's floor, as `attach_tree` attaches it, with no new key
    /// generation and no restart:
    /// - Resumed: the hold is lifted and the handle signs again, from the file's position or
    ///   the floor, whichever is higher. Used up or damaged (retired): the hold is lifted and
    ///   the tree is the handle's, signing nothing.
    /// - The file is gone: the hold is lifted and no tree is attached (as after an
    ///   `attach_tree` that found no file).
    /// - Still not readable, or the record of a used-up tree still could not be written: the
    ///   hold stands with the new reason, and the call can be made again. Which of the two
    ///   it is, is said anew (`held_for_end_write`).
    ///
    /// The guard of the reserve is applied as in `attach_tree`: a main state file that
    /// stands inside the reserve's range raises the cursor of the reserve whatever this
    /// attach answers, and a retry that is still held asks only for more than the slot
    /// already asks of the reserve.
    pub fn retry_attach(&self) -> Option<AttachOutcome> {
        let mut guard = self.slot.lock().unwrap();
        let slot = &mut *guard;
        if !matches!(slot.hold, Hold::NotReadable { .. }) {
            return None;
        }
        let mut waiting = slot.waiting.take()?;
        // A reserve file that could not be read at the attach is read again first, and the
        // main state file is attached with the floor the reserve side asks for, as in
        // `attach_tree`.
        if slot.reserve_side.state == ReserveState::NotReadable {
            if let Some(tree) = slot.tree.clone() {
                slot.reserve_side.look(&tree);
            }
        }
        let floor = main_attach_floor(slot.floor, slot.reserve_side.state);
        let reads_first = reads_main_file_first(floor, slot.reserve_side.state);
        let own_position = if reads_first { main_file_position(&waiting.path) } else { None };
        let outcome = waiting.signer.attach_state(waiting.path.clone(), floor);
        // The seal: an entry that is still there keeps it, a file that is gone ends it.
        slot.sealed = !matches!(outcome, AttachOutcome::Absent);
        // Is a retry that is still held held for a write, and not for a read? Said anew by
        // every retry.
        waiting.end_not_written = attach_held_for_end_write(&outcome, floor, own_position);
        // As in `attach_tree`: a main state file inside the reserve's range raises the
        // cursor of the reserve before anything signs, whatever the attach answered. A retry
        // that is still held asks only for more than the slot already asks of the reserve:
        // what the slot asks stands in front of every reserve signature as it is.
        let still_held = matches!(outcome, AttachOutcome::NotReadable(_));
        if !still_held || own_position.map_or(false, |own| own > slot.reserve_floor) {
            let word = MainFileWord::of(&outcome, waiting.end_not_written);
            slot.raise_reserve_over_main_file(own_position, word, waiting.epoch, &waiting.path);
        }
        match &outcome {
            AttachOutcome::Resumed { position } => {
                tracing::info!(
                    epoch = waiting.epoch,
                    position = *position,
                    "the consensus signer state file {} has been read: this seat's key (epoch {}) signs again",
                    waiting.path.display(),
                    waiting.epoch
                );
                slot.signer = Some(waiting.signer);
                slot.hold = Hold::None;
            }
            AttachOutcome::UsedUp => {
                slot.signer = Some(waiting.signer);
                slot.hold = Hold::None;
            }
            AttachOutcome::Damaged => {
                if let Some(report) = waiting.signer.take_damage_report() {
                    tracing::error!("{}", report);
                }
                slot.signer = Some(waiting.signer);
                slot.hold = Hold::None;
            }
            AttachOutcome::Absent => {
                slot.signer = None;
                slot.hold = Hold::None;
            }
            AttachOutcome::NotReadable(reason) => {
                slot.hold =
                    Hold::NotReadable { epoch: waiting.epoch, path: waiting.path.clone(), reason: reason.clone() };
                slot.waiting = Some(waiting);
            }
        }
        if !matches!(outcome, AttachOutcome::NotReadable(_)) {
            // The tree that waited is the handle's now (or no tree is): a swap.
            slot.swaps += 1;
        }
        Some(outcome)
    }

    /// SCMS rotation: replace this handle's inner operational signer with a FRESH tree
    /// derived from `new_seed`, persisting to `persist_path`. Because `Clone` shares the
    /// slot, every holder of this handle — including the consensus
    /// engine's signing provider — immediately signs with the new tree. Returns the new
    /// operational public key (which must equal the one in the applied `RotationCert`).
    /// Call exactly at the height the validator set swaps this validator's key, so votes
    /// verify against the matching key. (The cached `pubkey` field is intentionally left
    /// as the genesis key; it is not used for signing after startup.) The new epoch's state
    /// file is attached like any other (`attach_state_file`): a damaged or foreign one retires
    /// the new tree as used up with one `error!` line instead of a panic inside commit (HR-7,
    /// v0.19.12), and the leaf-budget trigger then moves on to the next epoch. The swap is
    /// unconditional: the slot turns to the new tree with no hold and a floor of 0.
    pub fn rotate_to(&self, new_seed: [u8; 32], persist_path: std::path::PathBuf) -> HkPub {
        let (mut signer, pk) = hashsig::generate_consensus(&new_seed);
        attach_state_file(&mut signer, persist_path);
        let pubkey = HkPub(pk.0);
        {
            let mut guard = self.slot.lock().unwrap();
            let slot = &mut *guard;
            slot.signer = Some(signer);
            slot.hold = Hold::None;
            slot.tree = Some(pubkey.clone());
            slot.waiting = None;
            // What belonged to the tree before (its floor, what is known of its reserve)
            // starts again; the swap is counted, and what the process counted stays.
            slot.forget_tree();
            slot.swaps += 1;
            // This call knows no reserve file and reads no main state file through the one
            // reader: the new tree has no reserve side and no seal, so nothing of it signs
            // from a reserve.
            slot.reserve_side = ReserveSide::none();
            slot.sealed = false;
        }
        pubkey
    }
}

/// Attach `path` to a consensus signer and log what the attach retired (HR-7, v0.19.12).
/// The attach answers every state-file condition itself (a damaged or foreign file is
/// retired as used up, its bytes kept beside it when they can be read; a good one resumes)
/// and returns `Ok` for all of them, so no state file can panic the start
/// (`into_persistent`) or a live rotation (`rotate_to`, inside commit, where a panic would
/// recur at every restart). No `Err` can occur; the `expect` only fails closed should the
/// attach ever grow one. A retired file's account is the one `error!` line logged here.
fn attach_state_file(signer: &mut HashSigner, path: std::path::PathBuf) {
    signer
        .attach_persistence(path)
        .expect("HashSigner::attach_persistence answers Ok for every state file");
    if let Some(report) = signer.take_damage_report() {
        tracing::error!("{}", report);
    }
}

/// Deterministic per-epoch operational-key seed. Epoch 0 is the master seed itself (the
/// genesis operational key); epoch ≥ 1 is SHAKE-256(master ‖ epoch). Any node can derive
/// the same seed, but only the key's owner (with the master seed) can build the tree.
pub fn op_seed(master: &[u8; 32], epoch: u64) -> [u8; 32] {
    if epoch == 0 {
        *master
    } else {
        let ep = epoch.to_le_bytes();
        shake256_32("hk/v1/op-rotation-seed", &[&master[..], &ep[..]])
    }
}

/// The sign record's word on a PROMOTION: may the tree that a rotation certificate of this
/// seat brings be made live on this home, given where the seat's sign record stands? One
/// pure function of three numbers: `commit_height` is the height C of the block that carried
/// the certificate; `record_height` and `record_holds_place` are the two answers of
/// `SignRecord::stands_at` (the record's height, and whether it holds at least one place
/// there).
///
/// The rule: promote only when the record's height is AT OR BELOW C, or is C + 1 WITH NO
/// PLACE.
///
/// A commit closes its height in the record before anything else is done with the block, so
/// at the commit of C the record of this seat stands at C + 1 and holds no place: the seat
/// has signed nothing above C. A record at C + 1 that holds a place, and a record anywhere
/// above C + 1, say that this seat has signed for a height at which the certificate's tree
/// was already the seat's tree; where that tree stands is then not known from this home, and
/// it is not promoted. A record below C (a seat that signed nothing at the last heights)
/// says the same as a record at C.
///
/// Two other readings of "the record stands above the commit" are both wrong, and the test
/// holds each as a mutant:
/// - places only ("the record holds no place above C"): it promotes a record that stands
///   above C + 1 with no place. The record holds no place right after every decided height,
///   so this reading promotes however far past C the seat has signed. Above C + 1 must
///   refuse; and C + 1 WITH a place must refuse.
/// - height only ("the record's height is at or below C"): it refuses C + 1 with no place,
///   which is where the record stands at every promotion made at the commit itself, so no
///   tree would ever be promoted there.
///
/// This is the sign record's part alone. The other conditions of a promotion (the birth
/// record of the certificate's epoch is pending and lists the certificate's digest, its key
/// is the certificate's key and the key this node derives, the main state path is absent)
/// are the caller's. It is no rule of block validity: no block is judged by it.
pub fn promotion_allowed(record_height: u64, record_holds_place: bool, commit_height: u64) -> bool {
    record_height <= commit_height || (!record_holds_place && commit_height.checked_add(1) == Some(record_height))
}

impl std::fmt::Debug for HkPriv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HkPriv(seed=0x{}…)", hex::encode(&self.seed[..4]))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HkHashScheme;

impl SigningScheme for HkHashScheme {
    type DecodingError = std::io::Error;
    type Signature = HkSig;
    type PublicKey = HkPub;
    type PrivateKey = HkPriv;

    /// RZ-1: a consensus signature has exactly `CONSENSUS_SIG_LEN` bytes (every consensus key is
    /// a `generate_consensus` tree); any other length is a decoding error here and `false` in
    /// `verify`. (The wire path builds `HkSig` through `From<Vec<u8>>`, not this method; the
    /// length is enforced again in `verify`, which every path reaches.)
    fn decode_signature(bytes: &[u8]) -> Result<HkSig, Self::DecodingError> {
        if bytes.len() != hashsig::CONSENSUS_SIG_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "consensus signature must be {} bytes, got {}",
                    hashsig::CONSENSUS_SIG_LEN,
                    bytes.len()
                ),
            ));
        }
        Ok(HkSig(bytes.to_vec()))
    }

    fn encode_signature(signature: &HkSig) -> Vec<u8> {
        signature.0.clone()
    }
}

/// Verify a vote/proposal signature. Stateless, order-free, and total: a malformed signature
/// is `false`, never a panic (RZ-1, external report 2026-10-14 — before v0.19.9 an empty or
/// truncated signature on a vote carrying a real validator's address panicked the vendored
/// parser inside the consensus actor, which then stopped for good while the process stayed up).
/// Every consensus key is a `generate_consensus` tree, so an honest signature has exactly
/// `CONSENSUS_SIG_LEN` bytes: any other length is refused here, before a byte is parsed — the
/// cheapest refusal of a crafted vote. Below that, `hashsig::verify` carries its own window,
/// the total parser and the panic boundary.
pub fn verify(msg: &[u8], sig: &HkSig, pk: &HkPub) -> bool {
    if sig.0.len() != hashsig::CONSENSUS_SIG_LEN {
        return false;
    }
    hashsig::verify(msg, &sig.0, &HashSigPublic(pk.0.clone()))
}

/// Validator address from a hash-based public key — same 20-byte SHAKE-256 rule as the
/// Ed25519 path, so addressing is scheme-agnostic.
pub fn address_of(pk: &HkPub) -> HkAddress {
    let h = shake256_32(DOM_VALIDATOR_ADDR, &[&pk.0]);
    let mut a = [0u8; HkAddress::LENGTH];
    a.copy_from_slice(&h[..HkAddress::LENGTH]);
    HkAddress::new(a)
}

#[cfg(test)]
fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_sign_verify_encode_decode() {
        on_big_stack(|| {
            let sk = HkPriv::from_seed([5u8; 32]);
            let pk = sk.public();
            assert!(sk.remaining() > 32_000); // HSS H10/H5 ≈ 32,768 capacity

            let m1 = b"hk/v1/consensus-vote prevote h=1 r=0";
            let s1 = sk.sign(m1).expect("sign 1");
            assert!(verify(m1, &s1, &pk));

            // Encode/decode round-trip through the SigningScheme methods.
            let enc = HkHashScheme::encode_signature(&s1);
            let dec = HkHashScheme::decode_signature(&enc).unwrap();
            assert_eq!(dec, s1);

            // State advanced: a second signature uses a different leaf, still verifies.
            let m2 = b"hk/v1/consensus-vote precommit h=1 r=0";
            let s2 = sk.sign(m2).expect("sign 2");
            assert!(verify(m2, &s2, &pk));
            assert_ne!(s1, s2);

            // Tamper + wrong message rejected.
            let mut bad = s1.clone();
            let mid = bad.0.len() / 2;
            bad.0[mid] ^= 1;
            assert!(!verify(m1, &bad, &pk));
            assert!(!verify(b"other", &s1, &pk));
        });
    }

    /// RZ-1: the consensus verifier refuses a malformed signature — empty, short, one byte
    /// short, one byte long, a bogus level or type code at full length, a zero blob — as
    /// `false`, never a panic; the real signature's length is the pinned constant.
    #[test]
    fn rz1_malformed_consensus_signatures_are_invalid_not_panics() {
        on_big_stack(|| {
            let sk = HkPriv::from_seed([21u8; 32]);
            let pk = sk.public();
            let m = b"hk/v1/consensus-vote prevote h=7 r=0";
            let s = sk.sign(m).expect("sign");
            assert_eq!(s.0.len(), hashsig::CONSENSUS_SIG_LEN);
            assert!(verify(m, &s, &pk));

            assert!(!verify(m, &HkSig(vec![]), &pk));
            assert!(!verify(m, &HkSig(vec![0xAB; 10]), &pk));
            assert!(!verify(m, &HkSig(s.0[..s.0.len() - 1].to_vec()), &pk));
            let mut longer = s.0.clone();
            longer.push(0);
            assert!(!verify(m, &HkSig(longer), &pk));
            assert!(!verify(m, &HkSig(vec![0u8; hashsig::CONSENSUS_SIG_LEN]), &pk));
            for level in [0u32, 7, 8, u32::MAX] {
                let mut bad = s.clone();
                bad.0[..4].copy_from_slice(&level.to_be_bytes());
                assert!(!verify(m, &bad, &pk), "level {level}");
            }
            for at in [8usize, 4 + 4 + (4 + 32 + 32 * 133)] {
                let mut bad = s.clone();
                bad.0[at..at + 4].copy_from_slice(&99u32.to_be_bytes());
                assert!(!verify(m, &bad, &pk), "type code at {at}");
            }
            // The SigningScheme decoder enforces the same length.
            assert!(HkHashScheme::decode_signature(&[]).is_err());
            assert!(HkHashScheme::decode_signature(&s.0[..10]).is_err());
            assert_eq!(HkHashScheme::decode_signature(&s.0).unwrap(), s);
            assert!(verify(m, &s, &pk), "the real signature still verifies");
        });
    }

    #[test]
    fn public_and_address_are_deterministic() {
        on_big_stack(|| {
            let a = HkPriv::from_seed([9u8; 32]);
            let b = HkPriv::from_seed([9u8; 32]);
            assert_eq!(a.public(), b.public());
            assert_eq!(address_of(&a.public()), address_of(&b.public()));
            let c = HkPriv::from_seed([10u8; 32]);
            assert_ne!(a.public(), c.public());
        });
    }

    /// HR-7 (v0.19.12): a damaged state file panics neither the start (`into_persistent`) nor
    /// the live rotation path (`rotate_to`, which runs inside commit): the tree attaches used
    /// up and signs nothing, and a rotation onto the next epoch's (missing) file signs
    /// normally — the way out of a retired tree.
    /// KILL: restore the refusing attach with the panicking callers and `into_persistent`
    /// panics on the 3-byte file (and `rotate_to` on the 7-byte one).
    #[test]
    fn hr7_a_damaged_state_file_retires_the_tree_and_rotation_moves_on() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_hr7_scheme_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let master = [31u8; 32];
            let e0 = dir.join("consensus_state.bin");
            std::fs::write(&e0, [1u8, 2, 3]).unwrap();
            let sk = HkPriv::from_seed(master).into_persistent(e0.clone());
            assert_eq!(sk.remaining(), 0, "attached used up");
            assert_eq!(sk.used(), hashsig::CONSENSUS_CAPACITY);
            assert!(sk.sign(b"h=1 vote").is_none(), "a retired tree signs nothing");
            // The live rotation path onto a damaged file: used up again, no panic.
            let e1 = dir.join("consensus_state_e1.bin");
            std::fs::write(&e1, [0u8; 7]).unwrap();
            sk.rotate_to(op_seed(&master, 1), e1.clone());
            assert_eq!(sk.remaining(), 0);
            assert!(sk.sign(b"h=2 vote").is_none());
            // The next epoch's file is missing: a fresh tree, and it signs.
            let e2 = dir.join("consensus_state_e2.bin");
            let pk2 = sk.rotate_to(op_seed(&master, 2), e2.clone());
            assert_eq!(sk.remaining(), hashsig::CONSENSUS_CAPACITY);
            let sig = sk.sign(b"h=3 vote").expect("the rotated tree signs");
            assert!(verify(b"h=3 vote", &sig, &pk2));
            let record = std::fs::read(&e2).unwrap();
            assert_eq!(u64::from_le_bytes(record[..8].try_into().unwrap()), 1, "the first record of the new tree");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A directory of its own under the system temp folder, emptied first.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_slot_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The names a directory holds, sorted.
    fn names_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The position in the header of the state file at `path`.
    fn header_of(path: &std::path::Path) -> u64 {
        let record = std::fs::read(path).unwrap();
        u64::from_le_bytes(record[..8].try_into().unwrap())
    }

    /// The bytes of the state file a tree of `seed` leaves after its first signature (the
    /// record at leaf 1), written through a handle of its own at `at`, and the tree's key.
    fn record_at_leaf_one(seed: [u8; 32], at: &std::path::Path) -> (Vec<u8>, HkPub) {
        let writer = HkPriv::from_seed(seed).into_persistent(at.to_path_buf());
        writer.sign(b"the first signature of the tree").expect("the writer signs");
        assert_eq!(header_of(at), 1);
        (std::fs::read(at).unwrap(), writer.public())
    }

    /// Make a pipe at `path` with the system's `mkfifo`; `false` where that cannot be done.
    #[cfg(unix)]
    fn make_pipe(path: &std::path::Path) -> bool {
        std::process::Command::new("mkfifo").arg(path).status().map(|status| status.success()).unwrap_or(false)
    }

    /// A handle held because its state file could not be read: the hold names the epoch and
    /// the path, no tree is attached, and a request is answered with that cause and no leaf.
    #[cfg(unix)]
    fn assert_held_not_readable(sk: &HkPriv, epoch: u64, path: &std::path::Path, case: &str) {
        match sk.hold() {
            Hold::NotReadable { epoch: held, path: at, reason } => {
                assert_eq!((held, at.as_path()), (epoch, path), "{case}: the hold names the tree and its file");
                assert!(!reason.is_empty(), "{case}: the hold carries its reason");
            }
            other => panic!("{case}: {other:?}"),
        }
        assert!(!sk.tree_attached(), "{case}: no tree is attached");
        assert_eq!((sk.used(), sk.remaining()), (0, 0), "{case}");
        assert!(sk.sign(b"h=1 vote").is_none(), "{case}: a held key signs nothing");
        assert!(matches!(sk.sign_or_cause(b"h=1 vote"), Err(NoSignature::NotReadable { .. })), "{case}");
        assert!(matches!(sk.silent_cause(), Some(NoSignature::NotReadable { .. })), "{case}");
    }

    /// A state file that is there and cannot be read holds the key: `attach_tree` answers not
    /// readable for a file of mode 000 that holds the tree's record at leaf 1, for a link that
    /// leads nowhere, for a directory and for a pipe; the entry is left as it is, no copy and
    /// no temp file appear, no tree is attached and nothing is signed. A retry while the entry
    /// is still not readable changes nothing. Once the file can be read, `retry_attach` resumes
    /// the same tree at leaf 1 in the same process, with no new handle: the next signature
    /// verifies under the tree's key and is the one from leaf 1. With no hold there is nothing
    /// to retry.
    /// The mode-000 case is skipped with a printed note where such a file can be read anyway
    /// (running as root), the pipe where the system has no `mkfifo`.
    /// Caught mutant: let the hold through in `sign_or_cause` and a held key answers a
    /// request; resume the retry at leaf 0 instead of the file's position and the signature
    /// after the retry is the one from leaf 0; write the path while held and the directory
    /// listing or the file's bytes change.
    #[cfg(unix)]
    #[test]
    fn a_state_file_that_cannot_be_read_holds_the_key_and_a_retry_resumes_it_in_the_same_process() {
        on_big_stack(|| {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let base = scratch("held");
            let master = [41u8; 32];
            let (record, pk) = record_at_leaf_one(master, &base.join("source.bin"));
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.public(), pk);
            assert!(!sk.tree_attached());
            assert_eq!(sk.hold(), Hold::None);
            assert!(sk.retry_attach().is_none(), "no hold: nothing to retry");

            // A regular file this process cannot read.
            let dir = base.join("mode000");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            std::fs::write(&path, &record).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&path).is_ok() {
                println!(
                    "a_state_file_that_cannot_be_read_holds_the_key_and_a_retry_resumes_it_in_the_same_process: the \
                     mode-000 case is SKIPPED, this process can read a mode-000 file (running as root)"
                );
            } else {
                let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
                assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
                assert_held_not_readable(&sk, 0, &path, "mode 000");
                assert!(matches!(sk.retry_attach(), Some(AttachOutcome::NotReadable(_))), "still not readable");
                assert_held_not_readable(&sk, 0, &path, "mode 000 after a retry");
                assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o000);

                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                assert_eq!(std::fs::read(&path).unwrap(), record, "the file was never written");
                assert_eq!(sk.retry_attach(), Some(AttachOutcome::Resumed { position: 1 }));
                assert_eq!(sk.hold(), Hold::None);
                assert!(sk.tree_attached());
                assert_eq!(sk.used(), 1);
                let sig = sk.sign(b"h=1 vote").expect("the key signs again without a restart");
                assert!(verify(b"h=1 vote", &sig, &pk));
                assert_eq!(hashsig::leaf_index(&sig.0), Some(1), "the signature is the one from leaf 1");
                assert_eq!(header_of(&path), 2);
                assert!(sk.retry_attach().is_none(), "the hold is lifted: nothing to retry");
            }

            // A link that leads nowhere; then the file it leads to is there.
            let dir = base.join("dangling");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let target = dir.join("elsewhere").join("consensus_state.bin");
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
            assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
            assert_held_not_readable(&sk, 0, &path, "dangling link");
            assert!(matches!(sk.retry_attach(), Some(AttachOutcome::NotReadable(_))), "still not readable");
            assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "the link is left in place");
            assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "nothing is made at or behind the link");
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, &record).unwrap();
            assert_eq!(sk.retry_attach(), Some(AttachOutcome::Resumed { position: 1 }));
            assert_eq!(sk.hold(), Hold::None);
            let sig = sk.sign(b"h=1 vote").expect("the key signs again without a restart");
            assert!(verify(b"h=1 vote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1), "the signature is the one from leaf 1");
            assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "the link still stands");
            assert_eq!(header_of(&target), 2, "the real file holds the new position");

            // A directory.
            let dir = base.join("directory");
            let path = dir.join("consensus_state.bin");
            std::fs::create_dir_all(&path).unwrap();
            let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
            assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
            assert_held_not_readable(&sk, 0, &path, "directory");
            assert!(matches!(sk.retry_attach(), Some(AttachOutcome::NotReadable(_))));
            assert!(path.is_dir() && names_in(&path).is_empty(), "the directory is left as it is");
            assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");

            // A pipe: never opened, so the attach and the retry return.
            let dir = base.join("pipe");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            if make_pipe(&path) {
                let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
                assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
                assert_held_not_readable(&sk, 0, &path, "pipe");
                assert!(matches!(sk.retry_attach(), Some(AttachOutcome::NotReadable(_))));
                assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_fifo(), "the pipe is left in place");
                assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");
            } else {
                println!(
                    "a_state_file_that_cannot_be_read_holds_the_key_and_a_retry_resumes_it_in_the_same_process: the \
                     pipe case is SKIPPED, no pipe could be made with mkfifo here"
                );
            }
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// The floor lives in the slot, outside the signer: it rises while the key is held and no
    /// tree is attached, it never falls, and the retry resumes at the floor when the floor is
    /// above the file. A file at leaf 1 and a floor raised to 557 while held: the retry resumes
    /// at 557, the next signature is the one from leaf 557, and the file then says 558. The
    /// floor belongs to its tree: an attach of another tree starts at 0.
    /// Caught mutant: keep the floor inside the signer and it is lost with the tree that could
    /// not be attached, so the retry resumes at 1; hand the retry a floor of 0 and it resumes
    /// at 1; let a lower raise replace the floor and it resumes at 100.
    #[cfg(unix)]
    #[test]
    fn a_floor_raised_while_the_key_is_held_is_where_the_retry_resumes() {
        on_big_stack(|| {
            let base = scratch("floor");
            let master = [42u8; 32];
            let (record, pk) = record_at_leaf_one(master, &base.join("source.bin"));
            let sk = HkPriv::from_seed_unattached(master);
            let path = base.join("consensus_state.bin");
            let target = base.join("elsewhere").join("consensus_state.bin");
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
            assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }));
            assert_eq!(sk.floor(), 0);

            // Evidence arrives while the key is held.
            assert_eq!(sk.raise_floor(300), 300);
            assert_eq!(sk.raise_floor(557), 557);
            assert_eq!(sk.raise_floor(100), 557, "the floor never falls");
            assert_eq!(sk.floor(), 557);
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }), "raising the floor lifts no hold");
            assert!(sk.sign(b"h=1 vote").is_none());

            // The file is readable, at leaf 1: the retry resumes at the floor.
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, &record).unwrap();
            assert_eq!(sk.retry_attach(), Some(AttachOutcome::Resumed { position: 557 }));
            assert_eq!(sk.used(), 557);
            assert_eq!(header_of(&target), 1, "the attach itself writes nothing");
            let sig = sk.sign(b"h=9 vote").expect("the key signs again");
            assert!(verify(b"h=9 vote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(557), "the signature is the one from leaf 557, not from leaf 1");
            assert_eq!(header_of(&target), 558);
            assert_eq!(sk.floor(), 557, "the floor stays with its tree");

            // Another tree: its floor starts at 0 (its state file is absent, so none is attached).
            let next_seed = op_seed(&master, 1);
            let next_pk = HkPriv::from_seed(next_seed).public();
            let next_path = base.join("consensus_state_e1.bin");
            assert_eq!(sk.attach_tree(next_seed, 1, next_path.clone(), &next_pk), Ok(AttachOutcome::Absent));
            assert_eq!(sk.floor(), 0);
            assert!(!next_path.exists(), "nothing is created for an absent state file");
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// `attach_tree` compares the key before it opens any file and before it touches the
    /// handle. With another expected key than the tree's: an error value that names both keys,
    /// nothing opened or created at the epoch's path (a file of other bytes there is byte for
    /// byte what it was, with no copy beside it, where an attach would have retired it), the
    /// handle keeps the tree it held at the position it stood at, and the hold `key not
    /// registered` stands: that tree signs nothing and spends no leaf. With the right key the
    /// tree is attached at its file's position, the hold is lifted, and the next signature
    /// verifies under the new key and not under the old one.
    /// Caught mutant: attach before the compare and the file at the epoch's path is rewritten
    /// with a copy beside it; swap before the compare and `used` is no longer the old tree's;
    /// leave the hold out and the old tree answers the request.
    #[test]
    fn attach_tree_compares_the_key_before_any_file_and_before_the_handle() {
        on_big_stack(|| {
            let dir = scratch("compare");
            let master = [43u8; 32];
            let e0 = dir.join("consensus_state.bin");
            let sk = HkPriv::from_seed(master).into_persistent(e0.clone());
            let pk0 = sk.public();
            sk.sign(b"h=1 vote").expect("the first tree signs");
            assert_eq!((sk.used(), header_of(&e0)), (1, 1));

            // The epoch's path holds bytes that are no state of the new tree.
            let seed1 = op_seed(&master, 1);
            let e1 = dir.join("consensus_state_e1.bin");
            std::fs::write(&e1, b"not a signer state").unwrap();
            let other_key = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            let refused = sk.attach_tree(seed1, 1, e1.clone(), &other_key).expect_err("another key than the tree's");
            assert_eq!(refused.epoch, 1);
            assert_eq!(refused.expected, other_key);
            assert_ne!(refused.derived, other_key);
            assert_ne!(refused.derived, pk0);
            assert_eq!(std::fs::read(&e1).unwrap(), b"not a signer state", "the epoch's file was not touched");
            assert_eq!(names_in(&dir), vec!["consensus_state.bin", "consensus_state_e1.bin"], "nothing was created");
            // And where the epoch's path names nothing, nothing appears there.
            let absent = dir.join("consensus_state_e2.bin");
            assert!(sk.attach_tree(op_seed(&master, 2), 2, absent.clone(), &other_key).is_err());
            assert!(std::fs::symlink_metadata(&absent).is_err());
            assert_eq!(names_in(&dir), vec!["consensus_state.bin", "consensus_state_e1.bin"]);

            // The handle is as it was, and held.
            assert_eq!(sk.hold(), Hold::KeyNotRegistered { epoch: 2 });
            assert!(sk.tree_attached());
            assert_eq!((sk.used(), sk.remaining()), (1, hashsig::CONSENSUS_CAPACITY - 1), "the tree it held");
            assert!(sk.sign(b"h=2 vote").is_none(), "a held key signs nothing");
            assert_eq!(sk.sign_or_cause(b"h=2 vote"), Err(NoSignature::KeyNotRegistered { epoch: 2 }));
            assert_eq!((sk.used(), header_of(&e0)), (1, 1), "and spends nothing");
            assert!(sk.retry_attach().is_none(), "this hold is not lifted by a retry");

            // The right key: the tree is attached at its file's position and signs.
            let pk1 = refused.derived.clone();
            let (record, written_pk) = record_at_leaf_one(seed1, &dir.join("source.bin"));
            assert_eq!(written_pk, pk1);
            std::fs::write(&e1, &record).unwrap();
            assert_eq!(sk.attach_tree(seed1, 1, e1.clone(), &pk1), Ok(AttachOutcome::Resumed { position: 1 }));
            assert_eq!(sk.hold(), Hold::None);
            assert!(sk.tree_attached());
            let sig = sk.sign(b"h=3 vote").expect("the registered tree signs");
            assert!(verify(b"h=3 vote", &sig, &pk1), "under the new key");
            assert!(!verify(b"h=3 vote", &sig, &pk0), "and not under the old one");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1));
            assert_eq!((header_of(&e1), header_of(&e0)), (2, 1), "the old tree's file is where it was");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A handle built without a tree signs nothing and spends nothing, and answers so without a
    /// panic: every request gets the cause "no tree". An attach for a key this node does not
    /// derive leaves it without a tree, held, with no file made; an attach with the node's own
    /// key lifts that hold. An attach that finds no state file
    /// attaches none and creates none. A floor raised before any tree is attached is handed to
    /// the first attach: with a file at leaf 1 and a floor of 9 the tree resumes at 9.
    /// Caught mutant: build the unattached handle around the seed's tree and it signs from leaf
    /// 0 with no state file; create the state file for an absent path and a name appears.
    #[test]
    fn a_handle_without_a_tree_signs_nothing_and_an_absent_state_file_attaches_none() {
        on_big_stack(|| {
            let dir = scratch("no_tree");
            let master = [44u8; 32];
            let sk = HkPriv::from_seed_unattached(master);
            let pk = sk.public();
            assert!(!sk.tree_attached());
            assert_eq!((sk.used(), sk.remaining()), (0, 0));
            assert_eq!(sk.hold(), Hold::None);
            assert!(sk.sign(b"h=1 vote").is_none());
            assert_eq!(sk.sign_or_cause(b"h=1 vote"), Err(NoSignature::NoTree));
            assert_eq!(sk.silent_cause(), Some(NoSignature::NoTree));
            assert_eq!(sk.raise_floor(9), 9, "the floor rises while no tree is attached");

            let home = dir.join("home");
            std::fs::create_dir_all(&home).unwrap();

            // A key this node does not derive is expected for the seat: still no tree, the key
            // is held, and nothing is written.
            let other_key = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            assert!(sk.attach_tree(op_seed(&master, 5), 5, home.join("consensus_state_e5.bin"), &other_key).is_err());
            assert!(!sk.tree_attached());
            assert_eq!(sk.hold(), Hold::KeyNotRegistered { epoch: 5 });
            assert_eq!(sk.sign_or_cause(b"h=1 vote"), Err(NoSignature::KeyNotRegistered { epoch: 5 }));
            assert!(names_in(&home).is_empty(), "no file of that tree is made");

            // The expected key is this node's: the hold is lifted, also when no state file is there.
            let path = home.join("consensus_state.bin");
            assert_eq!(sk.attach_tree(master, 0, path.clone(), &pk), Ok(AttachOutcome::Absent));
            assert!(!sk.tree_attached(), "no state file: no tree is attached");
            assert_eq!(sk.hold(), Hold::None);
            assert_eq!(sk.sign_or_cause(b"h=1 vote"), Err(NoSignature::NoTree));
            assert!(names_in(&home).is_empty(), "nothing is created for an absent state file");
            assert_eq!(sk.floor(), 9, "the floor is kept for the tree");

            let (record, written_pk) = record_at_leaf_one(master, &dir.join("source.bin"));
            assert_eq!(written_pk, pk);
            std::fs::write(&path, &record).unwrap();
            assert_eq!(sk.attach_tree(master, 0, path.clone(), &pk), Ok(AttachOutcome::Resumed { position: 9 }));
            assert!(sk.tree_attached());
            assert_eq!(sk.silent_cause(), None);
            let sig = sk.sign(b"h=1 vote").expect("the attached tree signs");
            assert!(verify(b"h=1 vote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(9));
            assert_eq!(header_of(&path), 10);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The whole table of the promotion's rule on the sign record: with the record at or
    /// below the commit height C the tree is promoted, with or without a place; at C + 1 only
    /// with no place; above C + 1 never. The rule is compared with its table written out over
    /// a grid of small heights and at the ends of the height space, and the rows that tell it
    /// apart from the two wrong readings are named one by one.
    /// Caught mutant: judge by the places only (promote whenever no place is held above C) and
    /// a record at C + 2 with no place is promoted; judge by the height only (promote only at
    /// or below C) and a record at C + 1 with no place is refused; drop the place from the
    /// row C + 1 and a record at C + 1 with a place is promoted.
    #[test]
    fn a_tree_is_promoted_only_while_the_sign_record_stands_at_or_below_the_commit_or_one_above_with_no_place() {
        // The table, written out, over every small pair.
        for commit in 0..8u64 {
            for record in 0..12u64 {
                for place in [false, true] {
                    let want = if record <= commit {
                        true
                    } else if record == commit + 1 {
                        !place
                    } else {
                        false
                    };
                    assert_eq!(
                        promotion_allowed(record, place, commit),
                        want,
                        "record at {record}, place {place}, commit {commit}"
                    );
                }
            }
        }

        // The rows by name, at a commit height C = 100.
        let c = 100u64;
        // The commit itself, before and after its height is closed in the record.
        assert!(promotion_allowed(c, true, c), "at C with places: the height is not closed yet");
        assert!(promotion_allowed(c, false, c));
        assert!(promotion_allowed(c + 1, false, c), "at C + 1 with no place: where a commit leaves the record");
        // A seat that signed nothing at the last heights.
        assert!(promotion_allowed(0, false, c));
        assert!(promotion_allowed(c - 1, true, c));
        // The two rows that must refuse.
        assert!(!promotion_allowed(c + 1, true, c), "at C + 1 WITH a place");
        assert!(!promotion_allowed(c + 2, false, c), "above C + 1, no place");
        assert!(!promotion_allowed(c + 2, true, c), "above C + 1, a place");
        assert!(!promotion_allowed(u64::MAX, false, c));
        assert!(!promotion_allowed(u64::MAX, true, c));

        // The ends of the height space: no overflow, the same table.
        assert!(promotion_allowed(u64::MAX, true, u64::MAX), "at C, the last height");
        assert!(promotion_allowed(u64::MAX, false, u64::MAX));
        assert!(promotion_allowed(0, true, u64::MAX));
        assert!(promotion_allowed(u64::MAX, false, u64::MAX - 1), "C + 1 is the last height, no place");
        assert!(!promotion_allowed(u64::MAX, true, u64::MAX - 1));
        assert!(!promotion_allowed(u64::MAX, false, u64::MAX - 2));
        assert!(promotion_allowed(0, false, 0));
        assert!(promotion_allowed(0, true, 0));
        assert!(promotion_allowed(1, false, 0));
        assert!(!promotion_allowed(1, true, 0));
        assert!(!promotion_allowed(2, false, 0));
    }

    /// Evidence is routed by the key the signature verified under, and for the slot's tree it
    /// binds the next signature at once. Evidence under another key (bytes of a key's length,
    /// and the key of this seat's next tree) and a number that is no leaf change nothing: the
    /// floor, the position, the leaves that remain and the state file are what they were. On
    /// a tree that has no reserve, evidence at leaf 7 raises the floor to 8 and the next
    /// signature uses leaf 8. Evidence at leaf 2,000 raises the floor to 2,001: the handle
    /// counts its leaves from there in the same call, the evidence writes nothing, the next
    /// signature uses leaf 2,001 and the state file then says 2,002. Evidence below the
    /// position (the seat's own past, and the same evidence a second time) moves nothing;
    /// evidence at the very leaf the tree stands at moves it one up. Evidence counts nothing
    /// and sets no hold.
    /// Caught mutant: route without comparing the key and evidence under another key raises
    /// the floor; raise to the leaf instead of the leaf after it and the signature after
    /// evidence at 2,002 uses leaf 2,002; record the floor in the slot without handing it to
    /// the attached tree and the next signature uses leaf 9.
    #[test]
    fn evidence_under_another_key_changes_nothing_and_evidence_under_the_trees_key_binds_the_next_signature() {
        on_big_stack(|| {
            let dir = scratch("evidence");
            let master = [61u8; 32];
            let path = dir.join("consensus_state.bin");
            let sk = HkPriv::from_seed(master).into_persistent(path.clone());
            let pk = sk.public();
            assert_eq!(sk.tree_key(), Some(pk.clone()));
            let first = sk.sign(b"h=1 prevote").expect("the tree signs");
            assert_eq!(hashsig::leaf_index(&first.0), Some(0));
            assert_eq!((sk.used(), sk.position(), header_of(&path)), (1, Some(1), 1));
            let written = std::fs::read(&path).unwrap();

            // Another key, and a number that is no leaf.
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            let next_tree = HkPriv::from_seed(op_seed(&master, 1)).public();
            for key in [&other, &next_tree] {
                assert_eq!(sk.own_evidence(key, 2_000), Evidence::NotThisTree);
                assert!(!sk.own_evidence(key, 2_000).leaf_not_reached());
            }
            assert_eq!(sk.own_evidence(&pk, hashsig::CONSENSUS_CAPACITY), Evidence::NoLeaf);
            assert_eq!(sk.own_evidence(&pk, u64::MAX), Evidence::NoLeaf);
            assert_eq!((sk.floor(), sk.used(), sk.position()), (0, 1, Some(1)), "nothing moved");
            assert_eq!(sk.remaining(), hashsig::CONSENSUS_CAPACITY - 1);
            assert_eq!(std::fs::read(&path).unwrap(), written, "nothing was written");

            // A tree with no reserve: a low leaf is a leaf of the main range.
            let seen = sk.own_evidence(&pk, 7);
            assert_eq!(seen, Evidence::Main { leaf: 7, stood_at: Some(1), floor: 8, raised: true });
            assert!(seen.leaf_not_reached());
            let sig = sk.sign(b"h=1 precommit").expect("the tree signs");
            assert!(verify(b"h=1 precommit", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(8));

            // Leaf 2,000: the floor is 2,001 at once.
            let seen = sk.own_evidence(&pk, 2_000);
            assert_eq!(seen, Evidence::Main { leaf: 2_000, stood_at: Some(9), floor: 2_001, raised: true });
            assert!(seen.leaf_not_reached());
            assert_eq!((sk.floor(), sk.position(), sk.used()), (2_001, Some(2_001), 9));
            assert_eq!(sk.remaining(), hashsig::CONSENSUS_CAPACITY - 2_001, "the leaves below the floor are spent");
            assert_eq!(header_of(&path), 9, "the evidence itself writes nothing");
            let sig = sk.sign(b"h=2 prevote").expect("the tree signs from the floor");
            assert!(verify(b"h=2 prevote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(2_001));
            assert_eq!((sk.used(), header_of(&path)), (2_002, 2_002));

            // Below the position: the seat's own past, and the same evidence once more.
            let seen = sk.own_evidence(&pk, 50);
            assert_eq!(seen, Evidence::Main { leaf: 50, stood_at: Some(2_002), floor: 2_001, raised: false });
            assert!(!seen.leaf_not_reached());
            let seen = sk.own_evidence(&pk, 2_000);
            assert_eq!(seen, Evidence::Main { leaf: 2_000, stood_at: Some(2_002), floor: 2_001, raised: false });
            assert!(!seen.leaf_not_reached());
            assert_eq!((sk.floor(), sk.position(), sk.used()), (2_001, Some(2_002), 2_002));

            // The very leaf the tree stands at.
            let seen = sk.own_evidence(&pk, 2_002);
            assert_eq!(seen, Evidence::Main { leaf: 2_002, stood_at: Some(2_002), floor: 2_003, raised: true });
            assert!(seen.leaf_not_reached(), "the leaf the tree stands at is a leaf it has not used");
            let sig = sk.sign(b"h=2 precommit").expect("the tree signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(2_003));

            assert_eq!(sk.alarm_counts(), AlarmCounts::default(), "evidence counts nothing");
            assert_eq!(sk.hold(), Hold::None);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Evidence that arrives while the key is held is kept in the slot and applied at the
    /// retry. Before any attach the slot stands for no tree and evidence has no tree to go to.
    /// With the state file not readable and the key held, evidence at leaf 2,000 under the
    /// tree's key raises the floor to 2,001 (no position to compare with, no hold lifted,
    /// nothing signed), lower evidence leaves it, and evidence under another key changes
    /// nothing. When the file can be read, at leaf 1, the retry resumes at 2,001 and the next
    /// signature uses leaf 2,001. The attach and the retry each count as a swap of the tree.
    /// Caught mutant: drop evidence while no tree is attached and the retry resumes at 1;
    /// answer a held key's evidence with a position and it reads as a leaf not reached.
    #[cfg(unix)]
    #[test]
    fn evidence_while_the_key_is_held_is_kept_in_the_slot_and_applied_at_the_retry() {
        on_big_stack(|| {
            let base = scratch("evidence_held");
            let master = [62u8; 32];
            let (record, pk) = record_at_leaf_one(master, &base.join("source.bin"));
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.tree_key(), None);
            assert_eq!(sk.own_evidence(&pk, 2_000), Evidence::NotThisTree, "no tree to route to yet");
            assert_eq!((sk.floor(), sk.tree_mark()), (0, TreeMark { swaps: 0, position: 0 }));

            let path = base.join("consensus_state.bin");
            let target = base.join("elsewhere").join("consensus_state.bin");
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let outcome = sk.attach_tree(master, 0, path.clone(), &pk).expect("the key is the registered one");
            assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }));
            assert_eq!(sk.tree_key(), Some(pk.clone()));
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 1, position: 0 });

            // Evidence while held.
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            assert_eq!(sk.own_evidence(&other, 3_000), Evidence::NotThisTree);
            assert_eq!(sk.floor(), 0);
            let seen = sk.own_evidence(&pk, 2_000);
            assert_eq!(seen, Evidence::Main { leaf: 2_000, stood_at: None, floor: 2_001, raised: true });
            assert!(!seen.leaf_not_reached(), "no tree is attached: there is no position to compare with");
            let seen = sk.own_evidence(&pk, 1_500);
            assert_eq!(seen, Evidence::Main { leaf: 1_500, stood_at: None, floor: 2_001, raised: false });
            assert_eq!((sk.floor(), sk.position()), (2_001, None));
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }), "evidence lifts no hold");
            assert!(sk.sign(b"h=1 vote").is_none());

            // The file can be read, at leaf 1: the retry resumes at the floor.
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, &record).unwrap();
            assert_eq!(sk.retry_attach(), Some(AttachOutcome::Resumed { position: 2_001 }));
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 2, position: 2_001 });
            assert_eq!(header_of(&target), 1, "the attach itself writes nothing");
            let sig = sk.sign(b"h=9 vote").expect("the key signs again");
            assert!(verify(b"h=9 vote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(2_001), "the signature is the one from leaf 2,001");
            assert_eq!(header_of(&target), 2_002);
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// Evidence inside the reserve's range of a tree that was born with a reserve is answered
    /// as the cursor the reserve must rise to, and the main floor does not move. Only the
    /// tree's own key can say that the tree has a reserve. Then evidence at leaf 5 answers
    /// the value 14 (the leaf after it plus 8), the slot keeps the highest value asked for,
    /// the value stops at the end of the reserve (1,024), and the main floor, the main
    /// position and the state file are what they were: the next signature uses leaf 1,024.
    /// The first leaf behind the reserve is a leaf of the main range. A tree that is not said
    /// to have a reserve gets a low leaf as main evidence, which below its position changes
    /// nothing. What is known of a reserve belongs to its tree: another tree starts without it.
    /// Caught mutant: raise the main floor for a leaf of the reserve and the floor reads 6;
    /// answer the leaf after the evidence with no margin and the value is 6; let the value
    /// pass the end of the reserve and leaf 1,023 asks for 1,032; route by the leaf alone and
    /// a tree with no reserve answers a cursor.
    #[test]
    fn evidence_inside_the_reserve_of_a_tree_born_with_one_is_answered_as_a_cursor_and_leaves_the_main_floor() {
        on_big_stack(|| {
            let dir = scratch("evidence_reserve");
            let master = [63u8; 32];
            let path = dir.join("consensus_state.bin");
            let (newborn, _) = hashsig::generate_consensus(&master);
            assert!(newborn.create_main_at_birth(&path).expect("the main state file is born"));
            let sk = HkPriv::from_seed_unattached(master);
            let pk = sk.public();
            assert_eq!((hashsig::MAIN_BIRTH_POSITION, hashsig::RESERVE_LEAVES, RESERVE_EVIDENCE_MARGIN), (1_024, 1_024, 8));
            assert_eq!(sk.attach_tree(master, 0, path.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));

            // Nobody has said that the tree has a reserve, and another key cannot say it.
            assert!(!sk.has_reserve());
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            assert!(!sk.set_reserve(&other, true));
            assert!(!sk.has_reserve());
            assert!(sk.set_reserve(&pk, true));
            assert!(sk.has_reserve());

            // Leaf 5 of the reserve: the value 14, and the main floor is left.
            let seen = sk.own_evidence(&pk, 5);
            assert_eq!(seen, Evidence::Reserve { leaf: 5, cursor: 14 });
            assert!(!seen.leaf_not_reached());
            assert_eq!((sk.floor(), sk.reserve_floor(), sk.position(), sk.used()), (0, 14, Some(1_024), 1_024));
            assert_eq!(sk.own_evidence(&pk, 3), Evidence::Reserve { leaf: 3, cursor: 12 });
            assert_eq!(sk.own_evidence(&pk, 0), Evidence::Reserve { leaf: 0, cursor: 9 });
            assert_eq!(sk.reserve_floor(), 14, "the slot keeps the highest value asked for");

            // The value stops at the end of the reserve.
            assert_eq!(sk.own_evidence(&pk, 1_014), Evidence::Reserve { leaf: 1_014, cursor: 1_023 });
            assert_eq!(sk.own_evidence(&pk, 1_015), Evidence::Reserve { leaf: 1_015, cursor: 1_024 });
            assert_eq!(sk.own_evidence(&pk, 1_023), Evidence::Reserve { leaf: 1_023, cursor: 1_024 });
            assert_eq!((sk.floor(), sk.reserve_floor()), (0, 1_024));
            assert_eq!(header_of(&path), 1_024, "nothing was written");
            let sig = sk.sign(b"h=1 prevote").expect("the main position signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_024), "the main position did not move");

            // The first leaf behind the reserve, and one above the position: the main range.
            let seen = sk.own_evidence(&pk, 1_024);
            assert_eq!(seen, Evidence::Main { leaf: 1_024, stood_at: Some(1_025), floor: 1_025, raised: true });
            assert!(!seen.leaf_not_reached());
            let seen = sk.own_evidence(&pk, 1_030);
            assert_eq!(seen, Evidence::Main { leaf: 1_030, stood_at: Some(1_025), floor: 1_031, raised: true });
            assert!(seen.leaf_not_reached());
            let sig = sk.sign(b"h=1 precommit").expect("the main position signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_031));
            assert_eq!(sk.reserve_floor(), 1_024, "main evidence leaves the reserve's value");

            // A tree that is not said to have a reserve: a low leaf is main evidence, and
            // below the position it changes nothing.
            assert!(sk.set_reserve(&pk, false));
            let seen = sk.own_evidence(&pk, 5);
            assert_eq!(seen, Evidence::Main { leaf: 5, stood_at: Some(1_032), floor: 1_031, raised: false });
            let sig = sk.sign(b"h=2 prevote").expect("the main position signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_032));

            // Another tree starts without a reserve, without the value and without the floor.
            assert!(sk.set_reserve(&pk, true));
            let next_pk = sk.rotate_to(op_seed(&master, 1), dir.join("consensus_state_e1.bin"));
            assert!(!sk.has_reserve());
            assert_eq!((sk.floor(), sk.reserve_floor()), (0, 0));
            assert_eq!(sk.own_evidence(&pk, 5), Evidence::NotThisTree, "the tree before is no longer routed to");
            let seen = sk.own_evidence(&next_pk, 5);
            assert_eq!(seen, Evidence::Main { leaf: 5, stood_at: Some(0), floor: 6, raised: true });

            // A bound that is no leaf of a signature is routed by key in the same way, and
            // binds at once.
            assert_eq!(sk.raise_floor_of(&pk, 5_000), None, "the tree before is not the slot's tree");
            assert_eq!(sk.raise_floor_of(&other, 5_000), None);
            assert_eq!((sk.floor(), sk.position()), (6, Some(6)));
            assert_eq!(sk.raise_floor_of(&next_pk, 40), Some(40));
            assert_eq!(sk.raise_floor_of(&next_pk, 12), Some(40), "the floor never falls");
            assert_eq!((sk.floor(), sk.position(), sk.used()), (40, Some(40), 0));
            let sig = sk.sign(b"h=3 prevote").expect("the new tree signs");
            assert!(verify(b"h=3 prevote", &sig, &next_pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(40));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The mark of the handle's tree changes at every swap of the tree, a signature carries
    /// the mark of the tree that made it, and what the process counted stays through a swap.
    /// A signature moves the mark's position and not its swap count. An attach for a key that
    /// is not registered leaves the tree in the handle: no swap. A rotation is a swap, and so
    /// is an attach of the same tree again. Counting a sign of a second signer raises that
    /// count and notes its height, and changes nothing else.
    /// Caught mutant: leave the swap count where it was at a rotation and the mark after it
    /// equals a mark of the tree before; build the slot anew at a rotation and the counts
    /// start again at 0.
    #[test]
    fn the_mark_of_the_tree_changes_at_every_swap_and_what_the_process_counted_stays() {
        on_big_stack(|| {
            let dir = scratch("mark");
            let master = [64u8; 32];
            let sk = HkPriv::from_seed(master);
            let pk = sk.public();
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 0, position: 0 });
            let (sig, mark) = sk.sign_marked(b"h=1 prevote").expect("the tree signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!(mark, TreeMark { swaps: 0, position: 1 });
            assert_eq!(sk.tree_mark(), mark);

            // Counting.
            assert_eq!(sk.alarm_counts(), AlarmCounts::default());
            assert_eq!(sk.count_alarm(SecondSigner::LeafNotReached, 40), 1);
            assert_eq!(sk.count_alarm(SecondSigner::LeafNotReached, 41), 2);
            assert_eq!(sk.count_alarm(SecondSigner::AnotherMessage, 39), 1);
            let counted =
                AlarmCounts { leaf_alarms: 2, leaf_alarm_height: Some(41), twin_alarms: 1, twin_alarm_height: Some(39) };
            assert_eq!(sk.alarm_counts(), counted);
            assert_eq!((sk.floor(), sk.hold(), sk.used()), (0, Hold::None, 1), "counting changes nothing else");
            assert_eq!(sk.remaining(), hashsig::CONSENSUS_CAPACITY - 1);

            // A key that is not registered: the handle keeps its tree, so no swap.
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            let e1 = dir.join("consensus_state_e1.bin");
            assert!(sk.attach_tree(op_seed(&master, 1), 1, e1.clone(), &other).is_err());
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 0, position: 1 });
            assert!(matches!(sk.sign_marked(b"h=1 precommit"), Err(NoSignature::KeyNotRegistered { epoch: 1 })));

            // A rotation: a swap.
            let next_pk = sk.rotate_to(op_seed(&master, 1), e1.clone());
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 1, position: 0 });
            let (sig, mark) = sk.sign_marked(b"h=2 prevote").expect("the new tree signs");
            assert!(verify(b"h=2 prevote", &sig, &next_pk));
            assert_eq!(mark, TreeMark { swaps: 1, position: 1 });

            // The same tree attached again: a swap as well, at the position its file says.
            assert_eq!(sk.attach_tree(op_seed(&master, 1), 1, e1.clone(), &next_pk), Ok(AttachOutcome::Resumed { position: 1 }));
            assert_eq!(sk.tree_mark(), TreeMark { swaps: 2, position: 1 });
            assert_eq!(sk.alarm_counts(), counted, "a swap keeps what the process counted");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    // ── The reserve side of the handle ───────────────────────────────────────────────────

    /// The name of the main state file of `epoch`, as a node's home holds it.
    fn main_name(epoch: u64) -> String {
        if epoch == 0 {
            "consensus_state.bin".to_string()
        } else {
            format!("consensus_state_e{epoch}.bin")
        }
    }

    /// The two files of a newborn tree of `seed` at `epoch` in `dir`: its main state file at
    /// the birth position, and its reserve file with the record `record` answers for the
    /// record of a tree born live. Answers the two paths and the tree's key. One key
    /// generation.
    fn newborn(
        dir: &std::path::Path,
        seed: [u8; 32],
        epoch: u64,
        record: impl FnOnce(hashsig::ReserveRecord) -> hashsig::ReserveRecord,
    ) -> (PathBuf, PathBuf, HkPub) {
        let (tree, pk) = hashsig::generate_consensus(&seed);
        let main = dir.join(main_name(epoch));
        let reserve = dir.join(hashsig::reserve_file_name(epoch));
        assert!(tree.create_main_at_birth(&main).expect("the main state file is born"));
        let born = record(hashsig::ReserveRecord::born_live(epoch, &pk.0));
        assert!(hashsig::create_reserve(&reserve, &born).expect("the reserve file is born"));
        (main, reserve, HkPub(pk.0))
    }

    /// The record the reserve file at `path` holds.
    fn reserve_record(path: &std::path::Path) -> hashsig::ReserveRecord {
        hashsig::ReserveRecord::decode(&std::fs::read(path).unwrap()).expect("a whole reserve record")
    }

    /// End the main cursor of the handle's tree: its floor is raised to the end of the tree,
    /// and the next request, which gets no signature, writes the record of a used-up tree.
    fn end_main_cursor(sk: &HkPriv, pk: &HkPub) {
        assert_eq!(sk.raise_floor_of(pk, hashsig::CONSENSUS_CAPACITY), Some(hashsig::CONSENSUS_CAPACITY));
        assert!(sk.sign(b"a request behind the last leaf").is_none());
        assert_eq!(sk.remaining(), 0);
    }

    /// A seat signs from its reserve only while its main cursor cannot sign and its key is
    /// the registered one. While the main cursor has leaves every condition but that one
    /// holds, the reserve gives nothing and its file is unchanged. With the main cursor at
    /// its end the seat is reserve-only: the reserve signs from leaf 0, the signature
    /// verifies under the tree's key, the view counts it, and the note for a seat that
    /// became reserve-only is given once per tree. The calls for the main cursor never
    /// reach the reserve. While the key is not the registered one nothing is signed, from
    /// the reserve neither, and nothing is released. A handle built again from the two
    /// files goes on at the file's cursor.
    /// Caught mutant: let the reserve sign while the main cursor has leaves (the first
    /// refusal is a signature from leaf 0); leave the hold out of the conditions (the
    /// unregistered key signs); build the reserve side at cursor 0 instead of from its file
    /// (the last signature is from leaf 0 again).
    #[test]
    fn a_seat_signs_from_its_reserve_only_while_its_main_cursor_cannot_sign_and_its_key_is_the_registered_one() {
        on_big_stack(|| {
            let dir = scratch("reserve_only");
            let master = [71u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.reserve_view().state, ReserveState::NotLooked);
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::NoTree));
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let born = std::fs::read(&reserve).unwrap();

            // The main cursor signs: the reserve does not.
            let view = sk.reserve_view();
            assert_eq!((view.state, view.epoch, view.sealed, view.reserve_only), (ReserveState::Live, 0, true, false));
            assert_eq!((view.cursor, view.left, view.budget_left, view.rounds_left()), (0, 1_024, 768, 384));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::MainSigns))
            );
            assert!(sk.note_reserve_only().is_none());
            let sig = sk.sign(b"h=1 prevote").expect("the main cursor signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_024));
            assert_eq!(std::fs::read(&reserve).unwrap(), born, "the reserve file is unchanged while the main cursor signs");

            // The main cursor at its end: the seat is reserve-only.
            end_main_cursor(&sk, &pk);
            assert_eq!(header_of(&main), hashsig::CONSENSUS_CAPACITY);
            assert_eq!(sk.reserve_only(), Ok(()));
            assert!(sk.note_reserve_only().expect("the first time for this tree").reserve_only);
            assert!(sk.note_reserve_only().is_none(), "once per tree");
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=2 prevote").expect("the reserve signs");
            assert!(verify(b"h=2 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (0, Some(0)));
            let view = sk.reserve_view();
            assert_eq!(
                (view.cursor, view.left, view.marked_spent, view.budget_used, view.reserve_only),
                (1, 1_023, 1, 0, true)
            );
            assert_eq!(reserve_record(&reserve).cursor(), 1);

            // The calls for the main cursor never reach the reserve.
            let bytes = std::fs::read(&reserve).unwrap();
            assert!(sk.sign(b"h=2 precommit").is_none());
            assert!(matches!(sk.sign_marked(b"h=2 precommit"), Err(NoSignature::UsedUp)));
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // A key that is not the registered one: nothing is signed, from the reserve neither.
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            assert!(sk.attach_tree(op_seed(&master, 1), 1, dir.join("consensus_state_e1.bin"), &other).is_err());
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::KeyNotRegistered));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=2 precommit"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::KeyNotRegistered))
            );
            assert_eq!(sk.release_reserve(), Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::KeyNotRegistered)));
            assert!(!sk.reserve_view().reserve_only);
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // The registered key again: the handle's tree and its reserve are built from the files.
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            assert_eq!(sk.reserve_only(), Ok(()));
            assert!(sk.note_reserve_only().is_some(), "an attach starts the note again");
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=2 precommit").expect("the reserve signs");
            assert!(verify(b"h=2 precommit", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (1, Some(1)), "from the file's cursor, never leaf 0 again");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// THE SEAL. With a live reserve file and nothing at the main state path, an attach
    /// answers "absent", no tree is attached, and nothing is signed from the reserve: the
    /// home's listing and the reserve file are what they were. A tree that is put into the
    /// handle without a read of its state file, and stands at the end of its main range,
    /// is not sealed either, also after its own write of the used-up record. Only an attach
    /// that READS a durable entry at the main path seals: then the reserve signs.
    /// Caught mutant: seal on every attach (the first refusal names another cause and, with
    /// a tree attached, a reserve leaf signs while the main path is empty); drop the seal
    /// from the conditions.
    #[test]
    fn without_a_durable_entry_at_the_main_state_path_nothing_is_signed_from_the_reserve() {
        on_big_stack(|| {
            let dir = scratch("seal");
            let master = [72u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            std::fs::remove_file(&main).unwrap();
            let born = std::fs::read(&reserve).unwrap();
            let sk = HkPriv::from_seed_unattached(master);

            // Nothing at the main path.
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Absent));
            assert!(!sk.tree_attached(), "an absent state file leaves no tree on the handle");
            let view = sk.reserve_view();
            assert_eq!((view.state, view.sealed, view.reserve_only), (ReserveState::Live, false, false));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::NoTree));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::NoTree))
            );
            assert_eq!(names_in(&dir), vec![hashsig::reserve_file_name(0)], "nothing was created");
            assert_eq!(std::fs::read(&reserve).unwrap(), born);

            // A tree in the handle with no read of a state file, at the end of its main range.
            sk.rotate_to(master, main.clone());
            assert_eq!(sk.raise_floor_of(&pk, hashsig::CONSENSUS_CAPACITY), Some(hashsig::CONSENSUS_CAPACITY));
            assert_eq!(sk.remaining(), 0);
            assert_eq!(
                sk.reserve_only(),
                Err(NotReserveOnly::MainSigns),
                "the end of the tree is not its written position yet: the main cursor is asked first"
            );
            assert_eq!(sk.reserve_view().state, ReserveState::NotLooked);
            assert!(sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").is_err());
            assert!(sk.sign(b"h=1 prevote").is_none());
            assert_eq!(header_of(&main), hashsig::CONSENSUS_CAPACITY, "the record of a used-up tree is written");
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::NotSealed), "a write is no read of the path");
            assert_eq!(std::fs::read(&reserve).unwrap(), born);

            // An attach that reads the entry at the main path seals.
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            let view = sk.reserve_view();
            assert_eq!((view.state, view.sealed, view.reserve_only), (ReserveState::Live, true, true));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("sealed: the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (0, Some(0)));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// THE GUARD on the main position, and the words for a reserve file. A main state file
    /// at leaf 1 resumes at leaf 1 while no reserve file of the tree stands beside it, and
    /// while the file there is a pending birth record or a void record: those are no
    /// reserve and guard nothing. Beside a reserve file that is damaged, and beside a live
    /// one, the same main state file is refused its position: the tree resumes at leaf
    /// 1,024, nothing is written by the attach, and the first main signature uses leaf
    /// 1,024. A pending birth record is not usable: with the main cursor at its end the seat
    /// is not reserve-only, nothing is signed, and the record's bytes stay.
    /// Caught mutant: attach with the slot's floor alone (beside the live reserve the tree
    /// resumes at leaf 1 and signs with a leaf of the reserve's range); class a pending
    /// record as usable (the last refusal is a signature).
    #[test]
    fn a_main_position_inside_the_reserve_is_refused_while_a_reserve_file_of_the_tree_guards_it() {
        on_big_stack(|| {
            let dir = scratch("guard");
            let master = [73u8; 32];
            let main = dir.join("consensus_state.bin");
            let reserve = dir.join(hashsig::reserve_file_name(0));
            let (at_leaf_one, pk) = record_at_leaf_one(master, &main);
            let sk = HkPriv::from_seed_unattached(master);
            let live = hashsig::ReserveRecord::born_live(0, &pk.0);
            let pending =
                hashsig::ReserveRecord::born_pending(0, &pk.0, [1u8; 32], b"certificate bytes").expect("a pending record");
            let attach = |sk: &HkPriv| {
                let outcome = sk.attach_tree(master, 0, main.clone(), &pk).expect("the key is the registered one");
                let state = sk.reserve_view().state;
                (outcome, state, state.as_str())
            };

            // No reserve file: the tree resumes where its file says.
            assert_eq!(attach(&sk), (AttachOutcome::Resumed { position: 1 }, ReserveState::Absent, "none"));
            // A pending birth record and a void record: no reserve, and no guard.
            hashsig::write_reserve(&reserve, &pending).unwrap();
            assert_eq!(attach(&sk), (AttachOutcome::Resumed { position: 1 }, ReserveState::Pending, "pending"));
            hashsig::write_reserve(&reserve, &live.voided()).unwrap();
            assert_eq!(attach(&sk), (AttachOutcome::Resumed { position: 1 }, ReserveState::Void, "void"));
            // A damaged reserve file cannot be judged: the main position is guarded.
            std::fs::write(&reserve, b"abc").unwrap();
            assert_eq!(attach(&sk), (AttachOutcome::Resumed { position: 1_024 }, ReserveState::Unusable, "unusable"));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));
            // A live reserve file: the main position is guarded.
            hashsig::write_reserve(&reserve, &live).unwrap();
            assert_eq!(attach(&sk), (AttachOutcome::Resumed { position: 1_024 }, ReserveState::Live, "live"));
            assert_eq!(std::fs::read(&main).unwrap(), at_leaf_one, "no attach wrote the main state file");
            assert_eq!(sk.floor(), 0, "the slot's own floor is not moved by the guard");
            assert!(!hashsig::main_position_allowed(1, true) && hashsig::main_position_allowed(1_024, true));
            let sig = sk.sign(b"h=1 prevote").expect("the main cursor signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_024), "no main signature uses a leaf of the reserve's range");
            assert_eq!(header_of(&main), 1_025);

            // A pending birth record is not usable, also with the main cursor at its end.
            end_main_cursor(&sk, &pk);
            hashsig::write_reserve(&reserve, &pending).unwrap();
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(attach(&sk), (AttachOutcome::UsedUp, ReserveState::Pending, "pending"));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::NoReserve(ReserveState::Pending)));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=2 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::NoReserve(ReserveState::Pending)))
            );
            assert_eq!(sk.look_at_reserve_again(), ReserveState::Pending);
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A reserve file that is there and cannot be read: the main position is guarded all the
    /// same, the seat is not reserve-only, and evidence inside the reserve's range is kept
    /// by the handle. Once the file can be read, a look at it again finds it live in the
    /// same process, and the reserve signs from the cursor the evidence asked for.
    /// Skipped with a printed note where a file of mode 000 can be read (running as root).
    /// Caught mutant: class an unreadable reserve file as no reserve (the evidence at leaf 5
    /// is routed to the main floor and the first reserve signature uses leaf 0).
    #[cfg(unix)]
    #[test]
    fn a_reserve_file_that_cannot_be_read_guards_the_main_position_and_is_read_again_later() {
        on_big_stack(|| {
            use std::os::unix::fs::PermissionsExt;
            let dir = scratch("reserve_unreadable");
            let master = [76u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            std::fs::set_permissions(&reserve, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&reserve).is_ok() {
                println!(
                    "a_reserve_file_that_cannot_be_read_guards_the_main_position_and_is_read_again_later: SKIPPED, \
                     this process can read a mode-000 file (running as root)"
                );
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let view = sk.reserve_view();
            assert_eq!((view.state, view.state.as_str(), view.left), (ReserveState::NotReadable, "unreadable", 0));
            assert_eq!(sk.look_at_reserve_again(), ReserveState::NotReadable);
            end_main_cursor(&sk, &pk);
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::NoReserve(ReserveState::NotReadable)));
            assert!(sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").is_err());

            // Evidence inside the reserve's range is kept while the file cannot be read.
            assert_eq!(sk.own_evidence(&pk, 5), Evidence::Reserve { leaf: 5, cursor: 14 });
            assert_eq!(sk.settle_reserve_evidence(), None);

            // The file can be read: the same handle finds it live.
            std::fs::set_permissions(&reserve, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(sk.look_at_reserve_again(), ReserveState::Live);
            assert_eq!(sk.reserve_only(), Ok(()));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (14, Some(14)), "above the evidence of the time before");
            assert_eq!(sk.look_at_reserve_again(), ReserveState::Live);
            assert_eq!(sk.reserve_view().cursor, 15, "a later look reads nothing over a live reserve");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Evidence inside the reserve's range moves the reserve's cursor, in its file, to the
    /// leaf after it plus 8, and never down: leaf 5 asks for 14, the evidence call itself
    /// writes nothing, and the settle puts 14 into the file with nothing charged; leaf 2
    /// afterwards changes nothing. The handle routes by what it found (a live reserve file),
    /// with no word of the caller. A leaf the reserve of this process signed with itself is
    /// the seat's own past: it is answered and asks nothing, and no leaf is given up for it.
    /// A leaf the cursor had not reached binds the next reserve signature with no settle in
    /// between: the raise is written first, and the signature uses the leaf behind it.
    /// Caught mutant: apply the evidence with no margin (the file reads 6); let a lower
    /// value set the cursor back; treat the seat's own leaf as foreign (the signature after
    /// it uses leaf 23); sign before the raise is settled (the last signature uses leaf 16).
    #[test]
    fn evidence_inside_the_reserve_raises_its_cursor_in_the_file_before_the_reserve_signs_again_and_never_down() {
        on_big_stack(|| {
            let dir = scratch("reserve_evidence");
            let master = [74u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert!(!sk.has_reserve(), "no caller has said that the tree has a reserve: the handle found its file");

            // Leaf 5: the cursor must rise to 14.
            let born = std::fs::read(&reserve).unwrap();
            assert_eq!(sk.own_evidence(&pk, 5), Evidence::Reserve { leaf: 5, cursor: 14 });
            assert_eq!((sk.reserve_floor(), sk.floor(), sk.position()), (14, 0, Some(1_024)));
            assert_eq!(std::fs::read(&reserve).unwrap(), born, "the evidence call writes nothing");
            assert_eq!(sk.settle_reserve_evidence(), Some(14));
            let record = reserve_record(&reserve);
            assert_eq!(
                (record.cursor(), record.budget_used(), record.marked_spent(), record.repeat_spent()),
                (14, 0, 0, 0),
                "the raise is in the file and charges nothing"
            );

            // Never down, and nothing for another key.
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(sk.own_evidence(&pk, 2), Evidence::Reserve { leaf: 2, cursor: 11 });
            assert_eq!(sk.settle_reserve_evidence(), Some(14));
            let other = HkPub(vec![7u8; hashsig::CONSENSUS_PK_LEN]);
            assert_eq!(sk.own_evidence(&other, 900), Evidence::NotThisTree);
            assert_eq!(sk.settle_reserve_evidence(), Some(14));
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // The reserve signs from the raised cursor.
            end_main_cursor(&sk, &pk);
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=3 prevote").expect("the reserve signs");
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (14, Some(14)));

            // The seat's own reserve signature coming back asks nothing.
            assert_eq!(sk.own_evidence(&pk, 14), Evidence::Reserve { leaf: 14, cursor: 23 });
            assert_eq!(sk.reserve_floor(), 14, "the seat's own reserve leaf asks nothing");
            assert_eq!(sk.settle_reserve_evidence(), Some(15));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=3 precommit").expect("the reserve signs");
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (15, Some(15)), "no leaf is given up for it");

            // A leaf the cursor had not reached, and no settle before the next signature.
            assert_eq!(sk.own_evidence(&pk, 20), Evidence::Reserve { leaf: 20, cursor: 29 });
            assert_eq!(reserve_record(&reserve).cursor(), 16);
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=4 prevote").expect("the reserve signs");
            assert!(verify(b"h=4 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (29, Some(29)), "the raise stands in front of the signature");
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used()), (30, 3));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// THE RELEASE of kept leaves. With the budget spent a signature for a standing chain is
    /// refused and nothing is written. The release moves 64 kept leaves to the budget, in
    /// the reserve file, and the next such signature is made. A second release is refused
    /// and writes nothing, in the same process and by a handle that is built again from the
    /// files, which finds the release made and goes on at the file's cursor. Before a tree
    /// is attached there is nothing to release.
    /// Caught mutant: release in memory only (the handle built again releases a second
    /// time); move 65 leaves (the view after the release reads 65).
    #[test]
    fn the_release_of_kept_leaves_is_made_once_per_tree_and_holds_for_a_handle_built_again_from_the_files() {
        on_big_stack(|| {
            let dir = scratch("release");
            let master = [75u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |mut record| {
                for _ in 0..hashsig::RESERVE_BUDGET {
                    record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
                }
                record
            });
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(
                sk.release_reserve(),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::NoReserve(ReserveState::NotLooked)))
            );
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            end_main_cursor(&sk, &pk);
            let view = sk.reserve_view();
            assert_eq!(
                (view.cursor, view.left, view.budget_left, view.budget_used, view.released),
                (768, 256, 0, 768, false)
            );
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Standing, b"h=5 prevote"),
                Err(NoReserveLeaf::Record(ReserveRefusal::BudgetSpent))
            );
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes, "a refusal writes nothing");

            let view = sk.release_reserve().expect("the one release");
            assert_eq!((view.budget_left, view.left, view.released, view.rounds_left()), (64, 256, true, 32));
            assert!(reserve_record(&reserve).is_released(), "the release is in the file");
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=5 prevote").expect("the budget is open again");
            assert!(verify(b"h=5 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (768, Some(768)));
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(sk.release_reserve(), Err(NoReserveLeaf::Record(ReserveRefusal::Released)));
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            // A handle built again from the files: the release stays made.
            let later = HkPriv::from_seed_unattached(master);
            assert_eq!(later.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            let view = later.reserve_view();
            assert_eq!((view.cursor, view.budget_left, view.released, view.reserve_only), (769, 63, true, true));
            assert_eq!(later.release_reserve(), Err(NoReserveLeaf::Record(ReserveRefusal::Released)));
            let (sig, leaf) = later.sign_reserve(ReserveCharge::Standing, b"h=6 prevote").expect("the reserve signs");
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (769, Some(769)), "above every leaf used before");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The end of the counts. With the budget spent a repeat that is no lock and a signature
    /// for a standing chain are refused; a lock is still repeated until 64 such repeats are
    /// made, and the 65th is refused; a marked value is signed to the last leaf of the
    /// reserve, and then nothing is. Every refusal leaves the reserve file as it is.
    /// Caught mutant: 65 lock repeats; charge a marked value to the budget (it is refused);
    /// a reserve of 1,025 leaves (one more marked signature, from leaf 1,024).
    #[test]
    fn after_the_budget_only_a_lock_is_repeated_up_to_its_bound_and_a_marked_value_signs_to_the_last_leaf() {
        on_big_stack(|| {
            let dir = scratch("reserve_counts");
            let master = [77u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |mut record| {
                for _ in 0..hashsig::RESERVE_BUDGET {
                    record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
                }
                for _ in 0..hashsig::RESERVE_LOCK_REPEATS - 1 {
                    record = record.taken(ReserveCharge::Repeat { lock: true }).expect("a lock repeat").1;
                }
                while record.left() > 3 {
                    record = record.taken(ReserveCharge::Marked).expect("a marked leaf").1;
                }
                record
            });
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            end_main_cursor(&sk, &pk);
            let view = sk.reserve_view();
            assert_eq!((view.cursor, view.left, view.budget_left, view.lock_repeats), (1_021, 3, 0, 63));

            let bytes = std::fs::read(&reserve).unwrap();
            for charge in [ReserveCharge::Standing, ReserveCharge::Repeat { lock: false }] {
                assert_eq!(
                    sk.sign_reserve(charge, b"h=9 prevote"),
                    Err(NoReserveLeaf::Record(ReserveRefusal::BudgetSpent)),
                    "{charge:?}"
                );
            }
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Repeat { lock: true }, b"h=9 precommit").expect("the 64th");
            assert!(verify(b"h=9 precommit", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0), sk.reserve_view().lock_repeats), (1_021, Some(1_021), 64));
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Repeat { lock: true }, b"h=9 precommit"),
                Err(NoReserveLeaf::Record(ReserveRefusal::LockRepeatsSpent)),
                "the 65th lock repeat"
            );
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);

            for expected in [1_022u64, 1_023] {
                let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=9 marked prevote").expect("a marked value");
                assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (expected, Some(expected)));
            }
            let bytes = std::fs::read(&reserve).unwrap();
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=9 marked prevote"),
                Err(NoReserveLeaf::Record(ReserveRefusal::Spent))
            );
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);
            assert_eq!(sk.reserve_view().left, 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Evidence at a reserve leaf BELOW the cursor that the reserve's record holds raises
    /// nothing, whoever took that leaf. A handle that is built from the files of a home
    /// whose reserve stands at cursor 6 took none of the leaves below it itself: a verified
    /// signature from leaf 5, 0 or 3 asks nothing, keeps nothing and writes nothing.
    /// Evidence AT the cursor (leaf 6) and above it (leaf 20) raises the cursor to the leaf
    /// after it plus 8, in the reserve file, and each raise that was written is counted
    /// with the leaves it passed; a call that writes no raise counts nothing. A handle that
    /// is built again from the files raises nothing for a leaf the process before it took.
    /// Caught mutant: ask for every leaf this process did not take itself (leaf 5 asks for
    /// 14); compare with `<=` (leaf 6, the cursor itself, asks nothing); count a raise that
    /// wrote nothing (three raises after the second reserve signature).
    #[test]
    fn evidence_below_the_cursor_of_the_reserves_record_raises_nothing_and_evidence_at_or_above_it_raises_and_is_counted()
    {
        on_big_stack(|| {
            let dir = scratch("reserve_behind");
            let master = [79u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |mut record| {
                for _ in 0..6 {
                    record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
                }
                record
            });
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert_eq!(sk.reserve_view().cursor, 6);
            let born = std::fs::read(&reserve).unwrap();

            // Below the cursor: leaves an earlier process of this home took.
            for leaf in [5u64, 0, 3] {
                assert_eq!(sk.own_evidence(&pk, leaf), Evidence::Reserve { leaf, cursor: leaf + 9 });
                assert_eq!(sk.reserve_floor(), 0, "leaf {leaf} is behind the cursor: nothing is asked");
                assert_eq!(sk.settle_reserve_evidence(), Some(6), "leaf {leaf}");
            }
            assert_eq!(std::fs::read(&reserve).unwrap(), born, "nothing was written");
            assert_eq!(sk.reserve_raises(), ReserveRaises::default());

            // At the cursor: the leaf was spent without this home's record of the reserve.
            assert_eq!(sk.own_evidence(&pk, 6), Evidence::Reserve { leaf: 6, cursor: 15 });
            assert_eq!(sk.reserve_floor(), 15);
            assert_eq!(sk.settle_reserve_evidence(), Some(15));
            assert_eq!(reserve_record(&reserve).cursor(), 15);
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 9 });
            assert_eq!(sk.settle_reserve_evidence(), Some(15));
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 9 }, "nothing new was asked");

            // Below the cursor as it stands now: nothing. Above it: the raise stands in front
            // of the next reserve signature and is counted when it is written.
            assert_eq!(sk.own_evidence(&pk, 14), Evidence::Reserve { leaf: 14, cursor: 23 });
            assert_eq!(sk.reserve_floor(), 15);
            assert_eq!(sk.own_evidence(&pk, 20), Evidence::Reserve { leaf: 20, cursor: 29 });
            assert_eq!(sk.reserve_floor(), 29);
            end_main_cursor(&sk, &pk);
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=3 prevote").expect("the reserve signs");
            assert!(verify(b"h=3 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (29, Some(29)));
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 2, leaves: 23 });
            let (_, leaf) = sk.sign_reserve(ReserveCharge::Standing, b"h=3 precommit").expect("the reserve signs");
            assert_eq!(leaf, 30);
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 2, leaves: 23 }, "a signature raises nothing");
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used()), (31, 8));

            // A handle built again from the files: the leaves the process before it took are
            // behind the cursor it reads.
            let later = HkPriv::from_seed_unattached(master);
            assert_eq!(later.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            for leaf in [29u64, 30] {
                assert_eq!(later.own_evidence(&pk, leaf), Evidence::Reserve { leaf, cursor: leaf + 9 });
            }
            assert_eq!((later.reserve_floor(), later.settle_reserve_evidence()), (0, Some(31)));
            assert_eq!(later.reserve_raises(), ReserveRaises::default());
            assert_eq!(reserve_record(&reserve).cursor(), 31, "a new start costs the reserve no leaf");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A floor at the end of the tree is in the state file before the seat signs from its
    /// reserve. Evidence at the last leaf of the tree leaves the attached tree with no leaf
    /// to sign with, in memory only: the state file still holds the position of before. The
    /// seat is not reserve-only then, and the reserve gives nothing and writes nothing. The
    /// next request to the main cursor gets no signature and writes the record of a used-up
    /// tree; from then on the seat is reserve-only and its reserve signs, and a handle that
    /// is built again from the files finds the tree used up.
    /// Caught mutant: take a floor at the end for a used-up tree (the seat is reserve-only
    /// while the state file says 1,024, and a reserve leaf signs before the file is written).
    #[test]
    fn a_floor_at_the_end_of_the_tree_is_written_through_the_main_cursor_before_the_seat_signs_from_its_reserve() {
        on_big_stack(|| {
            let dir = scratch("end_floor");
            let master = [78u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let born = std::fs::read(&reserve).unwrap();
            let end = hashsig::CONSENSUS_CAPACITY;

            // Evidence at the last leaf: the floor stands at the end, and the file does not.
            let seen = sk.own_evidence(&pk, end - 1);
            assert_eq!(seen, Evidence::Main { leaf: end - 1, stood_at: Some(1_024), floor: end, raised: true });
            assert_eq!((sk.remaining(), sk.used(), sk.position(), header_of(&main)), (0, 1_024, Some(end), 1_024));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns), "the end is not the written position yet");
            assert!(!sk.reserve_view().reserve_only && sk.note_reserve_only().is_none());
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::MainSigns))
            );
            assert_eq!(std::fs::read(&reserve).unwrap(), born, "no reserve leaf before the main state file is written");

            // The next request to the main cursor writes the record of a used-up tree.
            assert_eq!(sk.sign_or_cause(b"h=1 prevote"), Err(NoSignature::UsedUp));
            assert_eq!((sk.used(), header_of(&main)), (end, end));
            assert_eq!(sk.reserve_only(), Ok(()));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (0, Some(0)));

            // A later process finds the tree used up, and signs no main leaf again.
            let later = HkPriv::from_seed_unattached(master);
            assert_eq!(later.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            assert_eq!(later.sign_or_cause(b"h=2 prevote"), Err(NoSignature::UsedUp));
            assert_eq!(later.reserve_only(), Ok(()));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A main state file that itself stands inside the reserve's range, beside a reserve
    /// file that guards the main position: the leaves below its position count as used, so
    /// the cursor of the reserve is raised to that position before anything signs. With the
    /// main state file at position 3: beside a damaged reserve file the value is kept by
    /// the handle; beside a live one it is in the reserve file when the attach returns, the
    /// main state file is not written by the attach, and the first reserve signature uses
    /// leaf 3. The raise is counted and charges nothing. A tree whose main state file stands
    /// behind the reserve raises nothing.
    /// Caught mutant: leave the reserve's cursor where its file says (the first reserve
    /// signature uses leaf 0); raise for a main position at the end of the reserve too (a
    /// newborn tree's reserve is asked for 1,024).
    #[test]
    fn a_main_state_file_inside_the_reserves_range_raises_the_reserves_cursor_to_its_position_before_anything_signs() {
        on_big_stack(|| {
            let dir = scratch("reserve_main_inside");
            let master = [80u8; 32];
            let main = dir.join(main_name(0));
            let reserve = dir.join(hashsig::reserve_file_name(0));
            // The main state file as a signer that knows no reserve leaves it after three
            // signatures: position 3.
            let writer = HkPriv::from_seed(master).into_persistent(main.clone());
            let pk = writer.public();
            for n in 0..3u8 {
                writer.sign(&[n]).expect("the writer signs");
            }
            drop(writer);
            assert_eq!(header_of(&main), 3);
            assert_eq!(main_file_position(&main), Some(3));
            let at_three = std::fs::read(&main).unwrap();
            let sk = HkPriv::from_seed_unattached(master);

            // Beside a reserve file that cannot be judged: the value is kept.
            std::fs::write(&reserve, b"abc").unwrap();
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert_eq!((sk.reserve_view().state, sk.reserve_floor()), (ReserveState::Unusable, 3));
            assert_eq!(sk.reserve_raises(), ReserveRaises::default(), "nothing was written");

            // Beside a live reserve file at cursor 0: the raise is in the file at once.
            std::fs::remove_file(&reserve).unwrap();
            let live = hashsig::ReserveRecord::born_live(0, &pk.0);
            assert!(hashsig::create_reserve(&reserve, &live).expect("the reserve file is born"));
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert_eq!(std::fs::read(&main).unwrap(), at_three, "the attach does not write the main state file");
            assert_eq!((sk.floor(), sk.reserve_floor()), (0, 3));
            let record = reserve_record(&reserve);
            assert_eq!(
                (record.cursor(), record.budget_used(), record.marked_spent(), record.repeat_spent()),
                (3, 0, 0, 0),
                "the raise is in the reserve file before anything signs, and charges nothing"
            );
            assert_eq!(sk.reserve_view().cursor, 3);
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 3 });

            // The reserve signs from that position, never with a leaf below it.
            end_main_cursor(&sk, &pk);
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (3, Some(3)));

            // A main state file behind the reserve: nothing is asked of the reserve.
            let behind = scratch("reserve_main_behind");
            let other = [81u8; 32];
            let (main_b, reserve_b, pk_b) = newborn(&behind, other, 0, |born| born);
            assert_eq!(main_file_position(&main_b), Some(1_024));
            let sk_b = HkPriv::from_seed_unattached(other);
            assert_eq!(sk_b.attach_tree(other, 0, main_b.clone(), &pk_b), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert_eq!((sk_b.reserve_floor(), reserve_record(&reserve_b).cursor()), (0, 0));
            assert_eq!(sk_b.reserve_raises(), ReserveRaises::default());
            assert_eq!(main_file_position(&behind.join("no_such_file.bin")), None);
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&behind);
        });
    }

    /// While the reserve file cannot be written with a cursor that evidence asked for, the
    /// write is tried again at most once in ten seconds, however often the call is made:
    /// the first call tries and fails; calls within ten seconds of a failure try nothing,
    /// also when the write would go through by then; the call at ten seconds tries again.
    /// A raise that is written ends the wait. Every instant is handed in. The line of a
    /// failed write is given for the first failure and for every hundredth after it.
    /// Caught mutant: try the write at every call (the count of failed writes rises within
    /// the ten seconds, and the file is written before they have passed); wait longer than
    /// ten seconds (the call at ten seconds tries nothing).
    #[test]
    fn a_reserve_file_that_cannot_be_written_with_a_raised_cursor_is_tried_again_at_most_once_in_ten_seconds() {
        on_big_stack(|| {
            let dir = scratch("reserve_retry");
            let master = [82u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            assert_eq!(sk.own_evidence(&pk, 5), Evidence::Reserve { leaf: 5, cursor: 14 });
            assert_eq!(RESERVE_WRITE_RETRY, Duration::from_secs(10));
            let failed_writes = |sk: &HkPriv| {
                let slot = sk.slot.lock().unwrap();
                (slot.reserve_side.write_failures, slot.reserve_side.write_failed)
            };
            let t0 = Instant::now();

            // The folder of the reserve file is gone: the write is tried once and fails.
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(sk.settle_reserve_evidence_at(t0), None);
            assert_eq!(failed_writes(&sk), (1, Some(t0)));
            for ms in [0u64, 1, 5_000, 9_999] {
                assert_eq!(sk.settle_reserve_evidence_at(t0 + Duration::from_millis(ms)), None, "{ms} ms later");
            }
            assert_eq!(failed_writes(&sk), (1, Some(t0)), "no write was tried within ten seconds");
            let t1 = t0 + RESERVE_WRITE_RETRY;
            assert_eq!(sk.settle_reserve_evidence_at(t1), None);
            assert_eq!(failed_writes(&sk), (2, Some(t1)), "the call at ten seconds tried again");

            // The folder is back: within the wait nothing is tried, then the raise is written.
            std::fs::create_dir_all(&dir).unwrap();
            assert_eq!(sk.settle_reserve_evidence_at(t1 + Duration::from_millis(9_999)), None);
            assert!(std::fs::symlink_metadata(&reserve).is_err(), "no write was tried");
            let t2 = t1 + RESERVE_WRITE_RETRY;
            assert_eq!(sk.settle_reserve_evidence_at(t2), Some(14));
            assert_eq!(reserve_record(&reserve).cursor(), 14);
            assert_eq!(failed_writes(&sk), (2, None), "a raise that was written ends the wait");
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 14 });
            assert_eq!(sk.settle_reserve_evidence_at(t2), Some(14), "nothing new is asked: answered at once");

            let logged: Vec<u64> = (0..=250u64).filter(|earlier| logs_reserve_write_failure(*earlier)).collect();
            assert_eq!(logged, vec![0, 100, 200]);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Put a signer of the reserve into `sk`'s slot whose key state does not open (it is one
    /// byte short), over the record and the file of the signer that stands there.
    fn give_the_reserve_a_key_state_that_does_not_open(sk: &HkPriv, seed: [u8; 32], pk: &HkPub) {
        let (mut tree, _) = hashsig::generate_consensus(&seed);
        let mut state = tree.state_bytes().to_vec();
        state.pop();
        tree.load_state(state);
        let key = tree.reserve_key(&pk.0).expect("a tree as its key generation left it");
        let mut slot = sk.slot.lock().unwrap();
        let standing = slot.reserve_side.signer.take().expect("a live reserve");
        let short =
            key.signer(standing.path().to_path_buf(), standing.record().clone()).expect("a live record of this tree");
        slot.reserve_side.signer = Some(Box::new(short));
    }

    /// The failures in a row of the reserve signer in `sk`'s slot, and whether it takes no
    /// further leaf.
    fn reserve_key_row(sk: &HkPriv) -> (u32, bool) {
        let slot = sk.slot.lock().unwrap();
        let signer = slot.reserve_side.signer.as_ref().expect("a live reserve");
        (signer.key_failures(), signer.is_key_held())
    }

    /// A reserve whose key state failed three times in a row takes no further leaf, and the
    /// handle ends that row when the main cursor of the same tree makes a signature. With
    /// the row complete and the main cursor still able to sign, one main signature ends it.
    /// Through the handle, on a reserve-only seat: three requests end with the key state
    /// not opened and nothing written, the handle takes the signer's one line when the row
    /// is complete, and the fourth request is refused before any leaf is tried. A request
    /// the main cursor cannot sign ends no row. A new attach of the tree builds the
    /// reserve's signer anew, and it signs with the leaf the refused requests left unused.
    /// Caught mutant: leave the row standing at a main signature (the reserve still takes
    /// no leaf after it); leave the signer's line untaken.
    #[test]
    fn a_reserve_whose_key_state_failed_three_times_takes_no_leaf_until_the_main_cursor_of_its_tree_signs() {
        on_big_stack(|| {
            let dir = scratch("reserve_key_row");
            let master = [83u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born);
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            give_the_reserve_a_key_state_that_does_not_open(&sk, master, &pk);
            let born = std::fs::read(&reserve).unwrap();
            assert_eq!((hashsig::RESERVE_KEY_FAILURES, reserve_key_row(&sk)), (3, (0, false)));

            // Three failures in a row, asked of the reserve's signer itself while the main
            // cursor has leaves.
            {
                let mut slot = sk.slot.lock().unwrap();
                let signer = slot.reserve_side.signer.as_mut().expect("a live reserve");
                for failure in 1..=3u32 {
                    assert_eq!(
                        signer.sign(ReserveCharge::Standing, b"h=1 prevote"),
                        Err(ReserveSignRefusal::Record(ReserveRefusal::KeyNotOpened { leaf: 0 })),
                        "failure {failure}"
                    );
                }
                assert!(signer.take_key_report().is_some());
            }
            assert_eq!(reserve_key_row(&sk), (3, true));

            // The main cursor of the same tree makes a signature: the row ends.
            let sig = sk.sign(b"h=1 prevote").expect("the main cursor signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(1_024));
            assert_eq!(reserve_key_row(&sk), (0, false), "a main signature ends the row");

            // Through the handle, on a reserve-only seat.
            end_main_cursor(&sk, &pk);
            assert_eq!(reserve_key_row(&sk), (0, false));
            for failure in 1..=3u32 {
                assert_eq!(
                    sk.sign_reserve(ReserveCharge::Marked, b"h=2 prevote"),
                    Err(NoReserveLeaf::Record(ReserveRefusal::KeyNotOpened { leaf: 0 })),
                    "failure {failure}"
                );
            }
            assert_eq!(reserve_key_row(&sk), (3, true));
            {
                let mut slot = sk.slot.lock().unwrap();
                let signer = slot.reserve_side.signer.as_mut().expect("a live reserve");
                assert!(signer.take_key_report().is_none(), "the handle took the one line when the row was complete");
            }
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=2 prevote"),
                Err(NoReserveLeaf::Record(ReserveRefusal::KeyHeld { failures: 3 }))
            );
            assert_eq!(std::fs::read(&reserve).unwrap(), born, "no reserve leaf was spent");

            // A request the main cursor cannot sign ends no row.
            assert!(sk.sign(b"h=2 precommit").is_none());
            assert_eq!(reserve_key_row(&sk), (3, true));

            // A new attach of the tree builds the reserve's signer anew.
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::UsedUp));
            assert_eq!(reserve_key_row(&sk), (0, false));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=2 prevote").expect("the reserve signs");
            assert!(verify(b"h=2 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (0, Some(0)), "the leaf of the refused requests, used once");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// What the record of a reserve refuses reaches the caller of the handle with its
    /// numbers. With 24 reserve leaves left the release is refused with the leaves that are
    /// left: nothing is written, the release is not made, and it stays to be made. A charge
    /// to the budget is refused with the leaves left and the leaves kept while the budget
    /// is not spent and the leaves that are left are the kept ones; a marked value still
    /// signs, and the kept leaves are one fewer after it.
    #[test]
    fn a_release_with_too_few_leaves_left_and_a_charge_that_meets_the_kept_leaves_are_refused_with_their_numbers() {
        on_big_stack(|| {
            let dir = scratch("reserve_numbers");
            let master = [85u8; 32];
            let (main, reserve, pk) = newborn(&dir, master, 0, |born| born.raised_to(1_000).expect("a raise"));
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.attach_tree(master, 0, main.clone(), &pk), Ok(AttachOutcome::Resumed { position: 1_024 }));
            let bytes = std::fs::read(&reserve).unwrap();
            let view = sk.reserve_view();
            assert_eq!((view.left, view.budget_used, view.budget_left, view.released), (24, 0, 0, false));
            assert_eq!(sk.reserve_kept(), 256);

            // The release: refused with the leaves left, and not made.
            let refused = NoReserveLeaf::Record(ReserveRefusal::TooFewLeft { left: 24 });
            assert_eq!(sk.release_reserve(), Err(refused.clone()));
            let text = refused.to_string();
            assert!(text.contains("24 leaves left") && text.contains("stays to be made"), "{text}");
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes, "the refusal writes nothing");
            assert!(!sk.reserve_view().released && !reserve_record(&reserve).is_released());

            // A charge to the budget: refused with the leaves left and the leaves kept.
            end_main_cursor(&sk, &pk);
            for charge in [ReserveCharge::Standing, ReserveCharge::Repeat { lock: false }] {
                assert_eq!(
                    sk.sign_reserve(charge, b"h=1 prevote"),
                    Err(NoReserveLeaf::Record(ReserveRefusal::KeptLeaves { left: 24, kept: 256 })),
                    "{charge:?}"
                );
            }
            assert_eq!(std::fs::read(&reserve).unwrap(), bytes);
            let (_, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 marked prevote").expect("a marked value");
            assert_eq!((leaf, sk.reserve_kept(), sk.reserve_view().left), (1_000, 255, 23));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Standing, b"h=1 prevote"),
                Err(NoReserveLeaf::Record(ReserveRefusal::KeptLeaves { left: 23, kept: 255 }))
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The bytes of the state file a tree of `seed` leaves after three signatures of a signer
    /// that knows no reserve (the record at leaf 3, a position inside the range of a
    /// reserve), written through a handle of its own at `at`, and the tree's key.
    fn record_at_leaf_three(seed: [u8; 32], at: &std::path::Path) -> (Vec<u8>, HkPub) {
        let writer = HkPriv::from_seed(seed).into_persistent(at.to_path_buf());
        for n in 0..3u8 {
            writer.sign(&[n]).expect("the writer signs");
        }
        assert_eq!(header_of(at), 3);
        (std::fs::read(at).unwrap(), writer.public())
    }

    /// An attach under a floor at the end of the tree that cannot write the record of a
    /// used-up tree holds the key for that WRITE. With the main state file at position 3
    /// beside a live reserve file at cursor 0, and a folder at the temp name of the main
    /// state file: the attach answers that the record could not be written and the main
    /// state file is as it was; the cursor of the reserve is raised to 3 in the reserve file
    /// all the same; the seat is not reserve-only, the reserve gives nothing and the main
    /// cursor gives nothing. A retry while the write still fails changes none of that. Once
    /// the write goes through the retry attaches the tree used up, the state file holds the
    /// end of the tree, the seat is reserve-only and its reserve signs with leaf 3.
    /// Caught mutant: count every held state file as a main cursor that cannot sign (the
    /// seat is reserve-only while the state file still says 3); raise the reserve only for
    /// an attach that resumed or found the tree used up (the reserve's cursor stays at 0).
    #[test]
    fn a_key_held_for_the_write_of_the_used_up_record_signs_nothing_and_its_reserve_stands_over_the_main_file() {
        on_big_stack(|| {
            let dir = scratch("end_unwritten");
            let master = [87u8; 32];
            let main = dir.join(main_name(0));
            let reserve = dir.join(hashsig::reserve_file_name(0));
            let (at_three, pk) = record_at_leaf_three(master, &main);
            let live = hashsig::ReserveRecord::born_live(0, &pk.0);
            assert!(hashsig::create_reserve(&reserve, &live).expect("the reserve file is born"));
            let end = hashsig::CONSENSUS_CAPACITY;

            // A floor at the end of the tree, and a main state file that cannot be written: a
            // folder stands at its temp name.
            let tmp = main.with_extension("tmp");
            std::fs::create_dir_all(tmp.join("kept")).unwrap();
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.raise_floor(end), end);
            match sk.attach_tree(master, 0, main.clone(), &pk).expect("the key is the registered one") {
                AttachOutcome::NotReadable(why) => assert!(why.contains("could not be written"), "{why}"),
                other => panic!("a floor at the end whose record cannot be written: {other:?}"),
            }
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }));
            assert!(sk.held_for_end_write(), "the key is held for a write, not for a read");
            assert!(!sk.tree_attached());
            assert_eq!(std::fs::read(&main).unwrap(), at_three, "the main state file is as it was");

            // The cursor of the reserve stands over the main file's position, in its file.
            assert_eq!(sk.reserve_floor(), 3);
            let record = reserve_record(&reserve);
            assert_eq!((record.cursor(), record.budget_used(), record.marked_spent()), (3, 0, 0));
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 3 });

            // The seat is not sent to its reserve, and it signs nothing.
            let view = sk.reserve_view();
            assert_eq!((view.state, view.sealed, view.reserve_only), (ReserveState::Live, true, false));
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));
            assert!(sk.note_reserve_only().is_none());
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::MainSigns))
            );
            assert!(matches!(sk.sign_or_cause(b"h=1 prevote"), Err(NoSignature::NotReadable { .. })));
            assert_eq!(reserve_record(&reserve).cursor(), 3, "no reserve leaf was taken");

            // The same attach again while the write still fails: nothing changes.
            assert!(matches!(sk.retry_attach(), Some(AttachOutcome::NotReadable(_))));
            assert!(sk.held_for_end_write());
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 3 });
            assert_eq!(std::fs::read(&main).unwrap(), at_three);

            // The write goes through: the tree is attached used up, and the reserve signs.
            std::fs::remove_dir_all(&tmp).unwrap();
            assert_eq!(sk.retry_attach(), Some(AttachOutcome::UsedUp));
            assert_eq!(header_of(&main), end, "the state file holds the end of the tree");
            assert_eq!(sk.hold(), Hold::None);
            assert!(!sk.held_for_end_write());
            assert_eq!(sk.reserve_only(), Ok(()));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (3, Some(3)), "never a leaf below the main file's position");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The two causes of a held state file are told apart at every retry. A folder at the
    /// main state path cannot be read: the key is held for a read, and with a live reserve
    /// file and a floor at the end of the tree the seat is reserve-only. The path then holds
    /// the tree's state at position 3 and cannot be written: the retry answers that the
    /// record of a used-up tree could not be written, the key is held for that write, the
    /// seat is no longer reserve-only and its reserve gives nothing, and the cursor of the
    /// reserve is raised to 3 in the reserve file. Once the write goes through the retry
    /// attaches the tree used up and the reserve signs with leaf 3.
    /// Caught mutant: keep the cause of the first hold through a retry (the seat stays
    /// reserve-only over a state file that says 3); leave the raise out of a retry that is
    /// still held (the reserve's cursor stays at 0).
    #[test]
    fn a_retry_says_anew_whether_the_key_is_held_for_a_read_or_for_the_write_of_the_used_up_record() {
        on_big_stack(|| {
            let dir = scratch("end_unwritten_retry");
            let master = [88u8; 32];
            let main = dir.join(main_name(0));
            let reserve = dir.join(hashsig::reserve_file_name(0));
            let (at_three, pk) = record_at_leaf_three(master, &dir.join("source.bin"));
            let live = hashsig::ReserveRecord::born_live(0, &pk.0);
            assert!(hashsig::create_reserve(&reserve, &live).expect("the reserve file is born"));
            let end = hashsig::CONSENSUS_CAPACITY;

            // A folder at the main state path: the entry cannot be read.
            std::fs::create_dir_all(&main).unwrap();
            let sk = HkPriv::from_seed_unattached(master);
            assert_eq!(sk.raise_floor(end), end);
            let outcome = sk.attach_tree(master, 0, main.clone(), &pk).expect("the key is the registered one");
            assert!(matches!(outcome, AttachOutcome::NotReadable(_)), "{outcome:?}");
            assert!(matches!(sk.hold(), Hold::NotReadable { .. }));
            assert!(!sk.held_for_end_write(), "the key is held for a read");
            assert_eq!(sk.reserve_only(), Ok(()), "a state file that cannot be read leaves the seat to its reserve");
            assert_eq!((sk.reserve_floor(), reserve_record(&reserve).cursor()), (0, 0));

            // The state file is there at position 3 and cannot be written.
            std::fs::remove_dir(&main).unwrap();
            std::fs::write(&main, &at_three).unwrap();
            let tmp = main.with_extension("tmp");
            std::fs::create_dir_all(tmp.join("kept")).unwrap();
            match sk.retry_attach() {
                Some(AttachOutcome::NotReadable(why)) => assert!(why.contains("could not be written"), "{why}"),
                other => panic!("a retry under a floor at the end whose record cannot be written: {other:?}"),
            }
            assert!(sk.held_for_end_write(), "the key is held for a write now");
            assert_eq!(sk.reserve_only(), Err(NotReserveOnly::MainSigns));
            assert_eq!(
                sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote"),
                Err(NoReserveLeaf::NotReserveOnly(NotReserveOnly::MainSigns))
            );
            assert_eq!((sk.reserve_floor(), reserve_record(&reserve).cursor()), (3, 3));
            assert_eq!(sk.reserve_raises(), ReserveRaises { raises: 1, leaves: 3 });
            assert_eq!(std::fs::read(&main).unwrap(), at_three, "the main state file is as it was");

            // The write goes through: the tree is attached used up, and the reserve signs.
            std::fs::remove_dir_all(&tmp).unwrap();
            assert_eq!(sk.retry_attach(), Some(AttachOutcome::UsedUp));
            assert_eq!(header_of(&main), end);
            assert!(!sk.held_for_end_write());
            assert_eq!(sk.reserve_only(), Ok(()));
            let (sig, leaf) = sk.sign_reserve(ReserveCharge::Marked, b"h=1 prevote").expect("the reserve signs");
            assert!(verify(b"h=1 prevote", &sig, &pk));
            assert_eq!((leaf, hashsig::leaf_index(&sig.0)), (3, Some(3)));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
