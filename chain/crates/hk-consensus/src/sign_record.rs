//! The sign record (v0.19.14): what this seat has signed at the newest height it signed for,
//! kept on disk, and the rule that decides from it whether a vote or a proposal is signed.
//!
//! A seat signs at most one proposal, one prevote and one precommit in a round, and it moves
//! through the rounds of a height, and through the heights, in one direction only. The record
//! holds the seat to that, whatever the running process remembers:
//!
//! - **Heights.** Nothing is signed for a height below the record's. The record's height is
//!   the newest height this seat signed for, or one above the last height it decided. When a
//!   height is decided the record moves one above it (`SignRecord::close_height`), so a seat
//!   that has decided a height signs nothing more for it.
//! - **Places.** At the record's height every signature has a place: its round and its step
//!   (proposal, prevote, precommit, in that order). A place that is taken is signed again only
//!   for the same message. A new place is given only above every place taken so far.
//! - **Locks.** A precommit for a value is a lock. When the record was read from its file and
//!   holds such precommits, no new place is given at that height until this process has
//!   signed each of them again, which it does when it rebuilds the height from its own log.
//!   A process that does not rebuild them signs nothing new at that height and goes on at
//!   the next one.
//! - **Silence.** The node can silence the record (`SignRecord::silence`): nothing at all is
//!   signed until it lifts the silence. hk-node does so while a decided block could not be
//!   written to its block log. The record remembers, in memory, whether a request was
//!   refused meanwhile, and `SignRecord::lift_silence` says so. Every silence has a number, in
//!   memory only: the first silence of a process is 1, and each silence set on a record that
//!   is not silenced takes the next number. Whoever silenced the record can lift that silence
//!   alone (`SignRecord::lift_silence_of`): when another silence stands by then, it stays. The
//!   record also counts, in memory, the requests it allowed since a silence was last lifted
//!   (`SignRecord::allowed_since_lift`).
//!
//! A new place is written to the file durably (`hk_crypto::fsutil::write_atomic`) before the
//! signature for it is made, so no vote or proposal signature leaves this node before its
//! place is in the file. A request the record does not allow is answered with an error:
//! nothing is signed, no one-time leaf is spent, the engine publishes nothing for that
//! request, and the node keeps following the chain. (While other seats need this seat's vote
//! to end a round, that round waits for it.)
//!
//! The file is `<HOME>/sign_record.bin`. It names the seat and the network it belongs to. A
//! file that is damaged, or that names another seat or network, stops the start: a node does
//! not sign on a record it cannot read. The record protects only while its file is kept: the
//! file is not removed, not copied to another home and not put back from an older copy. A
//! seat that moves to another machine takes the file with it.
//!
//! Beside the rule there are four read-only views. None of them takes a place, rebuilds a
//! lock, counts as a request, logs or writes:
//! - `SignRecord::look`: what the record holds at one place (the message's name, whether the
//!   place is a lock, whether it lies in the newest round the record holds a place in).
//! - `SignRecord::place_view`: where a place stands against the record, for a request that
//!   is about to be judged: below the record's height, held (with what `look` answers and
//!   whether the place was read from the file and not signed again yet), free below a place
//!   that is taken, or free.
//! - `SignRecord::knows`: whether a message that carries this seat's signature is the one
//!   the record holds at its place, another one, or one where the record holds none.
//! - `SignRecord::starts_new_at`: whether a height is the one at which this record starts
//!   as a new record, that is, a record this process began without a file. A new record
//!   knows nothing of what the seat signed before it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hk_crypto::hash::shake256_32;

/// The first bytes of the file: the format and its version.
const MAGIC: &[u8; 8] = b"HKSIGNR1";
/// Domain of the check value that ends the file.
const DOM_CHECK: &str = "hk/v1/sign-record-check";
/// Domain of the name of a signed message inside the record (`item_digest`).
const DOM_ITEM: &str = "hk/v1/sign-record-item";
/// Domain of the name of the seat and network a record belongs to (`seat_id`).
const DOM_SEAT: &str = "hk/v1/sign-record-seat";

/// magic, seat, height, count.
const HEADER_LEN: usize = 8 + 32 + 8 + 4;
/// round, step, lock, digest.
const PLACE_LEN: usize = 4 + 1 + 1 + 32;
/// The check value.
const CHECK_LEN: usize = 32;

/// How many places of one height the record keeps. A round takes at most three, so this
/// covers the newest three hundred and forty-odd rounds of a height; past the bound the
/// lowest place that is not a lock makes room. A lock is the last to make room: when every
/// kept place is a lock, the lowest lock makes room. (A place that is no longer kept lies
/// below the last kept one, so it is never given again.)
pub const MAX_PLACES: usize = 1024;

/// The step of a round a signature belongs to, in the order a seat takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Proposal = 0,
    Prevote = 1,
    Precommit = 2,
}

impl Step {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Step::Proposal),
            1 => Some(Step::Prevote),
            2 => Some(Step::Precommit),
            _ => None,
        }
    }
}

/// Why the record does not allow a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The request is for a height below the record's.
    BelowHeight { record_height: u64 },
    /// The place is taken by another message.
    PlaceTaken,
    /// The place is free but lies below a place that is taken.
    BelowLastPlace,
    /// The record holds a lock from an earlier run of this node that this process has not
    /// signed again.
    LockNotRebuilt,
    /// The record could not be written, so the signature is not made.
    NotWritten,
    /// The node has silenced the record (`SignRecord::silence`).
    Silenced,
}

/// How many reasons a refusal can have (`Refusal::reason`).
const REASONS: usize = 6;

impl Refusal {
    /// The reason alone, without the numbers a refusal carries: one index below `REASONS`
    /// for each kind of refusal.
    fn reason(self) -> usize {
        match self {
            Refusal::BelowHeight { .. } => 0,
            Refusal::PlaceTaken => 1,
            Refusal::BelowLastPlace => 2,
            Refusal::LockNotRebuilt => 3,
            Refusal::NotWritten => 4,
            Refusal::Silenced => 5,
        }
    }
}

/// How many requests the record has refused since this process began it, one count for each
/// reason of a refusal (`SignRecord::refused_asks`). The counts are kept in memory only: they
/// are no part of the record's file, and a process begins with every count at 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefusedAsks {
    /// `Refusal::BelowHeight`.
    pub below_height: u64,
    /// `Refusal::PlaceTaken`.
    pub place_taken: u64,
    /// `Refusal::BelowLastPlace`.
    pub below_last_place: u64,
    /// `Refusal::LockNotRebuilt`.
    pub lock_not_rebuilt: u64,
    /// `Refusal::NotWritten`.
    pub not_written: u64,
    /// `Refusal::Silenced`.
    pub silenced: u64,
}

impl RefusedAsks {
    /// The refused requests of every reason together.
    pub fn total(&self) -> u64 {
        [
            self.below_height,
            self.place_taken,
            self.below_last_place,
            self.lock_not_rebuilt,
            self.not_written,
            self.silenced,
        ]
        .iter()
        .fold(0u64, |sum, n| sum.saturating_add(*n))
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::BelowHeight { record_height } => write!(
                f,
                "the height is below {record_height}, the lowest height this seat still signs for"
            ),
            Refusal::PlaceTaken => write!(f, "this seat has signed another message in this round and step"),
            Refusal::BelowLastPlace => write!(f, "this seat has signed in a later round or step of this height"),
            Refusal::LockNotRebuilt => write!(
                f,
                "this seat precommitted a value at this height in an earlier run and this process has not \
                 rebuilt that vote; it signs nothing new at this height and signs again at the next one"
            ),
            Refusal::NotWritten => write!(f, "the sign record could not be written"),
            Refusal::Silenced => write!(
                f,
                "this seat is silenced while a decided block is not written to its block log; it signs \
                 again when a block is written"
            ),
        }
    }
}

/// What a request that is allowed was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// A new place: it is in the record (and in the file) now.
    New,
    /// The message the record already holds at this place.
    Again,
}

/// What `SignRecord::lift_silence` or `SignRecord::lift_silence_of` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifted {
    /// No silence was lifted and nothing changed: the record was not silenced, or
    /// (`SignRecord::lift_silence_of`) the silence that stands is not the one that was named.
    NotSilenced,
    /// The silence is lifted, and no request was refused while it lasted.
    NothingRefused,
    /// The silence is lifted, and while it lasted at least one request was refused: this
    /// process was asked for a signature and did not give it.
    Refused,
}

impl Lifted {
    /// Did this call lift a silence?
    pub fn was_silenced(self) -> bool {
        self != Lifted::NotSilenced
    }
}

/// What the record holds at a place (`SignRecord::look`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The name of the message this seat signed there (`item_digest`).
    pub digest: [u8; 32],
    /// The place is a lock: a precommit for a value.
    pub lock: bool,
    /// The place lies in the record's newest round: the highest round of its height in which
    /// the record holds a place.
    pub newest_round: bool,
}

/// Where a place stands against the record (`SignRecord::place_view`), for a request that
/// is about to be judged. Read-only: the view gives no place and takes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceView {
    /// The height is below the record's: nothing is signed there any more.
    BelowHeight,
    /// The record holds the place. `held` is what `SignRecord::look` answers for it;
    /// `carried` says that the place was read from the file and that this process has not
    /// signed it again yet (for a lock: it is not rebuilt yet).
    Held { held: Held, carried: bool },
    /// The place is free and lies below a place that is taken: it is never given.
    BelowLastPlace,
    /// The place is free and lies above every place taken, or the height is above the
    /// record's (the record would move there with the first place it gives).
    Free,
}

/// What the record knows of a message that carries this seat's signature
/// (`SignRecord::knows`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    /// The record holds this message at its place.
    Same,
    /// The record holds another message at that place.
    Other,
    /// The record holds no message at that place, and it would hold one had this seat signed
    /// there through this record: the height is above the record's, or it is the record's
    /// height and no place of it has made room.
    Nothing,
    /// The record cannot tell: the height is below the record's (what was signed there is no
    /// longer kept), or the record is at its bound and a place may have made room.
    CannotTell,
}

/// A record file that cannot be used.
#[derive(Debug)]
pub struct SignRecordError(String);

impl std::fmt::Display for SignRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignRecordError {}

/// The name of a seat on a network, as a record carries it: the network's genesis digest and
/// the seat's address.
pub fn seat_id(genesis_digest: &[u8; 32], address: &[u8]) -> [u8; 32] {
    shake256_32(DOM_SEAT, &[genesis_digest, address])
}

/// The name of a signed message inside the record. `kind` separates votes from proposals;
/// `parts` are the fields the message's sign-bytes are built from.
pub fn item_digest(kind: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    let kind = [kind];
    all.push(&kind);
    all.extend_from_slice(parts);
    shake256_32(DOM_ITEM, &all)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    round: u32,
    step: Step,
    /// A precommit for a value.
    lock: bool,
    digest: [u8; 32],
    /// Read from the file and not signed again by this process yet. Never written.
    carried: bool,
}

#[derive(Debug)]
struct Inner {
    /// `None`: kept in memory only (tests and tools that have no home, and a node run with
    /// `HK_NO_PERSIST`).
    path: Option<PathBuf>,
    seat: [u8; 32],
    /// The newest height this seat signed for, or one above a height it closed.
    height: u64,
    /// What it signed at `height`, ascending by (round, step).
    places: Vec<Place>,
    /// The locks among `places` that were read from the file and not signed again yet.
    carried_locks: usize,
    /// For each reason (`Refusal::reason`), the height of the last refusal that was logged
    /// for it, so a round that keeps asking gives one line per height and reason
    /// (`Inner::logs_refusal`). Never written.
    logged: [Option<u64>; REASONS],
    /// For each reason (`Refusal::reason`), how many requests `SignRecord::admit` has refused
    /// for it since this process began the record (`SignRecord::refused_asks`). Never
    /// written.
    refused: [u64; REASONS],
    /// Set by `SignRecord::silence`: nothing is signed while it is. Never written.
    silenced: bool,
    /// The number of the silence that stands or, while none stands, of the last one that
    /// stood; 0 before the first silence. Never written.
    silence_no: u64,
    /// A request was refused while `silenced` was set. `SignRecord::lift_silence` reports it
    /// and clears it. Never written.
    refused_while_silenced: bool,
    /// How many requests were allowed (`Allowed::New` or `Allowed::Again`) since a silence
    /// was last lifted, or since this process began the record when none was lifted yet
    /// (`SignRecord::allowed_since_lift`). Never written.
    allowed_since_lift: u64,
    /// This process began the record without a file: no file stood at its path, or it is
    /// kept in memory only (`SignRecord::starts_new_at`). Never written.
    begun_new: bool,
    /// The height of the first request this process was allowed; `None` before it. Never
    /// written.
    first_allowed: Option<u64>,
}

impl Inner {
    /// A record as a process begins it: these places at this height, not silenced, nothing
    /// logged and nothing counted yet.
    fn begin(path: Option<PathBuf>, seat: [u8; 32], height: u64, places: Vec<Place>, carried_locks: usize) -> Self {
        Inner {
            path,
            seat,
            height,
            places,
            carried_locks,
            logged: [None; REASONS],
            refused: [0; REASONS],
            silenced: false,
            silence_no: 0,
            refused_while_silenced: false,
            allowed_since_lift: 0,
            begun_new: false,
            first_allowed: None,
        }
    }

    /// Is a line to be logged for this refusal of a request at `height`? Yes when the last
    /// line for its reason was for another height, or when there was none; the height is
    /// then remembered for that reason. Each reason is remembered on its own: a refusal for
    /// one reason does not bring the line of another reason again.
    fn logs_refusal(&mut self, height: u64, refusal: Refusal) -> bool {
        let logged = &mut self.logged[refusal.reason()];
        if *logged == Some(height) {
            return false;
        }
        *logged = Some(height);
        true
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.places.len() * PLACE_LEN + CHECK_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.seat);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&(self.places.len() as u32).to_le_bytes());
        for p in &self.places {
            out.extend_from_slice(&p.round.to_le_bytes());
            out.push(p.step as u8);
            out.push(p.lock as u8);
            out.extend_from_slice(&p.digest);
        }
        let check = shake256_32(DOM_CHECK, &[&out]);
        out.extend_from_slice(&check);
        out
    }

    /// Write the record when it has a file. `Ok` also when it is kept in memory only.
    fn persist(&self) -> std::io::Result<()> {
        match &self.path {
            Some(path) => hk_crypto::fsutil::write_atomic(path, &self.encode()),
            None => Ok(()),
        }
    }
}

/// Read a record file's bytes for `seat`: the height and the places, each marked as carried.
fn decode(bytes: &[u8], seat: &[u8; 32]) -> Result<(u64, Vec<Place>), String> {
    if bytes.len() < HEADER_LEN + CHECK_LEN {
        return Err(format!("it is {} bytes, shorter than an empty record", bytes.len()));
    }
    let (body, check) = bytes.split_at(bytes.len() - CHECK_LEN);
    if &body[..8] != MAGIC {
        return Err("it does not start as a sign record of this format".into());
    }
    if shake256_32(DOM_CHECK, &[body]) != check {
        return Err("its check value does not match its content".into());
    }
    if &body[8..40] != seat {
        return Err("it belongs to another seat or another network".into());
    }
    let height = u64::from_le_bytes(body[40..48].try_into().expect("8 bytes"));
    let count = u32::from_le_bytes(body[48..52].try_into().expect("4 bytes")) as usize;
    if count > MAX_PLACES || body.len() != HEADER_LEN + count * PLACE_LEN {
        return Err(format!("it names {count} places and its length does not fit them"));
    }
    let mut places: Vec<Place> = Vec::with_capacity(count);
    for raw in body[HEADER_LEN..].chunks_exact(PLACE_LEN) {
        let round = u32::from_le_bytes(raw[..4].try_into().expect("4 bytes"));
        let step = Step::from_byte(raw[4]).ok_or_else(|| "it names a step that does not exist".to_string())?;
        let lock = match raw[5] {
            0 => false,
            1 if step == Step::Precommit => true,
            _ => return Err("it marks a lock where none can be".into()),
        };
        if let Some(last) = places.last() {
            if (round, step) <= (last.round, last.step) {
                return Err("its places are not in ascending order".into());
            }
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw[6..]);
        places.push(Place { round, step, lock, digest, carried: true });
    }
    Ok((height, places))
}

/// A shared handle to one seat's sign record (see the module docs). Clones share the record:
/// the engine's signing provider asks it before every signature, and the node closes a height
/// in it when that height is decided.
#[derive(Clone, Debug)]
pub struct SignRecord {
    inner: Arc<Mutex<Inner>>,
}

impl SignRecord {
    /// A record kept in memory only, empty: for a provider that has no home.
    pub fn in_memory() -> Self {
        let mut inner = Inner::begin(None, [0u8; 32], 0, Vec::new(), 0);
        inner.begun_new = true;
        Self { inner: Arc::new(Mutex::new(inner)) }
    }

    /// The record of `seat` (`seat_id`) kept in the file `path`. No file: an empty record,
    /// and the file appears with the first signature. A file that cannot be read, is damaged,
    /// or belongs to another seat or network is an error, and nothing is changed. So is an
    /// entry at `path` that is not a regular file (a directory, a pipe, a device), and it is
    /// told apart before anything is opened: the open ends at once with a text that names the
    /// path, and a pipe cannot make it wait.
    pub fn open(path: PathBuf, seat: [u8; 32]) -> Result<Self, SignRecordError> {
        // "No file" is a path that names nothing at all. A link that leads nowhere, or a file
        // that cannot be read, is a record this node cannot read.
        let unreadable = |e: std::io::Error| {
            SignRecordError(format!(
                "the sign record {} cannot be read: {e}. This node does not sign on a record it cannot \
                 read, so it does not start. Keep the file and make it readable for the node",
                path.display()
            ))
        };
        // No file at the path: this process begins a new record (`starts_new_at`).
        let mut begun_new = false;
        let (height, places) = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                begun_new = true;
                (0, Vec::new())
            }
            Err(e) => return Err(unreadable(e)),
            Ok(_) => {
                // What the path leads to (a link is followed) must be a regular file before a
                // byte of it is read: reading a pipe would wait for a writer.
                let entry = std::fs::metadata(&path).map_err(unreadable)?;
                if !entry.is_file() {
                    return Err(SignRecordError(format!(
                        "the sign record {} is not a regular file: a directory, a pipe or another kind of \
                         entry stands at its path. This node does not sign on a record it cannot read, so \
                         it does not start",
                        path.display()
                    )));
                }
                let bytes = std::fs::read(&path).map_err(unreadable)?;
                decode(&bytes, &seat).map_err(|why| {
                    SignRecordError(format!(
                        "the sign record {} cannot be used: {why}. This node does not sign on a record it \
                         cannot read, so it does not start. Keep the file as it is. Start this seat again \
                         only when the chain has moved past the height at which this node last ran, and \
                         then with the file moved out of the home: the node begins a new record",
                        path.display()
                    ))
                })?
            }
        };
        let carried_locks = places.iter().filter(|p| p.lock).count();
        let mut inner = Inner::begin(Some(path), seat, height, places, carried_locks);
        inner.begun_new = begun_new;
        Ok(Self { inner: Arc::new(Mutex::new(inner)) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The record's height and the number of places it holds there.
    pub fn stands_at(&self) -> (u64, usize) {
        let inner = self.lock();
        (inner.height, inner.places.len())
    }

    /// A read-only look at one place: what the record holds at (`height`, `round`, `step`).
    /// `Some` when `height` is the record's height and the place is held: the name of the
    /// message signed there, whether the place is a lock, and whether it lies in the record's
    /// newest round (`Held`). `None` for a place the record does not hold, and for any other
    /// height than the record's.
    ///
    /// The look changes nothing. It takes no place and gives none, it does not count as a
    /// request (`allowed_since_lift`), it leaves a lock that was read from the file as not
    /// rebuilt, it is not refused by a silence and is not remembered by one, it logs nothing
    /// and it writes nothing.
    pub fn look(&self, height: u64, round: u32, step: Step) -> Option<Held> {
        let inner = self.lock();
        if height != inner.height {
            return None;
        }
        let at = inner.places.binary_search_by(|p| (p.round, p.step).cmp(&(round, step))).ok()?;
        let place = &inner.places[at];
        let newest_round = inner.places.last().map_or(false, |last| last.round == place.round);
        Some(Held { digest: place.digest, lock: place.lock, newest_round })
    }

    /// A read-only view of one place for a request that is about to be judged: where
    /// (`height`, `round`, `step`) stands against the record (`PlaceView`). One look under
    /// one lock: the height against the record's, then, at the record's height, whether the
    /// place is held (with what `look` answers for it, and whether it was read from the file
    /// and not signed again by this process yet) or free, and whether a free place lies
    /// below a place that is taken.
    ///
    /// Like `look`, the view changes nothing: it takes no place and gives none, it does not
    /// count as a request, it leaves a lock that was read from the file as not rebuilt, it
    /// is not refused by a silence and is not remembered by one, it logs nothing and it
    /// writes nothing. It decides nothing either: only `admit` gives a place.
    pub fn place_view(&self, height: u64, round: u32, step: Step) -> PlaceView {
        let inner = self.lock();
        if height < inner.height {
            return PlaceView::BelowHeight;
        }
        if height > inner.height {
            return PlaceView::Free;
        }
        match inner.places.binary_search_by(|p| (p.round, p.step).cmp(&(round, step))) {
            Ok(at) => {
                let place = &inner.places[at];
                let newest_round = inner.places.last().map_or(false, |last| last.round == place.round);
                PlaceView::Held {
                    held: Held { digest: place.digest, lock: place.lock, newest_round },
                    carried: place.carried,
                }
            }
            Err(at) if at < inner.places.len() => PlaceView::BelowLastPlace,
            Err(_) => PlaceView::Free,
        }
    }

    /// What the record knows of the message named `digest` at (`height`, `round`, `step`),
    /// for a message that carries this seat's signature (`Known`): the record holds that
    /// message there; it holds another one there; it holds none there although it would hold
    /// one had this seat signed there through this record; or it cannot tell. Every signature
    /// this seat makes has its place in the record before it is made, so `Known::Other` and
    /// `Known::Nothing` say that the signature was not made through this record as it stands.
    /// Read-only, like `look`: nothing is taken, rebuilt, counted, logged or written.
    pub fn knows(&self, height: u64, round: u32, step: Step, digest: &[u8; 32]) -> Known {
        let inner = self.lock();
        if height < inner.height {
            return Known::CannotTell;
        }
        if height > inner.height {
            return Known::Nothing;
        }
        match inner.places.binary_search_by(|p| (p.round, p.step).cmp(&(round, step))) {
            Ok(at) if inner.places[at].digest == *digest => Known::Same,
            Ok(_) => Known::Other,
            // Below the bound no place of this height has made room, so an empty place was
            // never taken.
            Err(_) if inner.places.len() < MAX_PLACES => Known::Nothing,
            Err(_) => Known::CannotTell,
        }
    }

    /// Is `height` the height at which this record starts as a NEW record? A new record is
    /// one this process began without a file (no file stood at its path, or it is kept in
    /// memory only): it knows nothing of what the seat signed before it. It starts at the
    /// height of the first request it allowed, and that height stays the answer for the life
    /// of the process. While it has allowed none yet, the height it will start at is not
    /// below where it stands, so every height at or above that is answered `true`. A record
    /// that was read from its file is not new: `false` for every height. Read-only.
    pub fn starts_new_at(&self, height: u64) -> bool {
        let inner = self.lock();
        inner.begun_new
            && match inner.first_allowed {
                Some(first) => first == height,
                None => height >= inner.height,
            }
    }

    /// May this seat sign the message named `digest` at (`height`, `round`, `step`)? `lock`
    /// says the message is a precommit for a value. `Ok` means it may, and that the record
    /// (and its file) holds the place before this returns. `Err` means it may not; the record
    /// is unchanged. Every request that is allowed is counted (`allowed_since_lift`).
    pub fn admit(
        &self,
        height: u64,
        round: u32,
        step: Step,
        lock: bool,
        digest: [u8; 32],
    ) -> Result<Allowed, Refusal> {
        let mut inner = self.lock();
        let verdict = Self::admit_locked(&mut inner, height, round, step, lock, digest);
        match verdict {
            Ok(_) => {
                inner.allowed_since_lift = inner.allowed_since_lift.saturating_add(1);
                if inner.first_allowed.is_none() {
                    inner.first_allowed = Some(height);
                }
            }
            Err(refusal) => {
                // Every refused request is counted under its reason (`refused_asks`).
                let count = &mut inner.refused[refusal.reason()];
                *count = count.saturating_add(1);
                // One line per height and reason, each reason on its own.
                if inner.logs_refusal(height, refusal) {
                    tracing::warn!(
                        height,
                        round,
                        step = ?step,
                        "not signing: {refusal}. This request gets no signature and the node keeps following \
                         the chain; further refusals for this height and reason are not logged"
                    );
                }
            }
        }
        verdict
    }

    fn admit_locked(
        inner: &mut Inner,
        height: u64,
        round: u32,
        step: Step,
        lock: bool,
        digest: [u8; 32],
    ) -> Result<Allowed, Refusal> {
        if inner.silenced {
            inner.refused_while_silenced = true;
            return Err(Refusal::Silenced);
        }
        if height < inner.height {
            return Err(Refusal::BelowHeight { record_height: inner.height });
        }
        let place = Place { round, step, lock: lock && step == Step::Precommit, digest, carried: false };

        if height > inner.height {
            // The first signature of a later height: the record moves there.
            let before = (inner.height, std::mem::replace(&mut inner.places, vec![place]), inner.carried_locks);
            inner.height = height;
            inner.carried_locks = 0;
            if let Err(e) = inner.persist() {
                (inner.height, inner.places, inner.carried_locks) = before;
                tracing::error!(%e, "the sign record could not be written");
                return Err(Refusal::NotWritten);
            }
            return Ok(Allowed::New);
        }

        match inner.places.binary_search_by(|p| (p.round, p.step).cmp(&(round, step))) {
            Ok(i) => {
                if inner.places[i].digest != digest {
                    return Err(Refusal::PlaceTaken);
                }
                if inner.places[i].carried {
                    inner.places[i].carried = false;
                    if inner.places[i].lock {
                        inner.carried_locks -= 1;
                    }
                }
                Ok(Allowed::Again)
            }
            Err(i) => {
                // Free. It is given only above every place taken (a place the record dropped at
                // its bound lies below the last kept one, so it is refused here too), and only
                // when no lock of an earlier run is still waiting to be rebuilt.
                if i < inner.places.len() {
                    return Err(Refusal::BelowLastPlace);
                }
                if inner.carried_locks > 0 {
                    return Err(Refusal::LockNotRebuilt);
                }
                // At the bound the lowest place that is not a lock makes room. A lock is the
                // last to make room: when every kept place is a lock, the lowest lock does.
                let dropped = if inner.places.len() >= MAX_PLACES {
                    let at = inner.places.iter().position(|p| !p.lock).unwrap_or(0);
                    Some((at, inner.places.remove(at)))
                } else {
                    None
                };
                inner.places.push(place);
                if let Err(e) = inner.persist() {
                    inner.places.pop();
                    if let Some((at, d)) = dropped {
                        inner.places.insert(at, d);
                    }
                    tracing::error!(%e, "the sign record could not be written");
                    return Err(Refusal::NotWritten);
                }
                Ok(Allowed::New)
            }
        }
    }

    /// Silence the record: until the silence is lifted (`lift_silence`, `lift_silence_of`),
    /// nothing is signed, whatever is asked. Not written to the file: a process starts with
    /// the silence lifted. Answers whether the record was not silenced before
    /// (`silence_numbered` answers the number of the silence as well).
    pub fn silence(&self) -> bool {
        self.silence_numbered().0
    }

    /// Silence the record as `silence` does. Answers whether the record was not silenced
    /// before, and the number of the silence that now stands. A record that was not silenced
    /// gets a new silence with the next number (the first of a process is 1). A record that
    /// was silenced already keeps the silence it has, and its number is answered. The caller
    /// that set a silence lifts that one alone with `lift_silence_of`.
    pub fn silence_numbered(&self) -> (bool, u64) {
        let mut inner = self.lock();
        let first = !std::mem::replace(&mut inner.silenced, true);
        if first {
            inner.silence_no += 1;
        }
        (first, inner.silence_no)
    }

    /// Is the record silenced (`silence`)?
    pub fn is_silenced(&self) -> bool {
        self.lock().silenced
    }

    /// Does the silence with this number stand (`silence_numbered`)? False when the record is
    /// not silenced, and when the silence that stands has another number.
    pub fn is_silenced_as(&self, number: u64) -> bool {
        let inner = self.lock();
        inner.silenced && inner.silence_no == number
    }

    /// The number of the silence that stands (`silence_numbered`), or `None` while the record
    /// is not silenced. A read: nothing changes.
    pub fn standing_silence(&self) -> Option<u64> {
        let inner = self.lock();
        inner.silenced.then_some(inner.silence_no)
    }

    /// How many requests `admit` has refused since this process began the record, by the
    /// reason of the refusal (`RefusedAsks`). Every refused request is counted once, under
    /// the reason `admit` answered it with; a request that is allowed moves no count. The
    /// counts are in memory only: nothing of them is written to the record's file, a lift of
    /// a silence leaves them, and a later process starts them at 0.
    pub fn refused_asks(&self) -> RefusedAsks {
        let inner = self.lock();
        let of = |refusal: Refusal| inner.refused[refusal.reason()];
        RefusedAsks {
            below_height: of(Refusal::BelowHeight { record_height: 0 }),
            place_taken: of(Refusal::PlaceTaken),
            below_last_place: of(Refusal::BelowLastPlace),
            lock_not_rebuilt: of(Refusal::LockNotRebuilt),
            not_written: of(Refusal::NotWritten),
            silenced: of(Refusal::Silenced),
        }
    }

    /// Lift the silence, whichever stands. Answers whether the record was silenced and, when
    /// it was, whether a request was refused while the silence lasted (`Lifted`). What the
    /// record remembered of refused requests ends with this call: the next silence starts
    /// with nothing refused. The count of allowed requests starts again at a lift
    /// (`allowed_since_lift`).
    pub fn lift_silence(&self) -> Lifted {
        Self::lift_locked(&mut self.lock())
    }

    /// Lift the silence with this number (`silence_numbered`), and only that one. When it
    /// stands, this answers as `lift_silence` does. When the record is not silenced, or the
    /// silence that stands has another number, nothing changes and the answer is
    /// `Lifted::NotSilenced`: a silence set after the named one was lifted stays, with what
    /// it remembers of refused requests.
    pub fn lift_silence_of(&self, number: u64) -> Lifted {
        let mut inner = self.lock();
        if !(inner.silenced && inner.silence_no == number) {
            return Lifted::NotSilenced;
        }
        Self::lift_locked(&mut inner)
    }

    fn lift_locked(inner: &mut Inner) -> Lifted {
        let was_silenced = std::mem::replace(&mut inner.silenced, false);
        let refused = std::mem::replace(&mut inner.refused_while_silenced, false);
        if was_silenced {
            inner.allowed_since_lift = 0;
        }
        match (was_silenced, refused) {
            (false, _) => Lifted::NotSilenced,
            (true, false) => Lifted::NothingRefused,
            (true, true) => Lifted::Refused,
        }
    }

    /// How many requests the record has allowed (`Allowed::New` or `Allowed::Again`) since a
    /// silence was last lifted, or since this process began the record when none was lifted
    /// yet. A refused request is not counted. In memory only.
    pub fn allowed_since_lift(&self) -> u64 {
        self.lock().allowed_since_lift
    }

    /// `height` is decided: the record moves one above it, and this seat signs nothing more
    /// for `height`. When the seat signed for that height the move is written to the file
    /// before this returns, so it also holds for a later process. A height the seat signed
    /// nothing for is closed for this process only (a later process finds nothing of this
    /// seat there), and the file follows with the next signature. When the file cannot be
    /// written the record still moves in memory, and every later signature needs the file
    /// again.
    pub fn close_height(&self, height: u64) {
        let mut inner = self.lock();
        if inner.height > height {
            return;
        }
        let signed_there = inner.height == height && !inner.places.is_empty();
        inner.height = height + 1;
        inner.places.clear();
        inner.carried_locks = 0;
        if signed_there {
            if let Err(e) = inner.persist() {
                tracing::error!(%e, height, "the sign record could not be written when the height was decided");
            }
        }
    }

    /// Close `height` as `close_height` does, and write the record to its file before this
    /// returns, whether or not the seat signed at that height: a later process that opens
    /// the file reads a record that stands above `height` and signs nothing for it. This is
    /// for a height that has to stay closed across a new start although nothing of this
    /// seat is recorded there. A record that already stands above `height` is left where it
    /// stands and is written as it is. The answer is the result of the write (`Ok` for a
    /// record kept in memory only, which has no file). When the write fails the height is
    /// closed all the same for this process, and the caller is told that it is not closed
    /// for a later one.
    pub fn close_height_durably(&self, height: u64) -> std::io::Result<()> {
        let mut inner = self.lock();
        if inner.height <= height {
            inner.height = height + 1;
            inner.places.clear();
            inner.carried_locks = 0;
        }
        inner.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("hk_sign_record_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn d(n: u8) -> [u8; 32] {
        [n; 32]
    }

    const SEAT: [u8; 32] = [7u8; 32];

    /// The three rules on one record in memory: a place is signed again only for the same
    /// message; a new place lies above every place taken; nothing is signed below the
    /// record's height, and a later height starts the places again.
    /// Caught mutant: answer `Again` for a taken place without comparing the digest and the second
    /// assertion fails; drop the `BelowLastPlace` test and the fourth fails.
    #[test]
    fn a_place_is_signed_once_and_places_only_go_up() {
        let r = SignRecord::in_memory();
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(2)), Err(Refusal::PlaceTaken));
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(1)), Ok(Allowed::Again));
        // The proposal of round 0 comes before the prevote of round 0: no longer free.
        assert_eq!(r.admit(10, 0, Step::Proposal, false, d(3)), Err(Refusal::BelowLastPlace));
        assert_eq!(r.admit(10, 0, Step::Precommit, true, d(4)), Ok(Allowed::New));
        assert_eq!(r.admit(10, 2, Step::Prevote, false, d(5)), Ok(Allowed::New));
        // Round 1 was passed over: nothing new there.
        assert_eq!(r.admit(10, 1, Step::Precommit, false, d(6)), Err(Refusal::BelowLastPlace));
        assert_eq!(r.stands_at(), (10, 3));

        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(7)), Err(Refusal::BelowHeight { record_height: 10 }));
        assert_eq!(r.admit(11, 0, Step::Proposal, false, d(8)), Ok(Allowed::New));
        assert_eq!(r.stands_at(), (11, 1));
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 11 }));
    }

    /// A decided height is closed: the seat signs nothing more for it, not even what it
    /// signed there before, and signs at the next height. A height it signed nothing for is
    /// closed too, with every height below it; closing a height that is already behind
    /// changes nothing.
    /// Caught mutant: make `close_height` do nothing and the first refusal is `Again`.
    #[test]
    fn a_decided_height_is_closed() {
        let r = SignRecord::in_memory();
        assert_eq!(r.admit(5, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert_eq!(r.admit(5, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
        r.close_height(5);
        assert_eq!(r.stands_at(), (6, 0));
        assert_eq!(r.admit(5, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 6 }));
        assert_eq!(r.admit(5, 1, Step::Prevote, false, d(3)), Err(Refusal::BelowHeight { record_height: 6 }));
        assert_eq!(r.admit(6, 0, Step::Prevote, false, d(4)), Ok(Allowed::New));

        // A height this seat signed nothing for (it took it by sync): closed all the same.
        r.close_height(9);
        assert_eq!(r.stands_at(), (10, 0));
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(5)), Err(Refusal::BelowHeight { record_height: 10 }));
        assert_eq!(r.admit(6, 0, Step::Prevote, false, d(4)), Err(Refusal::BelowHeight { record_height: 10 }));
        // A height that is already behind: nothing changes.
        r.close_height(4);
        r.close_height(9);
        assert_eq!(r.stands_at(), (10, 0));
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(6)), Ok(Allowed::New));
    }

    /// The record is in the file before `admit` answers, and a second process reads it back:
    /// the same messages are allowed again, another message in a taken place is not, and a
    /// closed height the seat signed for stays closed (a height closed without a signature is
    /// closed for that process only).
    /// Caught mutant: skip `persist` in `admit` and the reopened record is empty.
    #[test]
    fn the_record_survives_the_process() {
        let dir = scratch("survives");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("no file: an empty record");
            assert_eq!(r.stands_at(), (0, 0));
            assert!(!path.exists(), "the file appears with the first signature");
            assert_eq!(r.admit(40, 0, Step::Proposal, false, d(1)), Ok(Allowed::New));
            assert!(path.exists(), "the place is in the file when admit returns");
            assert_eq!(r.admit(40, 0, Step::Prevote, false, d(2)), Ok(Allowed::New));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (40, 2));
            assert_eq!(r.admit(40, 0, Step::Prevote, false, d(9)), Err(Refusal::PlaceTaken));
            assert_eq!(r.admit(40, 0, Step::Prevote, false, d(2)), Ok(Allowed::Again));
            assert_eq!(r.admit(39, 3, Step::Prevote, false, d(3)), Err(Refusal::BelowHeight { record_height: 40 }));
            // No lock was carried, so the height goes on above the last place.
            assert_eq!(r.admit(40, 0, Step::Precommit, false, d(4)), Ok(Allowed::New));
            r.close_height(40);
            // Heights taken by sync, nothing signed: closed for this process, not written.
            r.close_height(45);
            assert_eq!(r.stands_at(), (46, 0));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (41, 0), "the file holds the last height this seat signed for, closed");
            assert_eq!(r.admit(40, 0, Step::Prevote, false, d(2)), Err(Refusal::BelowHeight { record_height: 41 }));
            // The next signature writes the record where it stands.
            r.close_height(50);
            assert_eq!(r.admit(51, 0, Step::Prevote, false, d(5)), Ok(Allowed::New));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (51, 1));
        }
        assert!(!path.with_extension("tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock read from the file holds the height: until this process has signed that same
    /// precommit again, no new place is given there. Rebuilding it frees the height; a process
    /// that never rebuilds it signs at the next height.
    /// Caught mutant: drop the `carried_locks` test in `admit` and the first new place is given.
    #[test]
    fn a_lock_from_an_earlier_run_must_be_rebuilt_first() {
        let dir = scratch("lock");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
            // The same process holds its lock in memory: it goes on.
            assert_eq!(r.admit(70, 1, Step::Prevote, false, d(3)), Ok(Allowed::New));
        }
        {
            // A process that remembers nothing of the height.
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 2, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
            // Signing the prevotes again is not rebuilding the lock.
            assert_eq!(r.admit(70, 0, Step::Prevote, false, d(1)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 1, Step::Prevote, false, d(3)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 2, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
            // Another precommit in the lock's place is refused and rebuilds nothing.
            assert_eq!(r.admit(70, 0, Step::Precommit, false, d(8)), Err(Refusal::PlaceTaken));
            assert_eq!(r.admit(70, 2, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
            // The next height is free.
            assert_eq!(r.admit(71, 0, Step::Prevote, false, d(5)), Ok(Allowed::New));
        }
        // The first file went on to height 71.
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.stands_at(), (71, 1));
        }
        // A second record with a lock at height 70, read by a process that does rebuild it.
        let path2 = dir.join("second.bin");
        {
            let r = SignRecord::open(path2.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
        }
        {
            let r = SignRecord::open(path2.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 1, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt));
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 1, Step::Prevote, false, d(3)), Ok(Allowed::New));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that is damaged, cut short, or that belongs to another seat or network is
    /// refused, whole: no part of it is used and the file is left as it is.
    /// Caught mutant: skip the check value in `decode` and the flipped file opens.
    #[test]
    fn a_damaged_or_foreign_file_is_refused() {
        let dir = scratch("damaged");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            r.admit(12, 0, Step::Prevote, false, d(1)).unwrap();
            r.admit(12, 0, Step::Precommit, true, d(2)).unwrap();
        }
        let good = std::fs::read(&path).unwrap();
        assert_eq!(good.len(), HEADER_LEN + 2 * PLACE_LEN + CHECK_LEN);

        let refused = |bytes: &[u8], seat: [u8; 32]| -> String {
            std::fs::write(&path, bytes).unwrap();
            let e = SignRecord::open(path.clone(), seat).expect_err("the file is refused");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "a refused file is left as it is");
            e.to_string()
        };
        // Every single flipped byte is caught.
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            refused(&bad, SEAT);
        }
        assert!(refused(&good[..good.len() - 1], SEAT).contains("check value"));
        assert!(refused(&good[..10], SEAT).contains("shorter"));
        assert!(refused(b"", SEAT).contains("shorter"));
        assert!(refused(&good, [8u8; 32]).contains("another seat"));

        // A file whose content is consistent but whose places are out of order.
        let mut inner = Inner::begin(
            None,
            SEAT,
            12,
            vec![
                Place { round: 1, step: Step::Prevote, lock: false, digest: d(1), carried: false },
                Place { round: 0, step: Step::Prevote, lock: false, digest: d(2), carried: false },
            ],
            0,
        );
        assert!(refused(&inner.encode(), SEAT).contains("ascending"));
        // A lock on a prevote.
        inner.places = vec![Place { round: 0, step: Step::Prevote, lock: true, digest: d(1), carried: false }];
        assert!(refused(&inner.encode(), SEAT).contains("lock"));

        // A file whose check value is right and whose content is not a record: a count that
        // the bytes do not fit, and a step that does not exist.
        let sealed = |mut body: Vec<u8>| {
            body.truncate(body.len() - CHECK_LEN);
            let check = shake256_32(DOM_CHECK, &[&body]);
            body.extend_from_slice(&check);
            body
        };
        let mut more = good.clone();
        more[48..52].copy_from_slice(&3u32.to_le_bytes());
        assert!(refused(&sealed(more), SEAT).contains("does not fit"));
        let mut huge = good.clone();
        huge[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(refused(&sealed(huge), SEAT).contains("does not fit"));
        let mut step = good.clone();
        step[HEADER_LEN + 4] = 7;
        assert!(refused(&sealed(step), SEAT).contains("step"));

        // A link that leads nowhere is not "no record".
        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(dir.join("nothing-here"), &link).unwrap();
            let e = SignRecord::open(link, SEAT).expect_err("a link that leads nowhere is refused");
            assert!(e.to_string().contains("cannot be read"), "{e}");
        }

        std::fs::write(&path, &good).unwrap();
        assert_eq!(SignRecord::open(path.clone(), SEAT).unwrap().stands_at(), (12, 2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record whose file cannot be written allows nothing new and is unchanged; what it
    /// already holds is still answered.
    /// Caught mutant: ignore the result of `persist` and the new place is given.
    #[test]
    fn nothing_new_is_signed_when_the_file_cannot_be_written() {
        let dir = scratch("unwritable");
        let path = dir.join("gone").join("sign_record.bin");
        // The parent does not exist: `write_atomic` refuses, and so does the record.
        let r = SignRecord::open(path.clone(), SEAT).expect("no file yet");
        assert_eq!(r.admit(3, 0, Step::Prevote, false, d(1)), Err(Refusal::NotWritten));
        assert_eq!(r.stands_at(), (0, 0));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(r.admit(3, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(r.admit(3, 0, Step::Precommit, false, d(2)), Err(Refusal::NotWritten));
        assert_eq!(r.admit(4, 0, Step::Prevote, false, d(3)), Err(Refusal::NotWritten));
        assert_eq!(r.stands_at(), (3, 1));
        assert_eq!(r.admit(3, 0, Step::Prevote, false, d(1)), Ok(Allowed::Again));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// At the bound the lowest place that is not a lock makes room; a place that was dropped
    /// is not free; and a lock is kept while another place can make room, in the file too, so
    /// a later process still has to rebuild it.
    /// Caught mutant: drop the lowest place whatever it is and the lock is no longer answered,
    /// nor asked for after a reopen.
    #[test]
    fn the_record_is_bounded_and_a_lock_makes_room_last() {
        // In memory: 400 rounds of one height, the precommit of round 0 for a value.
        let r = SignRecord::in_memory();
        let mut n = 0u32;
        for round in 0..400u32 {
            for step in [Step::Proposal, Step::Prevote, Step::Precommit] {
                let lock = round == 0 && step == Step::Precommit;
                assert_eq!(r.admit(1, round, step, lock, d((n % 251) as u8)), Ok(Allowed::New));
                n += 1;
            }
        }
        assert_eq!(r.stands_at(), (1, MAX_PLACES));
        // Round 0's prevote was dropped long ago and is below the last kept place.
        assert_eq!(r.admit(1, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowLastPlace));
        // The lock of round 0 is still held: the same precommit is answered, another is not.
        assert_eq!(r.admit(1, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
        assert_eq!(r.admit(1, 0, Step::Precommit, true, d(9)), Err(Refusal::PlaceTaken));
        assert_eq!(r.admit(1, 400, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert_eq!(r.stands_at(), (1, MAX_PLACES));

        // In the file: a record at its bound whose lowest place is a lock.
        let dir = scratch("bound");
        let path = dir.join("sign_record.bin");
        let mut places = vec![Place { round: 0, step: Step::Precommit, lock: true, digest: d(2), carried: false }];
        for i in 1..MAX_PLACES as u32 {
            places.push(Place { round: i, step: Step::Prevote, lock: false, digest: d(3), carried: false });
        }
        let full = Inner::begin(None, SEAT, 1, places, 0);
        std::fs::write(&path, full.encode()).unwrap();
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.stands_at(), (1, MAX_PLACES));
            assert_eq!(r.admit(1, 5000, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
            assert_eq!(r.admit(1, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
            // The new place takes the room of the lowest place that is not the lock.
            assert_eq!(r.admit(1, 5000, Step::Prevote, false, d(4)), Ok(Allowed::New));
            assert_eq!(r.stands_at(), (1, MAX_PLACES));
            assert_eq!(r.admit(1, 1, Step::Prevote, false, d(3)), Err(Refusal::BelowLastPlace), "round 1 made room");
        }
        // A later process finds the lock in the file and has to rebuild it again.
        let r = SignRecord::open(path.clone(), SEAT).unwrap();
        assert_eq!(r.stands_at(), (1, MAX_PLACES));
        assert_eq!(r.admit(1, 5001, Step::Prevote, false, d(5)), Err(Refusal::LockNotRebuilt));
        assert_eq!(r.admit(1, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
        assert_eq!(r.admit(1, 5001, Step::Prevote, false, d(5)), Ok(Allowed::New));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two locks read from the file are both rebuilt before a new place is given, and a
    /// height that is decided with a lock still not rebuilt frees the seat for the next one.
    /// Caught mutant: keep `carried_locks` when a height is closed and the place at the next
    /// height is refused.
    #[test]
    fn carried_locks_are_each_rebuilt_and_end_with_their_height() {
        let dir = scratch("locks");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(1)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 3, Step::Precommit, true, d(2)), Ok(Allowed::New));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt));
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(1)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt), "one of two");
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(1)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt), "the same one again");
            assert_eq!(r.admit(70, 3, Step::Precommit, true, d(2)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(3)), Ok(Allowed::New));
        }
        {
            // A process that rebuilds neither lock takes the height by sync: the node closes
            // it, and the next height is signed from its first place on.
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(70, 5, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
            r.close_height(70);
            assert_eq!(r.admit(71, 0, Step::Prevote, false, d(5)), Ok(Allowed::New));
            assert_eq!(r.admit(71, 0, Step::Precommit, false, d(6)), Ok(Allowed::New));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A silenced record signs nothing, not even what it holds, and changes nothing; with the
    /// silence lifted it goes on where it stood. The silence is not written: a new process
    /// starts without it. Lifting the silence says whether a request was refused while it
    /// lasted, and says it once: the next silence starts with nothing refused.
    /// Caught mutant: leave the silence out of `admit` and the first refusal is `Again`; do not
    /// remember a refused request and the first lift answers `NothingRefused`.
    #[test]
    fn a_silenced_record_signs_nothing_until_the_silence_is_lifted() {
        let dir = scratch("silence");
        let path = dir.join("sign_record.bin");
        let r = SignRecord::open(path.clone(), SEAT).unwrap();
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert!(!r.is_silenced());
        assert!(r.silence(), "silenced now");
        assert!(!r.silence(), "and already silenced");
        assert!(r.is_silenced());
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::Silenced));
        assert_eq!(r.admit(9, 0, Step::Precommit, false, d(2)), Err(Refusal::Silenced));
        assert_eq!(r.admit(10, 0, Step::Prevote, false, d(3)), Err(Refusal::Silenced));
        assert_eq!(r.stands_at(), (9, 1));
        // A decided height is still closed while silenced.
        r.close_height(9);
        assert_eq!(r.stands_at(), (10, 0));
        assert_eq!(SignRecord::open(path.clone(), SEAT).unwrap().admit(10, 0, Step::Prevote, false, d(3)), Ok(Allowed::New));
        assert_eq!(r.lift_silence(), Lifted::Refused, "requests were refused while it was silenced");
        assert_eq!(r.lift_silence(), Lifted::NotSilenced);
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 10 }));

        // A silence during which nothing is asked is lifted with nothing refused: what the
        // silence before it refused is not carried over, and a request refused for another
        // reason while the record is not silenced is not remembered.
        assert!(r.silence());
        assert!(r.is_silenced());
        assert_eq!(r.lift_silence(), Lifted::NothingRefused);
        assert!(Lifted::Refused.was_silenced() && Lifted::NothingRefused.was_silenced());
        assert!(!Lifted::NotSilenced.was_silenced());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every silence has its own number, and `lift_silence_of` lifts the silence it names and
    /// no other. Silence 1 is set and lifted; silence 2 is set and refuses a request. A lift
    /// of silence 1 then answers `NotSilenced` and the record stays silenced, with what it
    /// remembers of the refused request; a lift of silence 2 lifts it and reports that
    /// request. Silencing a record that is silenced keeps the silence and answers its number.
    /// Caught mutant: let `lift_silence_of` lift whatever stands and the lift of silence 1
    /// answers `Refused`; give a new silence the number of the one before and the second
    /// silence answers 1.
    #[test]
    fn a_retry_lifts_only_the_silence_it_was_started_for() {
        let r = SignRecord::in_memory();
        assert!(!r.is_silenced_as(0), "a record that is not silenced stands under no number");
        assert_eq!(r.lift_silence_of(0), Lifted::NotSilenced);

        assert_eq!(r.silence_numbered(), (true, 1), "the first silence of a process is 1");
        assert_eq!(r.silence_numbered(), (false, 1), "silenced already: the same silence stands");
        assert!(r.is_silenced_as(1) && !r.is_silenced_as(2));
        assert_eq!(r.lift_silence(), Lifted::NothingRefused, "`lift_silence` lifts whatever stands");
        assert!(!r.is_silenced_as(1), "a lifted silence stands no more");

        assert_eq!(r.silence_numbered(), (true, 2), "a new silence takes the next number");
        assert!(r.is_silenced_as(2) && !r.is_silenced_as(1));
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::Silenced));

        // A retry that was started for silence 1 comes now: silence 2 is not its own.
        assert_eq!(r.lift_silence_of(1), Lifted::NotSilenced);
        assert!(r.is_silenced() && r.is_silenced_as(2), "the record stays silenced");
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::Silenced));

        // The retry of silence 2 lifts it and learns of the refused requests.
        assert_eq!(r.lift_silence_of(2), Lifted::Refused);
        assert!(!r.is_silenced() && !r.is_silenced_as(2));
        assert_eq!(r.lift_silence_of(2), Lifted::NotSilenced, "a silence is lifted once");
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));

        // `silence` numbers its silences as `silence_numbered` does.
        assert!(r.silence());
        assert!(r.is_silenced_as(3));
        assert_eq!(r.lift_silence_of(3), Lifted::NothingRefused);
    }

    /// The record counts the requests it allows, a new place and a message it already holds
    /// alike. A refused request is not counted, whatever the reason. The count starts again
    /// when a silence is lifted, by either lift; a lift that lifts nothing leaves it.
    /// Caught mutant: count only `Allowed::New` and the second count is 1; count refusals too
    /// and the third is 4; keep the count at a lift and the count after the lift is 2.
    #[test]
    fn allowed_requests_are_counted_from_the_last_lift() {
        let r = SignRecord::in_memory();
        assert_eq!(r.allowed_since_lift(), 0);
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert_eq!(r.allowed_since_lift(), 1);
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Ok(Allowed::Again));
        assert_eq!(r.allowed_since_lift(), 2);
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(2)), Err(Refusal::PlaceTaken));
        assert_eq!(r.admit(8, 0, Step::Prevote, false, d(3)), Err(Refusal::BelowHeight { record_height: 9 }));
        assert_eq!(r.allowed_since_lift(), 2, "a refused request is not counted");

        // A lift that lifts nothing leaves the count.
        assert_eq!(r.lift_silence(), Lifted::NotSilenced);
        assert_eq!(r.lift_silence_of(1), Lifted::NotSilenced);
        assert_eq!(r.allowed_since_lift(), 2);

        // A request refused under a silence is not counted, and the lift starts the count again.
        let (first, number) = r.silence_numbered();
        assert!(first);
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::Silenced));
        assert_eq!(r.allowed_since_lift(), 2);
        assert_eq!(r.lift_silence_of(number), Lifted::Refused);
        assert_eq!(r.allowed_since_lift(), 0, "the count starts again at a lift");
        assert_eq!(r.admit(9, 0, Step::Prevote, false, d(1)), Ok(Allowed::Again));
        assert_eq!(r.admit(9, 0, Step::Precommit, false, d(4)), Ok(Allowed::New));
        assert_eq!(r.allowed_since_lift(), 2);

        // The lift of whatever stands starts it again as well.
        assert!(r.silence());
        assert_eq!(r.lift_silence(), Lifted::NothingRefused);
        assert_eq!(r.allowed_since_lift(), 0);
    }

    /// One line per height and reason, each reason on its own: two reasons refused in turn at
    /// one height are each to be logged once, and neither brings the other's line again. The
    /// numbers a refusal carries are not its reason. A reason refused at another height is to
    /// be logged again. `admit` keeps this for every refusal and for no allowed request.
    /// Caught mutant: remember one height and reason for all refusals together and the third
    /// answer is true.
    #[test]
    fn each_reason_is_logged_once_per_height() {
        let r = SignRecord::in_memory();
        {
            let mut inner = r.lock();
            assert!(inner.logs_refusal(10, Refusal::PlaceTaken));
            assert!(inner.logs_refusal(10, Refusal::BelowLastPlace));
            assert!(!inner.logs_refusal(10, Refusal::PlaceTaken), "another reason in between brings no second line");
            assert!(!inner.logs_refusal(10, Refusal::BelowLastPlace));
            assert!(inner.logs_refusal(10, Refusal::BelowHeight { record_height: 11 }));
            assert!(!inner.logs_refusal(10, Refusal::BelowHeight { record_height: 12 }), "the same reason");
            // Another height: this reason again, and the other reason's height stays.
            assert!(inner.logs_refusal(11, Refusal::PlaceTaken));
            assert!(!inner.logs_refusal(11, Refusal::PlaceTaken));
            assert!(!inner.logs_refusal(10, Refusal::BelowLastPlace));
        }

        // Through `admit`: two reasons that alternate at one height.
        let r = SignRecord::in_memory();
        assert_eq!(r.admit(10, 1, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert_eq!(r.lock().logged, [None::<u64>; REASONS], "an allowed request is no refusal");
        for _ in 0..3 {
            assert_eq!(r.admit(10, 1, Step::Prevote, false, d(2)), Err(Refusal::PlaceTaken));
            assert_eq!(r.admit(10, 0, Step::Prevote, false, d(3)), Err(Refusal::BelowLastPlace));
        }
        let inner = r.lock();
        assert_eq!(inner.logged[Refusal::PlaceTaken.reason()], Some(10));
        assert_eq!(inner.logged[Refusal::BelowLastPlace.reason()], Some(10));
        assert_eq!(inner.logged.iter().filter(|height| height.is_some()).count(), 2, "{:?}", inner.logged);
    }

    /// The names: one seat on two networks, and two seats on one network, have different
    /// records; a vote and a proposal over the same bytes have different names.
    #[test]
    fn seats_networks_and_kinds_have_their_own_names() {
        let (g1, g2) = ([1u8; 32], [2u8; 32]);
        assert_ne!(seat_id(&g1, b"seat-a"), seat_id(&g2, b"seat-a"));
        assert_ne!(seat_id(&g1, b"seat-a"), seat_id(&g1, b"seat-b"));
        assert_eq!(seat_id(&g1, b"seat-a"), seat_id(&g1, b"seat-a"));
        assert_ne!(item_digest(0, &[b"x"]), item_digest(1, &[b"x"]));
        assert_eq!(item_digest(1, &[b"x", b"y"]), item_digest(1, &[b"x", b"y"]));
    }

    /// A height that is closed durably stays closed for a later process, also when the seat
    /// signed nothing there: the close itself writes the file, and a process that opens it
    /// reads a record that stands one above the height and refuses a request at it.
    /// (`close_height` writes nothing for such a height.) A record that stands above the
    /// height already stays where it stands. When the file cannot be written the answer is
    /// the error, and the height is closed for this process all the same. A record kept in
    /// memory has no file and answers `Ok`.
    /// Caught mutant: let `close_height_durably` write only for a height the seat signed at
    /// and no file appears; let it write the record before it moves the height and the
    /// reopened record allows the request.
    #[test]
    fn a_height_closed_durably_stays_closed_for_a_later_process() {
        let dir = scratch("durable_close");
        let path = dir.join("sign_record.bin");
        {
            // `close_height` for a height the seat signed nothing for: no file.
            let r = SignRecord::open(path.clone(), SEAT).expect("no file: an empty record");
            r.close_height(30);
            assert_eq!(r.stands_at(), (31, 0));
            assert!(!path.exists(), "closed for that process only");
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("no file: an empty record");
            assert_eq!(r.stands_at(), (0, 0));
            r.close_height_durably(30).expect("the record is written");
            assert!(path.exists(), "the close is in the file when the call returns");
            assert_eq!(r.stands_at(), (31, 0));
            assert_eq!(r.admit(30, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 31 }));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (31, 0), "one above the closed height");
            assert_eq!(r.admit(30, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 31 }));
            assert_eq!(r.admit(29, 2, Step::Precommit, false, d(2)), Err(Refusal::BelowHeight { record_height: 31 }));
            // A height the record is above already: it stays where it stands.
            r.close_height_durably(12).expect("the record is written");
            assert_eq!(r.stands_at(), (31, 0));
            // The height above the closed one is signed, and closed durably in its turn.
            assert_eq!(r.admit(31, 0, Step::Prevote, false, d(3)), Ok(Allowed::New));
            r.close_height_durably(31).expect("the record is written");
            assert_eq!(r.stands_at(), (32, 0));
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (32, 0));
            assert_eq!(r.admit(31, 0, Step::Prevote, false, d(3)), Err(Refusal::BelowHeight { record_height: 32 }));
        }

        // The file cannot be written (its folder does not exist): the answer says so, and the
        // height is closed for this process.
        let unwritable = dir.join("gone").join("sign_record.bin");
        let r = SignRecord::open(unwritable.clone(), SEAT).expect("no file yet");
        assert!(r.close_height_durably(8).is_err(), "the record's folder does not exist");
        assert!(!unwritable.exists());
        assert_eq!(r.stands_at(), (9, 0), "closed in memory all the same");
        assert_eq!(r.admit(8, 0, Step::Prevote, false, d(4)), Err(Refusal::BelowHeight { record_height: 9 }));

        // A record kept in memory only has no file to write.
        let m = SignRecord::in_memory();
        m.close_height_durably(4).expect("a record in memory has no file");
        assert_eq!(m.stands_at(), (5, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry at the record's path that is not a regular file ends the open with an error
    /// that names the path, and the entry is left as it is: a directory, a link to a directory,
    /// and a pipe that nobody writes to. The pipe is never read, so the open answers at once
    /// (the test waits for it under a generous bound; an open that read the pipe would never
    /// answer). A link to a regular record file still opens.
    /// The pipe case is skipped with a printed note where the system has no `mkfifo`.
    /// Caught mutant: read the path without the look at what it leads to and the open of the
    /// pipe never answers, and the directory's text is the one of a failed read.
    #[test]
    fn a_sign_record_path_that_is_not_a_regular_file_ends_the_open_with_a_text() {
        let dir = scratch("not_a_file");
        let refused = |path: &std::path::Path, what: &str| {
            let text = SignRecord::open(path.to_path_buf(), SEAT).expect_err(what).to_string();
            assert!(text.contains("is not a regular file"), "{what}: {text}");
            assert!(text.contains(&path.display().to_string()), "{what}: the text names the path: {text}");
        };

        let folder = dir.join("folder").join("sign_record.bin");
        std::fs::create_dir_all(&folder).unwrap();
        refused(&folder, "a directory");
        assert!(folder.is_dir(), "the directory is left as it is");

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&folder, &link).unwrap();
            refused(&link, "a link to a directory");
            assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());

            // A link to a regular record file is a record.
            let real = dir.join("real.bin");
            SignRecord::open(real.clone(), SEAT).unwrap().admit(5, 0, Step::Prevote, false, d(1)).unwrap();
            let to_real = dir.join("to-real.bin");
            std::os::unix::fs::symlink(&real, &to_real).unwrap();
            assert_eq!(SignRecord::open(to_real, SEAT).expect("a link to a record file").stands_at(), (5, 1));

            let pipe = dir.join("pipe.bin");
            let made = std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .map(|status| status.success())
                .unwrap_or(false);
            if made {
                let (tx, rx) = std::sync::mpsc::channel();
                let at = pipe.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(SignRecord::open(at, SEAT).map(|_| ()).map_err(|e| e.to_string()));
                });
                let answer = rx.recv_timeout(std::time::Duration::from_secs(30));
                if answer.is_err() {
                    // Let a waiting reader go before the test fails: a writer that opens the
                    // pipe and closes it ends the read.
                    let _ = std::fs::OpenOptions::new().write(true).open(&pipe);
                }
                let text = answer
                    .expect("the open of a pipe answers without waiting for a writer")
                    .expect_err("a pipe is no record");
                assert!(text.contains("is not a regular file"), "{text}");
                assert!(text.contains(&pipe.display().to_string()), "the text names the path: {text}");
                assert!(std::fs::symlink_metadata(&pipe).unwrap().file_type().is_fifo(), "the pipe is left as it is");
            } else {
                println!(
                    "a_sign_record_path_that_is_not_a_regular_file_ends_the_open_with_a_text: the pipe case is \
                     SKIPPED, no pipe could be made with mkfifo here"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The look answers what the record holds at a held place (the message's name, whether
    /// the place is a lock, whether it lies in the newest round) and nothing for an empty
    /// place, for a place of another height and for an empty record. And it changes nothing:
    /// the record's bytes on disk are the same after every look, no request is counted, a
    /// looked-at place that is free is still free, a silence neither refuses a look nor
    /// remembers one, and a lock that a later process read from the file is still to be
    /// rebuilt after that process has looked at it.
    /// Caught mutant: answer the look through `admit` and the count of allowed requests
    /// rises and the carried lock is rebuilt; take the newest round from the first kept place
    /// and round 0 reads as the newest; answer a place of another height from the kept
    /// places and the look at height 71 is `Some`.
    #[test]
    fn the_look_answers_what_a_held_place_holds_and_changes_nothing() {
        let dir = scratch("look");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.look(70, 0, Step::Prevote), None, "an empty record holds nothing");
            assert_eq!(r.look(0, 0, Step::Proposal), None);
            assert!(!path.exists(), "a look makes no file");
            assert_eq!(r.admit(70, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 2, Step::Proposal, false, d(3)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 2, Step::Precommit, false, d(4)), Ok(Allowed::New));
            let bytes = std::fs::read(&path).unwrap();
            let allowed = r.allowed_since_lift();

            // Held places.
            assert_eq!(r.look(70, 0, Step::Prevote), Some(Held { digest: d(1), lock: false, newest_round: false }));
            assert_eq!(r.look(70, 0, Step::Precommit), Some(Held { digest: d(2), lock: true, newest_round: false }));
            assert_eq!(r.look(70, 2, Step::Proposal), Some(Held { digest: d(3), lock: false, newest_round: true }));
            assert_eq!(
                r.look(70, 2, Step::Precommit),
                Some(Held { digest: d(4), lock: false, newest_round: true }),
                "a precommit that is no lock, in the newest round"
            );
            // Empty places, and other heights.
            for (height, round, step) in [
                (70u64, 0u32, Step::Proposal),
                (70, 1, Step::Prevote),
                (70, 2, Step::Prevote),
                (70, 3, Step::Proposal),
                (69, 0, Step::Prevote),
                (71, 0, Step::Prevote),
                (71, 2, Step::Precommit),
            ] {
                assert_eq!(r.look(height, round, step), None, "height {height}, round {round}, {step:?}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the record's bytes on disk are unchanged");
            assert_eq!(r.allowed_since_lift(), allowed, "a look is not counted");
            assert_eq!(r.stands_at(), (70, 4));

            // A place that was looked at and found empty is still free.
            assert_eq!(r.admit(70, 3, Step::Proposal, false, d(5)), Ok(Allowed::New), "a look takes no place");
            assert_eq!(r.look(70, 2, Step::Proposal).map(|held| held.newest_round), Some(false), "round 3 is the newest now");
            assert_eq!(r.look(70, 3, Step::Proposal), Some(Held { digest: d(5), lock: false, newest_round: true }));

            // A silence neither refuses a look nor remembers one.
            assert!(r.silence());
            assert_eq!(r.look(70, 0, Step::Precommit), Some(Held { digest: d(2), lock: true, newest_round: false }));
            assert_eq!(r.lift_silence(), Lifted::NothingRefused, "a look is no request");
        }
        {
            // A later process reads the lock from the file: a look at it rebuilds nothing.
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(r.look(70, 0, Step::Precommit), Some(Held { digest: d(2), lock: true, newest_round: false }));
            assert_eq!(r.look(70, 3, Step::Proposal), Some(Held { digest: d(5), lock: false, newest_round: true }));
            assert_eq!(r.look(70, 3, Step::Prevote), None);
            assert_eq!(r.allowed_since_lift(), 0, "a look is not counted");
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(6)), Err(Refusal::LockNotRebuilt), "a look rebuilds no lock");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the record's bytes on disk are unchanged");
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(6)), Ok(Allowed::New));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The view of a place says where a request stands against the record: a height below
    /// the record's; a held place, with what the look answers for it and with `carried` false
    /// for a place this process signed; a free place below a place that is taken; a free
    /// place above every place taken; and any place of a later height, which is free. In a
    /// later process every place read from the file is carried, and a carried place this
    /// process signs again is carried no longer. The view changes nothing: the record's bytes
    /// on disk, the count of allowed requests and a lock that is still to be rebuilt are what
    /// they were, a viewed place that is free is still free, and a silence neither refuses a
    /// view nor remembers one.
    /// Caught mutant: answer the view through `admit` and the count of allowed requests
    /// rises, the free place is taken and the carried lock is rebuilt; answer `Free` for a
    /// free place below a taken one; answer a place of a later height from the kept places
    /// and height 71 reads as held; report `carried` for a place this process signed.
    #[test]
    fn the_view_of_a_place_says_where_a_request_stands_and_changes_nothing() {
        let dir = scratch("place_view");
        let path = dir.join("sign_record.bin");
        let held = |digest: [u8; 32], lock: bool, newest_round: bool, carried: bool| PlaceView::Held {
            held: Held { digest, lock, newest_round },
            carried,
        };
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.place_view(70, 0, Step::Prevote), PlaceView::Free, "an empty record: every place is free");
            assert!(!path.exists(), "a view makes no file");
            assert_eq!(r.admit(70, 1, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 1, Step::Precommit, true, d(2)), Ok(Allowed::New));
            assert_eq!(r.admit(70, 3, Step::Prevote, false, d(3)), Ok(Allowed::New));
            let bytes = std::fs::read(&path).unwrap();
            let allowed = r.allowed_since_lift();

            assert_eq!(r.place_view(69, 9, Step::Precommit), PlaceView::BelowHeight);
            assert_eq!(r.place_view(0, 0, Step::Proposal), PlaceView::BelowHeight);
            assert_eq!(r.place_view(70, 1, Step::Prevote), held(d(1), false, false, false));
            assert_eq!(r.place_view(70, 1, Step::Precommit), held(d(2), true, false, false));
            assert_eq!(r.place_view(70, 3, Step::Prevote), held(d(3), false, true, false));
            for (round, step) in [(0u32, Step::Proposal), (0, Step::Precommit), (1, Step::Proposal), (2, Step::Prevote), (3, Step::Proposal)] {
                assert_eq!(r.place_view(70, round, step), PlaceView::BelowLastPlace, "round {round}, {step:?}");
            }
            for (height, round, step) in [(70u64, 3u32, Step::Precommit), (70, 4, Step::Proposal), (71, 0, Step::Proposal), (71, 1, Step::Prevote), (900, 3, Step::Prevote)] {
                assert_eq!(r.place_view(height, round, step), PlaceView::Free, "height {height}, round {round}, {step:?}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the record's bytes on disk are unchanged");
            assert_eq!(r.allowed_since_lift(), allowed, "a view is not counted");
            assert_eq!(r.stands_at(), (70, 3));

            // A viewed place that is free is still free, and one below the last is still refused.
            assert_eq!(r.admit(70, 2, Step::Prevote, false, d(9)), Err(Refusal::BelowLastPlace));
            assert_eq!(r.admit(70, 3, Step::Precommit, false, d(4)), Ok(Allowed::New), "a view takes no place");

            // A silence neither refuses a view nor remembers one.
            assert!(r.silence());
            assert_eq!(r.place_view(70, 1, Step::Precommit), held(d(2), true, false, false));
            assert_eq!(r.place_view(70, 4, Step::Prevote), PlaceView::Free);
            assert_eq!(r.lift_silence(), Lifted::NothingRefused, "a view is no request");
        }
        {
            // A later process: every place read from the file is carried until it is signed again.
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(r.place_view(70, 1, Step::Prevote), held(d(1), false, false, true));
            assert_eq!(r.place_view(70, 1, Step::Precommit), held(d(2), true, false, true));
            assert_eq!(r.place_view(70, 3, Step::Precommit), held(d(4), false, true, true));
            assert_eq!(r.allowed_since_lift(), 0, "a view is not counted");
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(6)), Err(Refusal::LockNotRebuilt), "a view rebuilds no lock");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the record's bytes on disk are unchanged");
            assert_eq!(r.admit(70, 1, Step::Precommit, true, d(2)), Ok(Allowed::Again));
            assert_eq!(r.place_view(70, 1, Step::Precommit), held(d(2), true, false, false), "rebuilt: carried no longer");
            assert_eq!(r.place_view(70, 1, Step::Prevote), held(d(1), false, false, true), "another place stays carried");
            assert_eq!(r.admit(70, 4, Step::Prevote, false, d(6)), Ok(Allowed::New));
            assert_eq!(r.place_view(70, 4, Step::Prevote), held(d(6), false, true, false));
            assert_eq!(r.place_view(70, 3, Step::Precommit), held(d(4), false, false, true), "round 4 is the newest now");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record tells a message it holds from another one and from none. For a record that
    /// was read from its file: the message it holds at a place is `Same`; another message at
    /// that place is `Other`; a place it does not hold at its height (below, between and
    /// above the places it holds) and any place of a later height are `Nothing`; a height
    /// below its own is `CannotTell`, also for what it held there before the height was
    /// closed. A record at its bound cannot tell an empty place, and still tells the places
    /// it holds. Asking changes nothing: the bytes on disk, the count of allowed requests and
    /// a lock that is still to be rebuilt are what they were.
    /// Caught mutant: answer `Same` for any held place and the changed message is not told;
    /// answer `Nothing` for a closed height and every vote of a decided height reads as not
    /// signed here; answer `Nothing` at the bound and a place that made room reads as never
    /// taken.
    #[test]
    fn the_record_tells_a_message_it_holds_from_another_one_and_from_none() {
        let dir = scratch("knows");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.admit(40, 1, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert_eq!(r.admit(40, 1, Step::Precommit, true, d(2)), Ok(Allowed::New));
        }
        let r = SignRecord::open(path.clone(), SEAT).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(r.knows(40, 1, Step::Prevote, &d(1)), Known::Same);
        assert_eq!(r.knows(40, 1, Step::Precommit, &d(2)), Known::Same);
        assert_eq!(r.knows(40, 1, Step::Prevote, &d(9)), Known::Other);
        assert_eq!(r.knows(40, 1, Step::Precommit, &d(1)), Known::Other, "the message of another place");
        assert_eq!(r.knows(40, 0, Step::Prevote, &d(1)), Known::Nothing, "below the places it holds");
        assert_eq!(r.knows(40, 1, Step::Proposal, &d(1)), Known::Nothing);
        assert_eq!(r.knows(40, 2, Step::Prevote, &d(1)), Known::Nothing, "above the places it holds");
        assert_eq!(r.knows(41, 0, Step::Prevote, &d(1)), Known::Nothing, "a later height");
        assert_eq!(r.knows(u64::MAX, 0, Step::Proposal, &d(1)), Known::Nothing);
        assert_eq!(r.knows(39, 1, Step::Prevote, &d(1)), Known::CannotTell, "a height below the record's");
        assert_eq!(r.knows(0, 0, Step::Proposal, &d(1)), Known::CannotTell);

        // Asking changed nothing.
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(r.allowed_since_lift(), 0);
        assert_eq!(r.stands_at(), (40, 2));
        assert_eq!(r.admit(40, 2, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt), "no lock was rebuilt");

        // The height is closed: what the record held there is behind it.
        r.close_height(40);
        assert_eq!(r.knows(40, 1, Step::Prevote, &d(1)), Known::CannotTell);
        assert_eq!(r.knows(40, 1, Step::Prevote, &d(9)), Known::CannotTell);
        assert_eq!(r.knows(41, 0, Step::Prevote, &d(1)), Known::Nothing, "its new height holds no place");

        // A record at its bound: a place may have made room.
        let full = SignRecord::in_memory();
        for round in 0..MAX_PLACES as u32 {
            assert_eq!(full.admit(1, round, Step::Prevote, false, d(3)), Ok(Allowed::New));
        }
        assert_eq!(full.stands_at(), (1, MAX_PLACES));
        assert_eq!(full.knows(1, 5, Step::Precommit, &d(3)), Known::CannotTell, "an empty place at the bound");
        assert_eq!(full.knows(1, 5, Step::Prevote, &d(3)), Known::Same);
        assert_eq!(full.knows(1, 5, Step::Prevote, &d(4)), Known::Other);
        assert_eq!(full.knows(2, 0, Step::Prevote, &d(3)), Known::Nothing);
        // One place below the bound, an empty place is told again.
        let nearly = SignRecord::in_memory();
        for round in 0..MAX_PLACES as u32 - 1 {
            assert_eq!(nearly.admit(1, round, Step::Prevote, false, d(3)), Ok(Allowed::New));
        }
        assert_eq!(nearly.knows(1, 5, Step::Precommit, &d(3)), Known::Nothing);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new record starts at the height of the first request it allows, and a record that
    /// was read from its file is not new. A record opened where no file stands, before its
    /// first place: every height at or above where it stands may be the one it starts at, and
    /// no height below. A request it refuses gives it no start. Once it has allowed a request
    /// at a height, that height is the one, for the life of the process, also when the record
    /// has moved on. The next process reads the file: no height is a new record's start, not
    /// even the height of its own first signature. A record kept in memory only is new.
    /// Caught mutant: let the start follow the record's height and the height after the
    /// first reads as the start; count a record read from its file as new and the height of
    /// its first request reads as a start; let a refused request set the start and height 31
    /// is the start while nothing was signed there.
    #[test]
    fn a_new_record_starts_at_the_height_of_its_first_place_and_a_record_read_from_its_file_is_not_new() {
        let dir = scratch("new_record");
        let path = dir.join("sign_record.bin");
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("no file: a new record");
            assert!(r.starts_new_at(0) && r.starts_new_at(7) && r.starts_new_at(u64::MAX));
            r.close_height(29);
            assert!(!r.starts_new_at(29) && !r.starts_new_at(0), "below where it stands");
            assert!(r.starts_new_at(30) && r.starts_new_at(31));

            // A request that is refused gives the record no start.
            assert!(r.silence());
            assert_eq!(r.admit(31, 0, Step::Prevote, false, d(1)), Err(Refusal::Silenced));
            assert_eq!(r.lift_silence(), Lifted::Refused);
            assert!(r.starts_new_at(30) && r.starts_new_at(31) && r.starts_new_at(32));

            // Its first place, at height 32.
            assert_eq!(r.admit(32, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert!(r.starts_new_at(32));
            assert!(!r.starts_new_at(30) && !r.starts_new_at(31) && !r.starts_new_at(33));
            r.close_height(32);
            assert_eq!(r.admit(33, 0, Step::Prevote, false, d(2)), Ok(Allowed::New));
            assert!(r.starts_new_at(32) && !r.starts_new_at(33), "the height it started at stays the one");
        }
        {
            let r = SignRecord::open(path.clone(), SEAT).expect("the file reads back");
            assert_eq!(r.stands_at(), (33, 1));
            for height in [0u64, 32, 33, 34, u64::MAX] {
                assert!(!r.starts_new_at(height), "height {height}: a record read from its file is not new");
            }
            r.close_height(33);
            assert_eq!(r.admit(34, 0, Step::Prevote, false, d(3)), Ok(Allowed::New));
            assert!(!r.starts_new_at(34));
        }
        // A record kept in memory only is begun new by every process.
        let m = SignRecord::in_memory();
        assert!(m.starts_new_at(5));
        assert_eq!(m.admit(5, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        assert!(m.starts_new_at(5) && !m.starts_new_at(6) && !m.starts_new_at(4));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every refused request is counted once, under the reason it was refused for, and a
    /// request that is allowed moves no count. The counts are in memory only: a refusal
    /// changes no byte of the record's file, and a later process starts every count at 0.
    /// Caught mutant: count an allowed request and the counts after the two allowed requests
    /// differ; count every refusal under one reason and the first comparison fails; write the
    /// counts to the file and the file's bytes differ after a refusal.
    #[test]
    fn refused_requests_are_counted_under_their_reason_and_an_allowed_request_moves_no_count() {
        let dir = scratch("refused_asks");
        let path = dir.join("sign_record.bin");
        {
            // A process that leaves a lock at height 70 for the next one.
            let r = SignRecord::open(path.clone(), SEAT).unwrap();
            assert_eq!(r.refused_asks(), RefusedAsks::default(), "a new record has refused nothing");
            assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
            assert_eq!(r.refused_asks(), RefusedAsks::default(), "an allowed request is no refusal");
        }
        let r = SignRecord::open(path.clone(), SEAT).unwrap();
        let mut expected = RefusedAsks::default();
        assert_eq!(r.refused_asks(), expected, "a record read from its file starts at 0");
        let file = std::fs::read(&path).unwrap();

        assert_eq!(r.admit(70, 1, Step::Prevote, false, d(4)), Err(Refusal::LockNotRebuilt));
        expected.lock_not_rebuilt += 1;
        assert_eq!(r.refused_asks(), expected);

        assert_eq!(r.admit(70, 0, Step::Precommit, false, d(8)), Err(Refusal::PlaceTaken));
        expected.place_taken += 1;
        assert_eq!(r.refused_asks(), expected);

        assert_eq!(r.admit(69, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 70 }));
        expected.below_height += 1;
        assert_eq!(r.refused_asks(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), file, "a refused request changes nothing in the file");

        // Two allowed requests, one for a message the record holds and one for a new place:
        // no count moves.
        assert_eq!(r.admit(70, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
        assert_eq!(r.admit(70, 1, Step::Prevote, false, d(4)), Ok(Allowed::New));
        assert_eq!(r.refused_asks(), expected, "an allowed request moves no count");
        let file = std::fs::read(&path).unwrap();

        assert_eq!(r.admit(70, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowLastPlace));
        expected.below_last_place += 1;
        assert_eq!(r.refused_asks(), expected);

        // The same reason again counts again; the line of the log is thinned out, the count
        // is not.
        assert_eq!(r.admit(70, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowLastPlace));
        expected.below_last_place += 1;
        assert_eq!(r.refused_asks(), expected);

        assert!(r.silence());
        assert_eq!(r.admit(70, 1, Step::Prevote, false, d(4)), Err(Refusal::Silenced), "also a message it holds");
        assert_eq!(r.admit(71, 0, Step::Prevote, false, d(5)), Err(Refusal::Silenced));
        expected.silenced += 2;
        assert_eq!(r.refused_asks(), expected);
        assert_eq!(r.lift_silence(), Lifted::Refused);
        assert_eq!(r.refused_asks(), expected, "a lift leaves the counts");
        assert_eq!(std::fs::read(&path).unwrap(), file, "no count is written to the file");

        assert_eq!(
            expected,
            RefusedAsks {
                below_height: 1,
                place_taken: 1,
                below_last_place: 2,
                lock_not_rebuilt: 1,
                not_written: 0,
                silenced: 2,
            }
        );
        assert_eq!(expected.total(), 7);

        // A record whose file cannot be written (its folder is not there).
        let unwritable = SignRecord::open(dir.join("gone").join("sign_record.bin"), SEAT).expect("no file yet");
        assert_eq!(unwritable.admit(3, 0, Step::Prevote, false, d(1)), Err(Refusal::NotWritten));
        assert_eq!(unwritable.refused_asks(), RefusedAsks { not_written: 1, ..RefusedAsks::default() });

        // The next process reads the file and has refused nothing.
        drop(r);
        let later = SignRecord::open(path.clone(), SEAT).unwrap();
        assert_eq!(later.stands_at(), (70, 2));
        assert_eq!(later.refused_asks(), RefusedAsks::default());
        assert_eq!(later.refused_asks().total(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The silence that stands is read by its number, and the read changes nothing: no
    /// number while the record is not silenced, the number `silence_numbered` gave while one
    /// stands, none again after its lift, and the next number for the next silence.
    /// Caught mutant: answer the last number also after the lift and the third assertion
    /// fails.
    #[test]
    fn the_silence_that_stands_is_read_by_its_number_and_none_stands_after_its_lift() {
        let r = SignRecord::in_memory();
        assert_eq!(r.standing_silence(), None);
        assert!(!r.is_silenced());

        assert_eq!(r.silence_numbered(), (true, 1));
        assert_eq!(r.standing_silence(), Some(1));
        assert_eq!(r.standing_silence(), Some(1), "a read changes nothing");
        assert!(r.is_silenced() && r.is_silenced_as(1));

        // A lift of another number leaves it standing.
        assert_eq!(r.lift_silence_of(7), Lifted::NotSilenced);
        assert_eq!(r.standing_silence(), Some(1));

        assert_eq!(r.lift_silence_of(1), Lifted::NothingRefused);
        assert_eq!(r.standing_silence(), None);
        assert!(!r.is_silenced());

        assert_eq!(r.silence_numbered(), (true, 2));
        assert_eq!(r.standing_silence(), Some(2));
        assert_eq!(r.lift_silence(), Lifted::NothingRefused);
        assert_eq!(r.standing_silence(), None);
    }
}
