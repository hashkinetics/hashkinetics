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
//!   refused meanwhile, and `SignRecord::lift_silence` says so.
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

/// What `SignRecord::lift_silence` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifted {
    /// The record was not silenced: nothing changed.
    NotSilenced,
    /// The silence is lifted, and no request was refused while it lasted.
    NothingRefused,
    /// The silence is lifted, and while it lasted at least one request was refused: this
    /// process was asked for a signature and did not give it.
    Refused,
}

impl Lifted {
    /// Was the record silenced until this lift?
    pub fn was_silenced(self) -> bool {
        self != Lifted::NotSilenced
    }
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
    /// The last refusal that was logged, so a round that keeps asking gives one line.
    last_logged: Option<(u64, Refusal)>,
    /// Set by `SignRecord::silence`: nothing is signed while it is. Never written.
    silenced: bool,
    /// A request was refused while `silenced` was set. `SignRecord::lift_silence` reports it
    /// and clears it. Never written.
    refused_while_silenced: bool,
}

impl Inner {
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
        Self {
            inner: Arc::new(Mutex::new(Inner {
                path: None,
                seat: [0u8; 32],
                height: 0,
                places: Vec::new(),
                carried_locks: 0,
                last_logged: None,
                silenced: false,
                refused_while_silenced: false,
            })),
        }
    }

    /// The record of `seat` (`seat_id`) kept in the file `path`. No file: an empty record,
    /// and the file appears with the first signature. A file that cannot be read, is damaged,
    /// or belongs to another seat or network is an error, and nothing is changed.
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
        let (height, places) = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, Vec::new()),
            Err(e) => return Err(unreadable(e)),
            Ok(_) => {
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
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                path: Some(path),
                seat,
                height,
                places,
                carried_locks,
                last_logged: None,
                silenced: false,
                refused_while_silenced: false,
            })),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The record's height and the number of places it holds there.
    pub fn stands_at(&self) -> (u64, usize) {
        let inner = self.lock();
        (inner.height, inner.places.len())
    }

    /// May this seat sign the message named `digest` at (`height`, `round`, `step`)? `lock`
    /// says the message is a precommit for a value. `Ok` means it may, and that the record
    /// (and its file) holds the place before this returns. `Err` means it may not; the record
    /// is unchanged.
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
        if let Err(refusal) = verdict {
            // One line while the height and the reason stay the same.
            if inner.last_logged != Some((height, refusal)) {
                inner.last_logged = Some((height, refusal));
                tracing::warn!(
                    height,
                    round,
                    step = ?step,
                    "not signing: {refusal}. This request gets no signature and the node keeps following \
                     the chain; further refusals for this height and reason are not logged"
                );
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

    /// Silence the record: until `lift_silence`, nothing is signed, whatever is asked. Not
    /// written to the file: a process starts with the silence lifted. Answers whether the
    /// record was not silenced before.
    pub fn silence(&self) -> bool {
        let mut inner = self.lock();
        !std::mem::replace(&mut inner.silenced, true)
    }

    /// Is the record silenced (`silence`)?
    pub fn is_silenced(&self) -> bool {
        self.lock().silenced
    }

    /// Lift the silence. Answers whether the record was silenced and, when it was, whether a
    /// request was refused while the silence lasted (`Lifted`). What the record remembered of
    /// refused requests ends with this call: the next silence starts with nothing refused.
    pub fn lift_silence(&self) -> Lifted {
        let mut inner = self.lock();
        let was_silenced = std::mem::replace(&mut inner.silenced, false);
        let refused = std::mem::replace(&mut inner.refused_while_silenced, false);
        match (was_silenced, refused) {
            (false, _) => Lifted::NotSilenced,
            (true, false) => Lifted::NothingRefused,
            (true, true) => Lifted::Refused,
        }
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
        let mut inner = Inner {
            path: None,
            seat: SEAT,
            height: 12,
            places: vec![
                Place { round: 1, step: Step::Prevote, lock: false, digest: d(1), carried: false },
                Place { round: 0, step: Step::Prevote, lock: false, digest: d(2), carried: false },
            ],
            carried_locks: 0,
            last_logged: None,
            silenced: false,
            refused_while_silenced: false,
        };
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
        let full = Inner {
            path: None,
            seat: SEAT,
            height: 1,
            places,
            carried_locks: 0,
            last_logged: None,
            silenced: false,
            refused_while_silenced: false,
        };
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
}
