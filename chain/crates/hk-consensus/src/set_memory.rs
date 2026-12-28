//! The memory of applied set-change bodies.
//!
//! A validator-set change rides a block as a [`SetChangeCert`]; commit and replay apply it by
//! the rules of `setchange.rs`, and nothing in this module is one of those rules. This module
//! is what a node keeps BESIDE the chain: the set-change bodies it saw apply, each until its
//! window closes. With it a node holds one line of conduct: it does not vote for, propose or
//! queue a certificate whose body it remembers as applied, as long as that certificate would
//! change the validator set again. A body applies once; a change that is wanted a second time
//! gets a new body with a new window and new approvals.
//!
//! What is here:
//!   * [`body_id`]: the name of a body, a hash of its signing bytes under a tag of its own.
//!     It binds the chain id, the change and the window, and it is the same whichever
//!     approvals a certificate carries.
//!   * [`SetMemory`]: body id → `not_after`. Only a body the caller saw APPLY is put in
//!     ([`SetMemory::note_applied`]); an entry leaves when its window has closed
//!     ([`SetMemory::note_height`]). At most [`MAX_APPLIED`] entries are held.
//!   * [`SetMemory::refuses`]: the one rule, pure and total, in block order.
//!   * the file form of `<HOME>/set_memory.bin`: [`SetMemory::encode`], [`SetMemory::decode`],
//!     [`load`], [`store`].
//!   * [`rebuild`]: the pure pass that makes the memory again from a node's own blocks.
//!   * [`SharedSetMemory`]: the handle the node's threads share, with the lock rules.
//!   * [`backoff_rides`]: at which of the heights it proposes at a node carries a queued
//!     certificate.
//!
//! The memory is node-local: a function of the chain AND of what this node has on disk. Two
//! nodes may therefore hold different memories; [`SetMemoryView`] shows where a node's memory
//! starts (`known_from`) and a digest to compare between nodes. A memory that holds less
//! makes the rule decline less, never more: a body that is not remembered is never named.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use hk_crypto::hash::shake256_32;

use crate::context::HkValidatorSet;
use crate::setchange::{SetChange, SetChangeBody, SetChangeCert, MAX_SET_CHANGE_WINDOW};

/// The tag of a body's id. Its own tag: an id is never a signature message of the
/// set-change domain, and no other digest of the node equals it.
const DOM_BODY_ID: &str = "hk/v1/set-memory-body";
/// The tag of the file's check value.
const DOM_CHECK: &str = "hk/v1/set-memory-check";
/// The tag of the digest an operator compares between nodes.
const DOM_DIGEST: &str = "hk/v1/set-memory-digest";

/// The file's name inside a node's home.
pub const FILE_NAME: &str = "set_memory.bin";
/// The first eight bytes of the file.
const MAGIC: &[u8; 8] = b"HKSETMEM";
/// The version of the file form this code writes and reads.
pub const FILE_VERSION: u32 = 1;

// The file, in order: magic (8) ‖ version (u32 LE) ‖ genesis digest (32) ‖ known_from (u64 LE)
// ‖ through (u64 LE) ‖ count (u32 LE) ‖ count × [ body id (32) ‖ not_after (u64 LE) ], the
// entries ascending by id ‖ check value (32) over every byte before it.
const AT_VERSION: usize = 8;
const AT_GENESIS: usize = 12;
const AT_KNOWN_FROM: usize = 44;
const AT_THROUGH: usize = 52;
const AT_COUNT: usize = 60;
const HEADER_LEN: usize = 64;
const ENTRY_LEN: usize = 32 + 8;
const CHECK_LEN: usize = 32;

/// The most entries a memory holds. The window width the operator tools sign
/// ([`MAX_SET_CHANGE_WINDOW`]) bounds how long an entry lives, and every entry is a body that
/// applied with approvals above two thirds, so a running network stays far below this number.
/// The cap stands behind that: when a new entry would pass it, the entry whose window closes
/// first leaves, and [`SetMemoryView::dropped_at_cap`] counts it. For a body that left this
/// way the rule answers as for a body it never saw.
pub const MAX_APPLIED: usize = 4_096;

/// The length of the largest file this code writes: a memory at [`MAX_APPLIED`].
pub const MAX_FILE_LEN: usize = HEADER_LEN + MAX_APPLIED * ENTRY_LEN + CHECK_LEN;

/// The heights [`rebuild`] reads below the tip beyond the widest window the tools sign.
pub const REBUILD_MARGIN: u64 = 1_024;

/// How far below the tip [`rebuild`] starts when no file reaches higher: a body that applied
/// at or below `tip − REBUILD_SPAN` inside a window of at most [`MAX_SET_CHANGE_WINDOW`]
/// blocks has a window that closed at least [`REBUILD_MARGIN`] heights below the tip.
pub const REBUILD_SPAN: u64 = MAX_SET_CHANGE_WINDOW + REBUILD_MARGIN;

/// [`backoff_rides`]: a queued certificate rides at this many heights in a row at which the
/// node proposes.
pub const BACKOFF_RIDES: u64 = 3;
/// [`backoff_rides`]: after those, the certificate is left out at this many heights at which
/// the node proposes.
pub const BACKOFF_RESTS: u64 = 12;

/// The id of a set-change body: `shake256_32` of [`SetChangeBody::signing_bytes`] under a tag
/// of this module. The signing bytes hold the chain id, the change with all its fields and
/// both ends of the window, so two bodies share an id only when an approval of one is an
/// approval of the other. The approvals are no part of it: every certificate of one body has
/// one id. Total on any body.
pub fn body_id(body: &SetChangeBody) -> [u8; 32] {
    shake256_32(DOM_BODY_ID, &[&body.signing_bytes()])
}

/// What [`SetMemory::refuses`] names: the first certificate of the judged list that carries a
/// remembered body and would change the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetReplay {
    /// Its place in the list as it was handed in (block order).
    pub index: usize,
    /// The id of its body ([`body_id`]).
    pub body_id: [u8; 32],
    /// The last height of the body's window. From the next height on commit declines the
    /// certificate and the rule no longer names it.
    pub not_after: u64,
}

/// What an operator reads of a node's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetMemoryView {
    /// The lowest height from which every body that applied is in the memory (1 = from the
    /// first block). Bodies that applied below it are in the memory only where a file or an
    /// earlier pass brought them.
    pub known_from: u64,
    /// The height the memory is complete through.
    pub through: u64,
    /// A pass over this node's blocks is under way; until it ends the rule acts on what the
    /// memory holds.
    pub rebuilding: bool,
    /// How many applied bodies with an open window the memory holds.
    pub applied_open: u64,
    /// A hash over those entries (id and `not_after`, ascending by id, behind their count).
    /// Two nodes whose memories hold the same entries show the same digest; `known_from`,
    /// `through` and the counters are no part of it.
    pub digest: [u8; 32],
    /// How many entries left at the cap ([`MAX_APPLIED`]) in this process and in the passes
    /// it took in.
    pub dropped_at_cap: u64,
}

/// The seat of one root as a block's earlier certificates may have left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seat {
    /// The root holds no seat.
    Out,
    /// The root holds a seat with this voting power.
    In(u64),
}

impl Seat {
    /// The seat after `change`, when the change alters it; `None` when it leaves the seat as
    /// it is. This mirrors what `apply_set_change` does to the subject's seat once the
    /// approvals and the window have passed.
    fn after(self, change: &SetChange) -> Option<Seat> {
        match (change, self) {
            (SetChange::Admit { voting_power, .. }, Seat::Out) => Some(Seat::In(*voting_power)),
            (SetChange::Remove { .. }, Seat::In(_)) => Some(Seat::Out),
            (SetChange::SetPower { voting_power, .. }, Seat::In(held)) if held != *voting_power => {
                Some(Seat::In(*voting_power))
            }
            _ => None,
        }
    }
}

/// How `set` seats `root`: out, or in with a power. A set that names one root on several
/// seats (no certificate makes one) gives every power it holds for the root.
fn seats_of(set: &HkValidatorSet, root: &[u8]) -> Vec<Seat> {
    let mut seats: Vec<Seat> = Vec::new();
    for v in set.iter() {
        if v.root_pk.as_slice() == root {
            let seat = Seat::In(v.voting_power);
            if !seats.contains(&seat) {
                seats.push(seat);
            }
        }
    }
    if seats.is_empty() {
        seats.push(Seat::Out);
    }
    seats
}

/// The memory: the id of every set-change body this node saw apply and whose window is open,
/// with the last height of that window. See the module docs.
///
/// What always holds: `known_from ≥ 1`, `known_from ≤ through + 1`, every entry's `not_after`
/// is at least `through`, and there are at most [`MAX_APPLIED`] entries. No method panics on
/// any input.
#[derive(Clone, Debug)]
pub struct SetMemory {
    /// body id → the body's `not_after`.
    applied: BTreeMap<[u8; 32], u64>,
    known_from: u64,
    through: u64,
    rebuilding: bool,
    dropped_at_cap: u64,
}

impl Default for SetMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl SetMemory {
    /// An empty memory that is complete from the first block: for a node that applies every
    /// block from height 1 itself.
    pub fn new() -> Self {
        Self::from_height(1)
    }

    /// An empty memory that is complete from `first` on: for a node that begins to apply
    /// blocks at `first` (the height above a restored snapshot) and has no file to load.
    /// `known_from` is `first` (at least 1) and `through` the height below it.
    pub fn from_height(first: u64) -> Self {
        let known_from = first.max(1);
        Self { applied: BTreeMap::new(), known_from, through: known_from - 1, rebuilding: false, dropped_at_cap: 0 }
    }

    /// Remember that `body` applied in the block at `height`. To be called ONLY where
    /// `apply_set_change` answered `Ok(Some(_))` for a certificate of this body, on a live
    /// commit and at replay alike: a body that commit declined or took as a no-op is never
    /// put in, so nothing a proposer merely carries enters the memory. Noting a body twice
    /// changes nothing. A body whose window is closed at `height`, or at the height the
    /// memory is complete through, is not kept.
    pub fn note_applied(&mut self, height: u64, body: &SetChangeBody) {
        if body.not_after >= height.max(self.through) {
            self.applied.insert(body_id(body), body.not_after);
            self.keep_to_cap();
        }
        self.expire(height);
    }

    /// The memory is complete through `height`: every block up to it has been handed to
    /// [`Self::note_applied`] where a body applied. Entries whose window closed below
    /// `height` leave (an entry stays through the last height of its window). A height below
    /// the one already reached changes nothing.
    pub fn note_height(&mut self, height: u64) {
        if height > self.through {
            self.through = height;
        }
        self.expire(self.through);
    }

    /// One block: every body that applied in it, then the height itself.
    pub fn fold_block(&mut self, height: u64, applied: &[SetChangeBody]) {
        for body in applied {
            self.note_applied(height, body);
        }
        self.note_height(height);
    }

    /// Whether the memory holds `body` as applied with an open window.
    pub fn remembers(&self, body: &SetChangeBody) -> bool {
        self.applied.contains_key(&body_id(body))
    }

    /// THE RULE. `certs` are the set-change certificates of one block (or of one batch a
    /// node is about to propose, or the one certificate at the RPC door) in block order,
    /// `height` is the height that block would commit at and `set` the validator set this
    /// node holds for that height. The answer names the first certificate that carries a
    /// REMEMBERED body and WOULD CHANGE the set; `None` when there is none.
    ///
    /// A certificate outside its window at `height` is passed over: commit declines it, so it
    /// changes nothing and it is no earlier certificate for the ones behind it.
    ///
    /// "Would change", per kind of body, judged on the seat of the body's subject root:
    ///   * `Admit`: the root holds no seat (commit would seat it).
    ///   * `Remove`: the root holds a seat (commit would unseat it).
    ///   * `SetPower`: the root holds a seat at another voting power (commit would set it). A
    ///     root without a seat is declined at commit: no change.
    /// In every other case commit takes the certificate as a no-op, and so does the rule: a
    /// remembered body that would change nothing is not named.
    ///
    /// Block order: commit applies a block's certificates one after another, each against
    /// the set the earlier ones left. The rule checks no approval, so for an earlier
    /// certificate about the same root it cannot know whether commit applies or declines it;
    /// it holds both outcomes. A remembered body is named when it would change the seat in
    /// ANY state the earlier certificates of the list can have left it in. Certificates about
    /// other roots never alter that seat.
    ///
    /// Where commit would decline a certificate for a reason outside its subject's seat (its
    /// approvals, an operational key that collides with a seated address, the removal of the
    /// last seat), the rule still answers by the seat alone and may name it; such a
    /// certificate changes nothing in a block, and a node that builds a block leaves it out.
    ///
    /// Pure and total: no signature is checked, no lock is taken, nothing is written, and no
    /// input makes it panic (an empty list, an empty set, any body, any height).
    pub fn refuses(&self, set: &HkValidatorSet, height: u64, certs: &[SetChangeCert]) -> Option<SetReplay> {
        if self.applied.is_empty() {
            return None;
        }
        // Per subject root: every state the earlier certificates of the list may have left
        // its seat in. One certificate adds at most one state.
        let mut seats: BTreeMap<&[u8], Vec<Seat>> = BTreeMap::new();
        for (index, cert) in certs.iter().enumerate() {
            if !cert.in_window(height) {
                continue;
            }
            let root = cert.body.subject_root();
            let states = seats.entry(root).or_insert_with(|| seats_of(set, root));
            let reached = states.iter().find_map(|seat| seat.after(&cert.body.change));
            let Some(next) = reached else { continue };
            let id = body_id(&cert.body);
            if let Some(not_after) = self.applied.get(&id) {
                return Some(SetReplay { index, body_id: id, not_after: *not_after });
            }
            if !states.contains(&next) {
                states.push(next);
            }
        }
        None
    }

    /// The operator's view.
    pub fn view(&self) -> SetMemoryView {
        SetMemoryView {
            known_from: self.known_from,
            through: self.through,
            rebuilding: self.rebuilding,
            applied_open: self.applied.len() as u64,
            digest: self.digest(),
            dropped_at_cap: self.dropped_at_cap,
        }
    }

    /// The digest of the entries: `shake256_32` under a tag of its own over the count (u64
    /// LE) and then, ascending by id, each entry's id and `not_after` (u64 LE). The order in
    /// which the bodies were noted plays no part.
    pub fn digest(&self) -> [u8; 32] {
        let mut flat = Vec::with_capacity(8 + self.applied.len() * ENTRY_LEN);
        flat.extend_from_slice(&(self.applied.len() as u64).to_le_bytes());
        for (id, not_after) in &self.applied {
            flat.extend_from_slice(id);
            flat.extend_from_slice(&not_after.to_le_bytes());
        }
        shake256_32(DOM_DIGEST, &[&flat])
    }

    /// Mark that a pass over this node's blocks is under way ([`SetMemoryView::rebuilding`]).
    pub fn set_rebuilding(&mut self, on: bool) {
        self.rebuilding = on;
    }

    /// Take in the memory a pass made ([`Rebuilt::memory`]) and end the `rebuilding` mark.
    /// Every entry of `rebuilt` whose window is open at this memory's height is added
    /// (adding an entry twice changes nothing). When the two complete ranges meet or
    /// overlap, this memory is complete over both: `known_from` becomes the lower of the
    /// two and `through` the higher. When they do not meet, `known_from` and `through`
    /// stay, and the added entries are simply more that the rule knows.
    pub fn absorb(&mut self, rebuilt: &SetMemory) {
        for (id, not_after) in &rebuilt.applied {
            self.applied.insert(*id, *not_after);
        }
        let meets = rebuilt.known_from <= self.through.saturating_add(1)
            && self.known_from <= rebuilt.through.saturating_add(1);
        if meets {
            self.known_from = self.known_from.min(rebuilt.known_from);
            self.through = self.through.max(rebuilt.through);
        }
        self.expire(self.through);
        self.keep_to_cap();
        self.dropped_at_cap = self.dropped_at_cap.saturating_add(rebuilt.dropped_at_cap);
        self.rebuilding = false;
    }

    /// The file form (the layout is beside the constants above) for the network whose
    /// genesis digest is `genesis_digest`. Pure; equal memories give equal bytes.
    pub fn encode(&self, genesis_digest: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.applied.len() * ENTRY_LEN + CHECK_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FILE_VERSION.to_le_bytes());
        out.extend_from_slice(genesis_digest);
        out.extend_from_slice(&self.known_from.to_le_bytes());
        out.extend_from_slice(&self.through.to_le_bytes());
        out.extend_from_slice(&(self.applied.len() as u32).to_le_bytes());
        for (id, not_after) in &self.applied {
            out.extend_from_slice(id);
            out.extend_from_slice(&not_after.to_le_bytes());
        }
        let check = shake256_32(DOM_CHECK, &[&out]);
        out.extend_from_slice(&check);
        out
    }

    /// Read the file form. Pure and total on any bytes: the answer is a memory or the reason
    /// the bytes are not one for this network. Only bytes that [`Self::encode`] can have
    /// written for `genesis_digest` are taken.
    pub fn decode(bytes: &[u8], genesis_digest: &[u8; 32]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN + CHECK_LEN {
            return Err(DecodeError::Short(bytes.len()));
        }
        let (body, check) = bytes.split_at(bytes.len() - CHECK_LEN);
        if body.get(..AT_VERSION) != Some(MAGIC.as_slice()) {
            return Err(DecodeError::Magic);
        }
        let version = u32_at(body, AT_VERSION).ok_or(DecodeError::Short(bytes.len()))?;
        if version != FILE_VERSION {
            return Err(DecodeError::Version(version));
        }
        if shake256_32(DOM_CHECK, &[body]).as_slice() != check {
            return Err(DecodeError::Check);
        }
        if body.get(AT_GENESIS..AT_KNOWN_FROM) != Some(genesis_digest.as_slice()) {
            return Err(DecodeError::OtherNetwork);
        }
        let known_from = u64_at(body, AT_KNOWN_FROM).ok_or(DecodeError::Short(bytes.len()))?;
        let through = u64_at(body, AT_THROUGH).ok_or(DecodeError::Short(bytes.len()))?;
        let count = u32_at(body, AT_COUNT).ok_or(DecodeError::Short(bytes.len()))? as usize;
        if count > MAX_APPLIED {
            return Err(DecodeError::Count(count));
        }
        if body.len() != HEADER_LEN + count * ENTRY_LEN {
            return Err(DecodeError::Length);
        }
        if known_from == 0 || known_from > through.saturating_add(1) {
            return Err(DecodeError::Heights);
        }
        let mut applied: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut last: Option<[u8; 32]> = None;
        let entries = body.get(HEADER_LEN..).unwrap_or(&[]);
        for raw in entries.chunks_exact(ENTRY_LEN) {
            let id: [u8; 32] = raw.get(..32).and_then(|s| s.try_into().ok()).ok_or(DecodeError::Length)?;
            let not_after = u64_at(raw, 32).ok_or(DecodeError::Length)?;
            if let Some(before) = last {
                if id <= before {
                    return Err(DecodeError::Order);
                }
            }
            if not_after < through {
                return Err(DecodeError::Closed);
            }
            applied.insert(id, not_after);
            last = Some(id);
        }
        Ok(Self { applied, known_from, through, rebuilding: false, dropped_at_cap: 0 })
    }

    /// Entries whose window closed below `height` leave.
    fn expire(&mut self, height: u64) {
        self.applied.retain(|_, not_after| *not_after >= height);
    }

    /// Hold at most [`MAX_APPLIED`] entries: the entry whose window closes first leaves
    /// first (among equal windows the lowest id), and each one that leaves is counted. Which
    /// entries stay does not depend on the order they came in.
    fn keep_to_cap(&mut self) {
        while self.applied.len() > MAX_APPLIED {
            let first_to_close = self.applied.iter().min_by_key(|(id, not_after)| (**not_after, **id)).map(|(id, _)| *id);
            let Some(id) = first_to_close else { break };
            self.applied.remove(&id);
            self.dropped_at_cap = self.dropped_at_cap.saturating_add(1);
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}

/// Why bytes are not a memory file of this network ([`SetMemory::decode`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than an empty memory's file (the length found).
    Short(usize),
    /// The first eight bytes are not this file's magic.
    Magic,
    /// A version this code does not read (the version found).
    Version(u32),
    /// The check value does not match the content.
    Check,
    /// The file carries another genesis digest.
    OtherNetwork,
    /// It names more entries than a memory holds (the count found).
    Count(usize),
    /// Its length does not fit the entries it names.
    Length,
    /// `known_from` and `through` do not fit each other.
    Heights,
    /// The entries are not ascending by id.
    Order,
    /// It holds an entry whose window closed below the file's own height.
    Closed,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Short(len) => write!(f, "it is {len} bytes, shorter than an empty memory"),
            DecodeError::Magic => write!(f, "it does not start as a set memory of this format"),
            DecodeError::Version(v) => write!(f, "it has version {v}; this node reads version {FILE_VERSION}"),
            DecodeError::Check => write!(f, "its check value does not match its content"),
            DecodeError::OtherNetwork => write!(f, "it belongs to another network"),
            DecodeError::Count(n) => write!(f, "it names {n} entries; a memory holds at most {MAX_APPLIED}"),
            DecodeError::Length => write!(f, "its length does not fit the entries it names"),
            DecodeError::Heights => write!(f, "its two heights do not fit each other"),
            DecodeError::Order => write!(f, "its entries are not in ascending order"),
            DecodeError::Closed => write!(f, "it holds an entry whose window closed below its own height"),
        }
    }
}

/// The answer of [`load`] when it brings no memory: the node goes on as with no file, and
/// this is the reason. Never a reason to refuse a start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoFile {
    /// Nothing stands at the path.
    Absent,
    /// What stands at the path is not a regular file.
    NotAFile,
    /// The file is longer than any memory file (its length).
    TooLarge(u64),
    /// The file could not be read (the system's text).
    Unreadable(String),
    /// The bytes are not a memory of this network.
    Unusable(DecodeError),
}

impl std::fmt::Display for NoFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoFile::Absent => write!(f, "there is no file"),
            NoFile::NotAFile => write!(f, "its path does not lead to a regular file"),
            NoFile::TooLarge(len) => write!(f, "it is {len} bytes; the longest memory file is {MAX_FILE_LEN}"),
            NoFile::Unreadable(why) => write!(f, "it cannot be read: {why}"),
            NoFile::Unusable(why) => write!(f, "it cannot be used: {why}"),
        }
    }
}

/// Read the memory file at `path` for the network with `genesis_digest`. Every way this can
/// go wrong is an `Err(NoFile)` with the reason as a value: the caller logs it and goes on
/// with what it has. What stands at the path is looked at before a byte is read, so an entry
/// that is no regular file, or one longer than [`MAX_FILE_LEN`], is answered without reading.
pub fn load(path: &Path, genesis_digest: &[u8; 32]) -> Result<SetMemory, NoFile> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(NoFile::Absent),
        Err(e) => return Err(NoFile::Unreadable(e.to_string())),
        Ok(_) => {}
    }
    let entry = std::fs::metadata(path).map_err(|e| NoFile::Unreadable(e.to_string()))?;
    if !entry.is_file() {
        return Err(NoFile::NotAFile);
    }
    if entry.len() > MAX_FILE_LEN as u64 {
        return Err(NoFile::TooLarge(entry.len()));
    }
    let bytes = std::fs::read(path).map_err(|e| NoFile::Unreadable(e.to_string()))?;
    SetMemory::decode(&bytes, genesis_digest).map_err(NoFile::Unusable)
}

/// Write encoded bytes to `path` through `hk_crypto::fsutil::write_atomic`: after a sudden stop
/// the path holds the file as it was or the new one, never a part of one. The parent
/// directory must exist. A caller that shares the memory between threads encodes under the
/// memory's lock and calls this after it let the lock go ([`SharedSetMemory::stamp`]).
pub fn store(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    hk_crypto::fsutil::write_atomic(path, bytes)
}

/// A stretch of heights [`rebuild`] found no block for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hole {
    /// The lowest height of the stretch.
    pub first: u64,
    /// The highest height of the stretch; the memory is complete from the height above it.
    pub last: u64,
}

/// The result of [`rebuild`].
#[derive(Clone, Debug)]
pub struct Rebuilt {
    /// The memory the pass made. Its `known_from` is the height above the last hole, or
    /// where the pass could first vouch for when there is none.
    pub memory: SetMemory,
    /// The pass folded the heights above this one ([`rebuild_start`]).
    pub from: u64,
    /// The height the pass ran to.
    pub tip: u64,
    /// How many blocks were folded.
    pub folded: u64,
    /// How many heights between `from` and `tip` had no block.
    pub missing: u64,
    /// The last stretch without blocks, when there is one. A value for the caller to
    /// report, never an error: the pass always ends with a memory.
    pub hole: Option<Hole>,
}

/// The height above which [`rebuild`] folds blocks: the higher of the file's `through` (0
/// without a file) and `tip − REBUILD_SPAN`.
pub fn rebuild_start(file_through: Option<u64>, tip: u64) -> u64 {
    tip.saturating_sub(REBUILD_SPAN).max(file_through.unwrap_or(0))
}

/// THE PASS: make the memory again from a node's own blocks. Pure: it reads what it is
/// handed and touches no file and no lock.
///
/// `file` is the memory [`load`] brought, if any; `tip` the height to run to; `blocks` yields,
/// ascending by height, `(height, the bodies that APPLIED in that block)` for every block
/// the node has. "Applied" means what [`SetMemory::note_applied`] asks: the bodies of the
/// certificates for which commit's own function answered `Ok(Some(_))` at that height, in
/// block order. A block the node does not have is simply not yielded.
///
/// The pass folds the heights `from + 1 ..= tip`, `from` being [`rebuild_start`]:
///   * a file that reaches `tip − REBUILD_SPAN` or higher is the base, and the result keeps
///     the file's `known_from`;
///   * a file that ends lower gives its entries with an open window, and the result is
///     complete from `tip − REBUILD_SPAN + 1`;
///   * without a file the result is complete from `tip − REBUILD_SPAN + 1`, or from height 1
///     when the tip lies below the span.
/// An item at or below `from`, or one that does not ascend, is passed over; one above `tip`
/// ends the pass. A stretch of the range without blocks sets `known_from` to the height
/// above it and is reported in [`Rebuilt::hole`]; what was folded below the stretch stays in
/// the memory. No input makes the pass panic.
///
/// The memory a node runs on is not touched by the pass: the caller takes the result in
/// with [`SetMemory::absorb`] when the pass has ended, and until then the rule acts on what
/// the running memory holds. A file whose `known_from` shows that it is itself incomplete is
/// loaded as the running memory and NOT handed in here as `file`: the pass then runs from
/// the span and its result is absorbed.
pub fn rebuild<I>(file: Option<SetMemory>, tip: u64, blocks: I) -> Rebuilt
where
    I: IntoIterator<Item = (u64, Vec<SetChangeBody>)>,
{
    let bound = tip.saturating_sub(REBUILD_SPAN);
    let (mut memory, from) = match file {
        Some(base) if base.through >= bound => {
            let from = base.through;
            (base, from)
        }
        Some(mut older) => {
            older.known_from = bound.saturating_add(1);
            older.note_height(bound);
            (older, bound)
        }
        None => (SetMemory::from_height(bound.saturating_add(1)), bound),
    };
    let mut folded: u64 = 0;
    let mut missing: u64 = 0;
    let mut hole: Option<Hole> = None;
    // The next height the range needs; `from < tip` whenever the range holds a height.
    let mut expected = from.saturating_add(1);
    let mut complete = from >= tip;
    if !complete {
        for (height, applied) in blocks {
            if height < expected {
                continue;
            }
            if height > tip {
                break;
            }
            if height > expected {
                missing = missing.saturating_add(height - expected);
                hole = Some(Hole { first: expected, last: height - 1 });
                memory.known_from = height;
            }
            memory.fold_block(height, &applied);
            folded = folded.saturating_add(1);
            if height == tip {
                complete = true;
                break;
            }
            expected = height + 1;
        }
    }
    if !complete {
        // The blocks ended below the tip: the heights `expected ..= tip` have none.
        missing = missing.saturating_add(tip.saturating_sub(expected).saturating_add(1));
        hole = Some(Hole { first: expected, last: tip });
        memory.known_from = tip.saturating_add(1);
        memory.note_height(tip);
    }
    Rebuilt { memory, from, tip, folded, missing, hole }
}

/// The memory as the node's threads share it: the consensus thread (vote, propose, commit),
/// the RPC threads (the door, the operator's view) and the thread of the pass.
///
/// The lock rules, kept by every method here:
///   * the lock is poison-tolerant: a thread that ended while it held the lock does not take
///     the memory away from the others;
///   * the lock is never held across a file write: [`Self::stamp`] encodes under the lock,
///     lets it go and writes then;
///   * the order is validators, then memory: a caller that needs the validator set takes it
///     (or clones it out of its own lock) first and calls in here after. No method here
///     takes another lock or calls back into the caller, so the memory's lock is always the
///     innermost one.
#[derive(Clone, Debug)]
pub struct SharedSetMemory {
    inner: Arc<Mutex<SetMemory>>,
}

impl Default for SharedSetMemory {
    fn default() -> Self {
        Self::new(SetMemory::new())
    }
}

impl SharedSetMemory {
    pub fn new(memory: SetMemory) -> Self {
        Self { inner: Arc::new(Mutex::new(memory)) }
    }

    fn lock(&self) -> MutexGuard<'_, SetMemory> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Put `memory` in place of the one held (a loaded file at start).
    pub fn install(&self, memory: SetMemory) {
        *self.lock() = memory;
    }

    /// A copy of the memory as it stands.
    pub fn copy(&self) -> SetMemory {
        self.lock().clone()
    }

    /// [`SetMemory::note_applied`].
    pub fn note_applied(&self, height: u64, body: &SetChangeBody) {
        self.lock().note_applied(height, body);
    }

    /// [`SetMemory::note_height`].
    pub fn note_height(&self, height: u64) {
        self.lock().note_height(height);
    }

    /// [`SetMemory::refuses`], the same rule with the same inputs at the vote, at the propose
    /// queue and at the RPC door.
    pub fn refuses(&self, set: &HkValidatorSet, height: u64, certs: &[SetChangeCert]) -> Option<SetReplay> {
        self.lock().refuses(set, height, certs)
    }

    /// [`SetMemory::view`].
    pub fn view(&self) -> SetMemoryView {
        self.lock().view()
    }

    /// [`SetMemory::set_rebuilding`].
    pub fn set_rebuilding(&self, on: bool) {
        self.lock().set_rebuilding(on);
    }

    /// [`SetMemory::absorb`]: take in what a pass made.
    pub fn absorb(&self, rebuilt: &SetMemory) {
        self.lock().absorb(rebuilt);
    }

    /// The file's bytes with the memory complete through `height` ([`SetMemory::note_height`],
    /// then [`SetMemory::encode`]), made under the lock; the lock is free when this returns.
    pub fn stamped_bytes(&self, genesis_digest: &[u8; 32], height: u64) -> Vec<u8> {
        let mut memory = self.lock();
        memory.note_height(height);
        memory.encode(genesis_digest)
    }

    /// Stamp the file: the memory complete through `height`, written to `path` through
    /// [`store`] after the lock is let go. An `Err` is the write's own; the memory in the
    /// process stands as stamped either way, and the node goes on.
    pub fn stamp(&self, path: &Path, genesis_digest: &[u8; 32], height: u64) -> std::io::Result<()> {
        let bytes = self.stamped_bytes(genesis_digest, height);
        store(path, &bytes)
    }
}

/// THE BACK-OFF, as a pure function. A set-change certificate stays in a node's queue until
/// the node sees it committed. `own_proposals` counts, for one queued certificate, the
/// heights at which this node has built a proposal since the certificate could first ride (a
/// height counts once, however many proposals the node builds at it); at each of them the
/// node's proposals either carried the certificate or left it out by this function (0 before
/// the first). The count ends with the certificate's stay in the queue. The answer says
/// whether the proposals of the NEXT such height carry it: [`BACKOFF_RIDES`] heights in a row
/// carry it, the next [`BACKOFF_RESTS`] leave it out, and so on. A certificate that the other
/// seats do not vote for thereby costs this node at most `BACKOFF_RIDES` of every
/// `BACKOFF_RIDES + BACKOFF_RESTS` heights it proposes at, and it is never dropped by this
/// function.
pub fn backoff_rides(own_proposals: u64) -> bool {
    own_proposals % (BACKOFF_RIDES + BACKOFF_RESTS) < BACKOFF_RIDES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::HkValidator;
    use crate::hashsig_scheme::HkPub;
    use crate::setchange::{apply_set_change, Approval};
    use hk_crypto::slhdsa_adapter::{RootSecret, ROOT_PK_LEN};
    use std::path::PathBuf;

    const CHAIN: &str = "hashkinetics-test-1";
    const GENESIS: [u8; 32] = [0x11; 32];

    fn root(n: u8) -> Vec<u8> {
        vec![n; ROOT_PK_LEN]
    }

    fn key(n: u8) -> HkPub {
        HkPub(vec![n; 60])
    }

    /// A set of `(root number, voting power)` seats.
    fn seats(list: &[(u8, u64)]) -> HkValidatorSet {
        HkValidatorSet::new(list.iter().map(|(n, held)| HkValidator::new(root(*n), key(*n), *held)))
    }

    fn admit(n: u8, voting_power: u64) -> SetChange {
        SetChange::Admit { root_pk: root(n), public_key: key(n), voting_power }
    }

    fn remove(n: u8) -> SetChange {
        SetChange::Remove { root_pk: root(n) }
    }

    fn set_power(n: u8, voting_power: u64) -> SetChange {
        SetChange::SetPower { root_pk: root(n), voting_power }
    }

    fn body(change: SetChange, not_before: u64, not_after: u64) -> SetChangeBody {
        SetChangeBody { chain_id: CHAIN.into(), change, not_before, not_after }
    }

    /// A certificate of `body`. The rule reads no approval, so most tests carry none.
    fn cert(body: &SetChangeBody) -> SetChangeCert {
        SetChangeCert { body: body.clone(), approvals: Vec::new() }
    }

    /// The rule's answer when it names the certificate at `index`, which carries `body`.
    fn names(index: usize, body: &SetChangeBody) -> Option<SetReplay> {
        Some(SetReplay { index, body_id: body_id(body), not_after: body.not_after })
    }

    /// A memory, complete from the first block, in which `bodies` applied at `height`.
    fn remembering(height: u64, bodies: &[&SetChangeBody]) -> SetMemory {
        let mut memory = SetMemory::new();
        for body in bodies {
            memory.note_applied(height, body);
        }
        memory
    }

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("hk_set_memory_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // SLH-DSA operations allocate large arrays: the one test that signs runs on a generous stack.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    /// The window bounds the rule and the entry alike.
    /// Caught mutant: leave the window test out of `refuses` and the two heights outside the
    /// window are named; expire at `not_after` instead of above it and the entry is gone one
    /// height early.
    #[test]
    fn an_applied_body_is_named_while_its_window_is_open_and_not_once_it_closed() {
        // The body seated root 9 at height 150; the root has left the set since.
        let applied = body(admit(9, 1), 100, 200);
        let set = seats(&[(1, 4), (2, 4)]);
        let certs = [cert(&applied)];
        let mut memory = remembering(150, &[&applied]);

        for height in [151, 199, 200] {
            assert_eq!(memory.refuses(&set, height, &certs), names(0, &applied), "height {height}");
        }
        // Outside the window commit declines the certificate; the rule passes it over.
        assert_eq!(memory.refuses(&set, 99, &certs), None);
        assert_eq!(memory.refuses(&set, 201, &certs), None);
        // A body that never applied is not named, whatever it asks for.
        let never = body(admit(9, 1), 100, 201);
        assert!(!memory.remembers(&never));
        assert_eq!(memory.refuses(&set, 150, &[cert(&never)]), None);

        // The entry stays through the last height of its window and leaves with the next.
        memory.note_height(200);
        assert!(memory.remembers(&applied));
        assert_eq!(memory.view().applied_open, 1);
        assert_eq!(memory.refuses(&set, 200, &certs), names(0, &applied));
        memory.note_height(201);
        assert!(!memory.remembers(&applied));
        assert_eq!(memory.view().applied_open, 0);
        assert_eq!(memory.refuses(&set, 200, &certs), None);

        // A body whose window is closed where it is noted is not kept.
        let mut late = SetMemory::new();
        late.note_applied(201, &applied);
        assert_eq!(late.view().applied_open, 0);
        let mut ahead = SetMemory::new();
        ahead.note_height(500);
        ahead.note_applied(150, &applied);
        assert_eq!(ahead.view().applied_open, 0);
    }

    /// Caught mutant: hash the whole certificate instead of the body and the first assertion
    /// fails; leave the window or the chain id out of the id and a later one does.
    #[test]
    fn the_id_of_a_body_is_the_same_under_any_approvals_and_binds_all_of_the_body() {
        let b = body(admit(9, 1), 100, 200);
        let approval = |n: u8| Approval { root_pk: root(n), root_sig: vec![n; 8] };
        let none = cert(&b);
        let two = SetChangeCert { body: b.clone(), approvals: vec![approval(1), approval(2)] };
        let three = SetChangeCert { body: b.clone(), approvals: vec![approval(3), approval(1), approval(2)] };
        assert_eq!(body_id(&none.body), body_id(&two.body));
        assert_eq!(body_id(&two.body), body_id(&three.body));
        // So the rule names every certificate of a remembered body.
        let memory = remembering(150, &[&b]);
        let set = seats(&[(1, 4), (2, 4), (3, 4)]);
        for c in [&none, &two, &three] {
            assert_eq!(memory.refuses(&set, 160, std::slice::from_ref(c)), names(0, &b));
        }

        // Another window, another network, another kind, another power: another id each.
        let id = body_id(&b);
        assert_ne!(id, body_id(&body(admit(9, 1), 100, 201)));
        assert_ne!(id, body_id(&body(admit(9, 1), 99, 200)));
        assert_ne!(id, body_id(&body(admit(9, 2), 100, 200)));
        assert_ne!(id, body_id(&body(admit(8, 1), 100, 200)));
        assert_ne!(id, body_id(&body(remove(9), 100, 200)));
        assert_ne!(id, body_id(&body(set_power(9, 1), 100, 200)));
        let mut elsewhere = b.clone();
        elsewhere.chain_id = "hashkinetics-test-2".into();
        assert_ne!(id, body_id(&elsewhere));
        // The id has a tag of this module: the signing bytes hashed under the set-change tag
        // give another value.
        assert_ne!(id, shake256_32("hk/v1/set-change", &[&b.signing_bytes()]));
    }

    /// Caught mutant: name a certificate by its id alone and every assertion here fails.
    #[test]
    fn a_remembered_body_that_would_change_nothing_is_not_named() {
        let seated = seats(&[(1, 4), (2, 4), (9, 3)]);
        let unseated = seats(&[(1, 4), (2, 4)]);

        // Right after it applied, the set holds what the body asked for.
        let a = body(admit(9, 3), 100, 200);
        assert_eq!(remembering(120, &[&a]).refuses(&seated, 121, &[cert(&a)]), None);
        let r = body(remove(9), 100, 200);
        assert_eq!(remembering(120, &[&r]).refuses(&unseated, 121, &[cert(&r)]), None);
        let p = body(set_power(9, 3), 100, 200);
        assert_eq!(remembering(120, &[&p]).refuses(&seated, 121, &[cert(&p)]), None);
        // A SetPower for a root without a seat is declined at commit: no change either.
        assert_eq!(remembering(120, &[&p]).refuses(&unseated, 121, &[cert(&p)]), None);
        // All three remembered, all three carried, nothing to change.
        let all = remembering(120, &[&a, &p]);
        assert_eq!(all.refuses(&seated, 121, &[cert(&a), cert(&p), cert(&a)]), None);
    }

    /// What "would change" means for each kind of body.
    /// Caught mutant: swap or drop an arm of `Seat::after` and the matching block fails.
    #[test]
    fn each_kind_of_body_is_named_exactly_when_it_would_change_the_seat() {
        let at_3 = seats(&[(1, 4), (2, 4), (9, 3)]);
        let at_5 = seats(&[(1, 4), (2, 4), (9, 5)]);
        let unseated = seats(&[(1, 4), (2, 4)]);

        // Admit: named while the root holds no seat.
        let a = body(admit(9, 3), 100, 200);
        let memory = remembering(120, &[&a]);
        assert_eq!(memory.refuses(&unseated, 150, &[cert(&a)]), names(0, &a));
        assert_eq!(memory.refuses(&at_3, 150, &[cert(&a)]), None);
        assert_eq!(memory.refuses(&at_5, 150, &[cert(&a)]), None);

        // Remove: named while the root holds a seat, at any power.
        let r = body(remove(9), 100, 200);
        let memory = remembering(120, &[&r]);
        assert_eq!(memory.refuses(&at_3, 150, &[cert(&r)]), names(0, &r));
        assert_eq!(memory.refuses(&at_5, 150, &[cert(&r)]), names(0, &r));
        assert_eq!(memory.refuses(&unseated, 150, &[cert(&r)]), None);

        // SetPower: named while the root holds a seat at another power.
        let p = body(set_power(9, 3), 100, 200);
        let memory = remembering(120, &[&p]);
        assert_eq!(memory.refuses(&at_5, 150, &[cert(&p)]), names(0, &p));
        assert_eq!(memory.refuses(&at_3, 150, &[cert(&p)]), None);
        assert_eq!(memory.refuses(&unseated, 150, &[cert(&p)]), None);

        // One kind does not stand for another on the same root: with only the Admit
        // remembered, a Remove and a SetPower of that root are bodies the node never saw.
        let memory = remembering(120, &[&a]);
        assert_eq!(memory.refuses(&at_3, 150, &[cert(&r)]), None);
        assert_eq!(memory.refuses(&at_5, 150, &[cert(&p)]), None);
        // And a body about another root is judged on that root's seat.
        let other = body(remove(2), 100, 200);
        let memory = remembering(120, &[&other]);
        assert_eq!(memory.refuses(&at_3, 150, &[cert(&other)]), names(0, &other));
        assert_eq!(memory.refuses(&seats(&[(1, 4), (9, 3)]), 150, &[cert(&other)]), None);
    }

    /// Commit applies a block's certificates one after another; the rule follows that order
    /// and holds both outcomes of an earlier certificate about the same root.
    /// Caught mutant: judge every certificate against the set before the block only and the
    /// `names(1, ..)` assertions fail; count a certificate outside its window as an earlier
    /// one and the `closed` assertion fails.
    #[test]
    fn the_certificates_of_one_block_are_judged_in_block_order() {
        let with_9 = seats(&[(1, 4), (2, 4), (9, 3)]);
        let without_9 = seats(&[(1, 4), (2, 4)]);
        let a = body(admit(9, 3), 100, 200);
        let memory = remembering(120, &[&a]);

        // Two certificates of one remembered body: the first that would change the set is
        // named; while the root is seated neither changes anything.
        assert_eq!(memory.refuses(&without_9, 150, &[cert(&a), cert(&a)]), names(0, &a));
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&a), cert(&a)]), None);
        // Two certificates of one body that never applied ride one block: the first applies
        // there, the second is a no-op behind it, and the memory learns the body at commit.
        let fresh = body(admit(9, 3), 100, 201);
        assert_eq!(memory.refuses(&without_9, 150, &[cert(&fresh), cert(&fresh)]), None);
        let mut after = memory.clone();
        after.note_applied(150, &fresh);
        after.note_applied(150, &fresh);
        assert_eq!(after.view().applied_open, 2);

        // A Remove of the root earlier in the block: behind it the remembered Admit would
        // seat the root again, although alone it is a no-op.
        let r = body(remove(9), 100, 200);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&r), cert(&a)]), names(1, &a));
        // The other way round the Admit is a no-op at its place.
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&a), cert(&r)]), None);
        // An earlier Remove whose window is closed at this height is declined at commit.
        let closed = body(remove(9), 100, 149);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&closed), cert(&a)]), None);
        // An earlier certificate about another root leaves this root's seat alone.
        let other = body(remove(2), 100, 200);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&other), cert(&a)]), None);
        assert_eq!(memory.refuses(&without_9, 150, &[cert(&other), cert(&a)]), names(1, &a));
        // An earlier Admit of the root under another body may be declined at commit (the
        // rule reads no approval): the remembered one behind it is still named.
        assert_eq!(memory.refuses(&without_9, 150, &[cert(&fresh), cert(&a)]), names(1, &a));

        // SetPower: an earlier re-weight makes the remembered one count.
        let to_3 = body(set_power(9, 3), 100, 200);
        let to_5 = body(set_power(9, 5), 100, 200);
        let memory = remembering(120, &[&to_3]);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&to_3)]), None);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&to_5), cert(&to_3)]), names(1, &to_3));
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&to_3), cert(&to_5)]), None);
        // Remove, a new Admit and the remembered re-weight: the seat may stand at any of
        // three states when the last one is reached, and one of them differs.
        let again = body(admit(9, 7), 100, 200);
        assert_eq!(memory.refuses(&with_9, 150, &[cert(&r), cert(&again), cert(&to_3)]), names(2, &to_3));
    }

    /// Caught mutant: let the cap drop the newest entry, or not count, and the assertions on
    /// which bodies stay and on the counter fail.
    #[test]
    fn the_memory_is_capped_and_counts_what_leaves_at_the_cap() {
        let over = 5usize;
        let bodies: Vec<SetChangeBody> =
            (0..(MAX_APPLIED + over) as u64).map(|i| body(admit(9, 1), 100, 10_000 + i)).collect();
        let mut up = SetMemory::new();
        for b in &bodies {
            up.note_applied(150, b);
        }
        let mut down = SetMemory::new();
        for b in bodies.iter().rev() {
            down.note_applied(150, b);
        }
        // Whatever the order: the windows that close first left, each one counted.
        for memory in [&up, &down] {
            let view = memory.view();
            assert_eq!(view.applied_open, MAX_APPLIED as u64);
            assert_eq!(view.dropped_at_cap, over as u64);
            assert!(bodies[..over].iter().all(|b| !memory.remembers(b)));
            assert!(bodies[over..].iter().all(|b| memory.remembers(b)));
        }
        assert_eq!(up.digest(), down.digest());
        assert_eq!(up.encode(&GENESIS), down.encode(&GENESIS));

        // For a body that left at the cap the rule answers as for one it never saw.
        let set = seats(&[(1, 4)]);
        assert_eq!(up.refuses(&set, 150, &[cert(&bodies[0])]), None);
        assert_eq!(up.refuses(&set, 150, &[cert(&bodies[over])]), names(0, &bodies[over]));

        // A full memory and a body whose window closes before all it holds: that one leaves.
        let older = body(admit(9, 1), 100, 9_000);
        up.note_applied(150, &older);
        assert!(!up.remembers(&older));
        assert_eq!(up.view().applied_open, MAX_APPLIED as u64);
        assert_eq!(up.view().dropped_at_cap, over as u64 + 1);

        // A full memory has the longest file, and it reads back.
        let bytes = up.encode(&GENESIS);
        assert_eq!(bytes.len(), MAX_FILE_LEN);
        assert_eq!(SetMemory::decode(&bytes, &GENESIS).map(|m| m.digest()), Ok(up.digest()));
    }

    /// A memory with three entries, complete through height 160.
    fn sample() -> SetMemory {
        let mut memory = SetMemory::new();
        memory.note_applied(120, &body(admit(9, 1), 100, 200));
        memory.note_applied(130, &body(remove(8), 100, 300));
        memory.note_applied(140, &body(set_power(7, 2), 100, 400));
        memory.note_height(160);
        memory
    }

    /// `good` with `raw` written at `at` and the check value made again over the result.
    fn changed(good: &[u8], at: usize, raw: &[u8]) -> Vec<u8> {
        let mut bytes = good.to_vec();
        bytes[at..at + raw.len()].copy_from_slice(raw);
        let body_len = bytes.len() - CHECK_LEN;
        let check = shake256_32(DOM_CHECK, &[&bytes[..body_len]]);
        bytes[body_len..].copy_from_slice(&check);
        bytes
    }

    #[test]
    fn the_file_form_reads_back_what_was_written() {
        let memory = sample();
        let good = memory.encode(&GENESIS);
        assert_eq!(good.len(), HEADER_LEN + 3 * ENTRY_LEN + CHECK_LEN);
        let back = SetMemory::decode(&good, &GENESIS).expect("a file this code wrote is read back");
        assert_eq!(back.view(), memory.view());
        assert_eq!((back.view().known_from, back.view().through, back.view().applied_open), (1, 160, 3));
        assert_eq!(back.encode(&GENESIS), good);
        // The memory that was read answers as the one that was written.
        let asked = body(admit(9, 1), 100, 200);
        let set = seats(&[(1, 4)]);
        assert_eq!(back.refuses(&set, 170, &[cert(&asked)]), names(0, &asked));

        // An empty memory, and one that starts above the first block.
        let empty = SetMemory::new();
        let bytes = empty.encode(&GENESIS);
        assert_eq!(bytes.len(), HEADER_LEN + CHECK_LEN);
        assert_eq!(SetMemory::decode(&bytes, &GENESIS).map(|m| m.view()), Ok(empty.view()));
        let mut high = SetMemory::from_height(5_001);
        high.note_height(5_600);
        let read = SetMemory::decode(&high.encode(&GENESIS), &GENESIS).map(|m| m.view());
        assert_eq!(read.map(|v| (v.known_from, v.through)), Ok((5_001, 5_600)));
        // Marks of the running process are no part of the file.
        let mut marked = sample();
        marked.set_rebuilding(true);
        assert_eq!(marked.encode(&GENESIS), good);
    }

    /// Caught mutant: drop any one test of `decode` and the matching line fails.
    #[test]
    fn a_damaged_file_is_answered_with_its_reason() {
        let good = sample().encode(&GENESIS);
        let decode = |bytes: &[u8]| SetMemory::decode(bytes, &GENESIS).err();

        // One bit damaged in each field in turn, the check value left as it was.
        let fields = [
            ("magic", 0, DecodeError::Magic),
            ("version", AT_VERSION, DecodeError::Version(FILE_VERSION ^ 1)),
            ("genesis digest", AT_GENESIS, DecodeError::Check),
            ("known_from", AT_KNOWN_FROM, DecodeError::Check),
            ("through", AT_THROUGH, DecodeError::Check),
            ("count", AT_COUNT, DecodeError::Check),
            ("an entry's id", HEADER_LEN, DecodeError::Check),
            ("an entry's not_after", HEADER_LEN + 32, DecodeError::Check),
            ("check value", good.len() - 1, DecodeError::Check),
        ];
        for (field, at, want) in fields {
            let mut bytes = good.clone();
            bytes[at] ^= 0x01;
            assert_eq!(decode(&bytes), Some(want), "{field}");
        }
        // Any one bit anywhere: never a memory.
        for at in 0..good.len() {
            for bit in [0x01u8, 0x80] {
                let mut bytes = good.clone();
                bytes[at] ^= bit;
                assert!(decode(&bytes).is_some(), "byte {at}");
            }
        }

        // Each field wrong under a check value that fits: the field's own reason.
        assert_eq!(decode(&changed(&good, 0, b"HKSETMEX")), Some(DecodeError::Magic));
        assert_eq!(decode(&changed(&good, AT_VERSION, &2u32.to_le_bytes())), Some(DecodeError::Version(2)));
        assert_eq!(decode(&changed(&good, AT_GENESIS, &[0x22; 32])), Some(DecodeError::OtherNetwork));
        assert_eq!(decode(&changed(&good, AT_KNOWN_FROM, &0u64.to_le_bytes())), Some(DecodeError::Heights));
        assert_eq!(decode(&changed(&good, AT_KNOWN_FROM, &162u64.to_le_bytes())), Some(DecodeError::Heights));
        assert_eq!(decode(&changed(&good, AT_KNOWN_FROM, &161u64.to_le_bytes())), None);
        assert_eq!(decode(&changed(&good, AT_THROUGH, &250u64.to_le_bytes())), Some(DecodeError::Closed));
        assert_eq!(decode(&changed(&good, AT_COUNT, &4u32.to_le_bytes())), Some(DecodeError::Length));
        assert_eq!(decode(&changed(&good, AT_COUNT, &2u32.to_le_bytes())), Some(DecodeError::Length));
        assert_eq!(
            decode(&changed(&good, AT_COUNT, &u32::MAX.to_le_bytes())),
            Some(DecodeError::Count(u32::MAX as usize))
        );
        let first = good[HEADER_LEN..HEADER_LEN + ENTRY_LEN].to_vec();
        let second = good[HEADER_LEN + ENTRY_LEN..HEADER_LEN + 2 * ENTRY_LEN].to_vec();
        let swapped = changed(&changed(&good, HEADER_LEN, &second), HEADER_LEN + ENTRY_LEN, &first);
        assert_eq!(decode(&swapped), Some(DecodeError::Order));
        let twice = changed(&good, HEADER_LEN + ENTRY_LEN, &first);
        assert_eq!(decode(&twice), Some(DecodeError::Order));

        // Another network's digest: this file is not for it.
        assert_eq!(SetMemory::decode(&good, &[0x22; 32]).err(), Some(DecodeError::OtherNetwork));
        // Every reason has a text.
        for why in [
            DecodeError::Short(3),
            DecodeError::Magic,
            DecodeError::Version(2),
            DecodeError::Check,
            DecodeError::OtherNetwork,
            DecodeError::Count(9),
            DecodeError::Length,
            DecodeError::Heights,
            DecodeError::Order,
            DecodeError::Closed,
        ] {
            assert!(!why.to_string().is_empty());
        }
    }

    /// Bytes for the totality tests: the same for the same seed on every machine.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn decode_answers_on_any_bytes() {
        let good = sample().encode(&GENESIS);
        // Cut at every length, and one byte longer.
        for len in 0..good.len() {
            assert!(SetMemory::decode(&good[..len], &GENESIS).is_err(), "cut at {len}");
        }
        assert_eq!(SetMemory::decode(&[], &GENESIS).err(), Some(DecodeError::Short(0)));
        let mut longer = good.clone();
        longer.push(0);
        assert!(SetMemory::decode(&longer, &GENESIS).is_err());

        // Arbitrary bytes, bare and behind a true magic and version.
        for len in [0usize, 1, 8, 12, 63, 64, 95, 96, 97, 135, 136, 137, 1_000, 5_000] {
            for seed in 0..40u64 {
                let mut bytes = noise(seed * 31 + len as u64, len);
                assert!(SetMemory::decode(&bytes, &GENESIS).is_err());
                if bytes.len() >= AT_GENESIS {
                    bytes[..AT_VERSION].copy_from_slice(MAGIC);
                    bytes[AT_VERSION..AT_GENESIS].copy_from_slice(&FILE_VERSION.to_le_bytes());
                    assert!(SetMemory::decode(&bytes, &GENESIS).is_err());
                }
            }
        }
        // A file's own header in front of arbitrary entries, the check value fitting: the
        // answer is a value either way.
        for seed in 0..40u64 {
            let filler = noise(seed, 3 * ENTRY_LEN);
            let _ = SetMemory::decode(&changed(&good, HEADER_LEN, &filler), &GENESIS);
        }
    }

    /// Caught mutant: answer a damaged file with an error that ends the caller, or read what
    /// is no regular file, and the matching line fails.
    #[test]
    fn a_load_that_brings_nothing_answers_no_file_with_the_reason() {
        let dir = scratch("load");
        let path = dir.join(FILE_NAME);
        let memory = sample();
        let good = memory.encode(&GENESIS);

        // Nothing there.
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::Absent));
        // A good file.
        store(&path, &good).expect("the scratch folder is writable");
        let back = load(&path, &GENESIS).expect("a stored file is loaded");
        assert_eq!(back.view(), memory.view());
        assert!(!dir.join("set_memory.tmp").exists());
        // The same file for another network.
        assert_eq!(load(&path, &[0x22; 32]).err(), Some(NoFile::Unusable(DecodeError::OtherNetwork)));
        // Damaged on disk.
        let mut bad = good.clone();
        bad[HEADER_LEN] ^= 0x01;
        std::fs::write(&path, &bad).unwrap();
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::Unusable(DecodeError::Check)));
        // Cut short on disk.
        std::fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::Unusable(DecodeError::Check)));
        std::fs::write(&path, b"").unwrap();
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::Unusable(DecodeError::Short(0))));
        // Longer than any memory file: answered by its length.
        std::fs::write(&path, vec![0u8; MAX_FILE_LEN + 1]).unwrap();
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::TooLarge(MAX_FILE_LEN as u64 + 1)));
        // A folder where the file would be.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(load(&path, &GENESIS).err(), Some(NoFile::NotAFile));
        // A write into a folder that does not exist is an error value, and nothing appears.
        let nowhere = dir.join("absent").join(FILE_NAME);
        assert!(store(&nowhere, &good).is_err());
        assert_eq!(load(&nowhere, &GENESIS).err(), Some(NoFile::Absent));
        // Every reason has a text.
        for why in [
            NoFile::Absent,
            NoFile::NotAFile,
            NoFile::TooLarge(1),
            NoFile::Unreadable("x".into()),
            NoFile::Unusable(DecodeError::Check),
        ] {
            assert!(!why.to_string().is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `(height, the bodies that applied there)` for each of `heights`.
    fn blocks(
        heights: impl Iterator<Item = u64>,
        applied: &[(u64, &SetChangeBody)],
    ) -> Vec<(u64, Vec<SetChangeBody>)> {
        heights
            .map(|h| (h, applied.iter().filter(|(at, _)| *at == h).map(|(_, b)| (*b).clone()).collect()))
            .collect()
    }

    /// Caught mutant: start the pass at the bound although the tip lies below the span, or
    /// keep a closed entry, and the assertions on `from` and on the entries fail.
    #[test]
    fn the_pass_without_a_file_and_a_tip_below_the_span_reads_from_the_first_block() {
        let open = body(admit(9, 1), 50, 600);
        let closed = body(remove(8), 10, 30);
        let tip = 500;
        let got = rebuild(None, tip, blocks(1..=tip, &[(20, &closed), (100, &open)]));
        assert_eq!((got.from, got.tip), (0, tip));
        assert_eq!(rebuild_start(None, tip), 0);
        assert_eq!((got.folded, got.missing, got.hole), (500, 0, None));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open, view.rebuilding), (1, tip, 1, false));
        assert!(got.memory.remembers(&open));
        assert!(!got.memory.remembers(&closed));

        // The same bytes as the memory of a node that applied every block itself.
        let mut live = SetMemory::new();
        live.note_applied(20, &closed);
        live.note_applied(100, &open);
        live.note_height(tip);
        assert_eq!(got.memory.encode(&GENESIS), live.encode(&GENESIS));

        // A tip of zero, and no block at all for a tip of one.
        let none = rebuild(None, 0, Vec::new());
        assert_eq!((none.from, none.folded, none.missing, none.hole), (0, 0, 0, None));
        assert_eq!((none.memory.view().known_from, none.memory.view().through), (1, 0));
    }

    /// Caught mutant: fold the block at `from` as well, or start below the span, and the
    /// body of that block is remembered.
    #[test]
    fn the_pass_without_a_file_starts_one_span_below_the_tip() {
        let from = 5_000;
        let tip = from + REBUILD_SPAN;
        assert_eq!(REBUILD_SPAN, MAX_SET_CHANGE_WINDOW + 1_024);
        let at_from = body(admit(7, 1), 1, u64::MAX);
        let first = body(admit(8, 1), 1, u64::MAX);
        let late = body(admit(9, 1), tip - 10, tip + 100);
        // The widest window the tools sign, applied at the last height the pass leaves out:
        // closed below the tip.
        let widest = body(remove(6), from, from + MAX_SET_CHANGE_WINDOW);
        assert!(widest.not_after + REBUILD_MARGIN <= tip);
        let got = rebuild(
            None,
            tip,
            blocks(1..=tip, &[(from, &at_from), (from, &widest), (from + 1, &first), (tip - 10, &late)]),
        );
        assert_eq!(got.from, from);
        assert_eq!(rebuild_start(None, tip), from);
        assert_eq!((got.folded, got.missing, got.hole), (REBUILD_SPAN, 0, None));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open), (from + 1, tip, 2));
        assert!(got.memory.remembers(&first) && got.memory.remembers(&late));
        assert!(!got.memory.remembers(&at_from) && !got.memory.remembers(&widest));
    }

    /// Caught mutant: start below the file's height and a block the file covers is folded
    /// again; drop the file's entries and the first assertion on `kept` fails.
    #[test]
    fn the_pass_with_a_file_goes_on_from_the_files_height() {
        let tip = 40_000;
        let bound = tip - REBUILD_SPAN;

        // A file that reaches into the span: the pass goes on above it.
        let kept = body(admit(6, 1), 29_000, 45_000);
        let mut file = SetMemory::new();
        file.note_applied(29_500, &kept);
        file.note_height(30_000);
        let covered = body(admit(7, 1), 1, u64::MAX);
        let later = body(remove(8), 30_000, 41_000);
        let got = rebuild(Some(file), tip, blocks(29_990..=tip, &[(30_000, &covered), (30_001, &later)]));
        assert_eq!(got.from, 30_000);
        assert_eq!(rebuild_start(Some(30_000), tip), 30_000);
        assert_eq!((got.folded, got.missing, got.hole), (10_000, 0, None));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open), (1, tip, 2));
        assert!(got.memory.remembers(&kept) && got.memory.remembers(&later));
        assert!(!got.memory.remembers(&covered));

        // A file that ends below the span: its open entries stay, the pass starts at the
        // span, and the result is complete from there.
        let wide = body(admit(5, 1), 1, u64::MAX);
        let short = body(remove(4), 1, 2_000);
        let mut old = SetMemory::new();
        old.note_applied(900, &wide);
        old.note_applied(900, &short);
        old.note_height(1_000);
        let got = rebuild(Some(old), tip, blocks(1..=tip, &[(bound, &covered), (bound + 1, &later)]));
        assert_eq!(got.from, bound);
        assert_eq!(rebuild_start(Some(1_000), tip), bound);
        assert_eq!((got.folded, got.missing, got.hole), (REBUILD_SPAN, 0, None));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open), (bound + 1, tip, 2));
        assert!(got.memory.remembers(&wide) && got.memory.remembers(&later));
        assert!(!got.memory.remembers(&short) && !got.memory.remembers(&covered));

        // A file at or above the tip: nothing is left to fold.
        let mut ahead = SetMemory::new();
        ahead.note_applied(29_500, &kept);
        ahead.note_height(tip + 7);
        let got = rebuild(Some(ahead.clone()), tip, blocks(1..=tip, &[(30_001, &later)]));
        assert_eq!((got.from, got.folded, got.missing, got.hole), (tip + 7, 0, 0, None));
        assert_eq!(got.memory.encode(&GENESIS), ahead.encode(&GENESIS));
    }

    /// Caught mutant: leave `known_from` where it was at a hole, or end the pass there, and
    /// the assertions on `known_from` and on the entry above the hole fail.
    #[test]
    fn a_hole_in_the_blocks_moves_known_from_above_it_and_is_reported() {
        let tip = 1_000;
        let below = body(admit(9, 1), 1, 5_000);
        let above = body(remove(8), 1, 5_000);

        // One hole.
        let heights = (1..=tip).filter(|h| !(400..=409).contains(h));
        let got = rebuild(None, tip, blocks(heights, &[(100, &below), (700, &above)]));
        assert_eq!(got.hole, Some(Hole { first: 400, last: 409 }));
        assert_eq!((got.folded, got.missing), (990, 10));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open), (410, tip, 2));
        assert!(got.memory.remembers(&below) && got.memory.remembers(&above));

        // Two holes: the upper one counts for `known_from`, both for `missing`.
        let heights = (1..=tip).filter(|h| *h != 50 && !(800..=803).contains(h));
        let got = rebuild(None, tip, blocks(heights, &[(100, &below)]));
        assert_eq!(got.hole, Some(Hole { first: 800, last: 803 }));
        assert_eq!((got.folded, got.missing, got.memory.view().known_from), (995, 5, 804));

        // The first block of the range is the one without a block.
        let got = rebuild(None, tip, blocks(2..=tip, &[(100, &below)]));
        assert_eq!((got.hole, got.memory.view().known_from), (Some(Hole { first: 1, last: 1 }), 2));

        // The blocks end below the tip: complete only above it.
        let got = rebuild(None, tip, blocks(1..=900, &[(100, &below)]));
        assert_eq!(got.hole, Some(Hole { first: 901, last: 1_000 }));
        assert_eq!((got.folded, got.missing), (900, 100));
        let view = got.memory.view();
        assert_eq!((view.known_from, view.through, view.applied_open), (1_001, tip, 1));
        assert!(got.memory.remembers(&below));

        // No block at all.
        let got = rebuild(None, tip, Vec::new());
        assert_eq!((got.hole, got.folded, got.missing), (Some(Hole { first: 1, last: 1_000 }), 0, 1_000));
        assert_eq!((got.memory.view().known_from, got.memory.view().through), (1_001, tip));

        // Items that do not ascend, lie below the range or above the tip are passed over.
        let mut odd = blocks(1..=tip, &[]);
        odd.insert(500, (3, vec![below.clone()]));
        odd.insert(0, (0, vec![below.clone()]));
        odd.push((tip + 1, vec![above.clone()]));
        odd.push((u64::MAX, vec![above.clone()]));
        let got = rebuild(None, tip, odd);
        assert_eq!((got.folded, got.missing, got.hole), (1_000, 0, None));
        assert_eq!(got.memory.view().applied_open, 0);
        // The highest height there is does not overflow anything.
        let got = rebuild(None, u64::MAX, vec![(u64::MAX, vec![above.clone()])]);
        assert_eq!(got.folded, 1);
        assert_eq!(got.hole.map(|h| h.last), Some(u64::MAX - 1));
        assert_eq!(got.memory.view().through, u64::MAX);
    }

    /// Until the pass ends the rule acts on what the running memory holds; then the result
    /// is taken in, and the memory equals that of a node that applied every block itself.
    /// Caught mutant: lower `known_from` although the two ranges do not meet and the last
    /// block fails; forget the entries of the pass and the second rule assertion fails.
    #[test]
    fn the_result_of_the_pass_is_taken_in_when_it_ends() {
        let early = body(admit(9, 1), 1, 5_000);
        let late = body(remove(8), 1, 5_000);
        let set = seats(&[(1, 4), (8, 1)]);

        // A node restored at height 600 applies the blocks above it itself.
        let mut running = SetMemory::from_height(601);
        running.set_rebuilding(true);
        running.fold_block(700, std::slice::from_ref(&late));
        running.note_height(800);
        let view = running.view();
        assert_eq!((view.known_from, view.through, view.rebuilding, view.applied_open), (601, 800, true, 1));
        // The body of block 100 is not known yet: not named. The one of block 700 is.
        assert_eq!(running.refuses(&set, 801, &[cert(&early)]), None);
        assert_eq!(running.refuses(&set, 801, &[cert(&late)]), names(0, &late));

        let pass = rebuild(None, 600, blocks(1..=600, &[(100, &early)]));
        running.absorb(&pass.memory);
        let view = running.view();
        assert_eq!((view.known_from, view.through, view.rebuilding, view.applied_open), (1, 800, false, 2));
        assert_eq!(running.refuses(&set, 801, &[cert(&early)]), names(0, &early));

        // Byte for byte the memory of a node that applied every block from the first.
        let mut whole = SetMemory::new();
        whole.note_applied(100, &early);
        whole.note_applied(700, &late);
        whole.note_height(800);
        assert_eq!(running.encode(&GENESIS), whole.encode(&GENESIS));
        // And of a node that started again from its stamped file.
        let stamped = whole.encode(&GENESIS);
        let reloaded = SetMemory::decode(&stamped, &GENESIS).expect("the stamped file is read back");
        assert_eq!(reloaded.encode(&GENESIS), running.encode(&GENESIS));
        // Taking the same result in again changes nothing.
        running.absorb(&pass.memory);
        assert_eq!(running.encode(&GENESIS), whole.encode(&GENESIS));

        // A pass with a hole: complete from above the hole only.
        let mut holed = SetMemory::from_height(601);
        let heights = (1..=600u64).filter(|h| *h != 300);
        holed.absorb(&rebuild(None, 600, blocks(heights, &[(100, &early)])).memory);
        assert_eq!(holed.view().known_from, 301);
        assert!(holed.remembers(&early));

        // A pass that ends below where this memory starts: the entries are taken, the
        // range is not joined.
        let mut apart = SetMemory::from_height(601);
        apart.absorb(&rebuild(None, 300, blocks(1..=300, &[(100, &early)])).memory);
        assert_eq!((apart.view().known_from, apart.view().through), (601, 600));
        assert!(apart.remembers(&early));
        // An entry of the pass whose window is closed at this memory's height is not taken.
        let brief = body(admit(7, 1), 1, 650);
        let mut far = SetMemory::from_height(601);
        far.note_height(900);
        far.absorb(&rebuild(None, 600, blocks(1..=600, &[(100, &brief)])).memory);
        assert_eq!(far.view().applied_open, 0);
        assert_eq!(far.view().known_from, 1);
    }

    /// Caught mutant: hash the entries in the order they were noted and the first assertion
    /// fails; hash `through` into the digest and the third fails.
    #[test]
    fn equal_memories_have_one_digest_in_whatever_order_they_were_built() {
        let bodies: Vec<SetChangeBody> = (0..40u64).map(|i| body(admit(i as u8, 1), 100, 1_000 + i)).collect();
        let mut forward = SetMemory::new();
        for b in &bodies {
            forward.note_applied(150, b);
        }
        let mut backward = SetMemory::new();
        for b in bodies.iter().rev() {
            backward.note_applied(150, b);
        }
        let mut shuffled = SetMemory::new();
        for step in 0..40usize {
            shuffled.note_applied(150, &bodies[(step * 17) % 40]);
        }
        assert_eq!(forward.digest(), backward.digest());
        assert_eq!(forward.digest(), shuffled.digest());
        assert_eq!(forward.view().digest, forward.digest());
        assert_eq!(forward.encode(&GENESIS), shuffled.encode(&GENESIS));

        // The digest speaks of the entries alone: a memory further along with the same
        // entries shows the same one.
        let mut further = forward.clone();
        further.note_height(900);
        assert_eq!(further.view().applied_open, 40);
        assert_eq!(further.digest(), forward.digest());
        // One entry more, one entry less, another window: another digest.
        let mut more = forward.clone();
        more.note_applied(150, &body(admit(200, 1), 100, 1_000));
        assert_ne!(more.digest(), forward.digest());
        let mut fewer = forward.clone();
        fewer.note_height(1_001);
        assert_eq!(fewer.view().applied_open, 39);
        assert_ne!(fewer.digest(), forward.digest());
        // Empty memories share one digest, and it is not that of a memory with entries.
        assert_eq!(SetMemory::new().digest(), SetMemory::from_height(77).digest());
        assert_ne!(SetMemory::new().digest(), forward.digest());
    }

    /// Caught mutant: any `unwrap`, index or unchecked sum on the way of the rule.
    #[test]
    fn the_rule_answers_on_any_input() {
        let odd = vec![
            SetChangeBody {
                chain_id: String::new(),
                change: SetChange::Admit { root_pk: Vec::new(), public_key: HkPub(Vec::new()), voting_power: 0 },
                not_before: u64::MAX,
                not_after: 0,
            },
            SetChangeBody {
                chain_id: "x".repeat(10_000),
                change: SetChange::Remove { root_pk: vec![0xff; 1_000] },
                not_before: 0,
                not_after: u64::MAX,
            },
            SetChangeBody {
                chain_id: CHAIN.into(),
                change: SetChange::SetPower { root_pk: Vec::new(), voting_power: u64::MAX },
                not_before: 0,
                not_after: u64::MAX,
            },
            body(admit(9, u64::MAX), 0, u64::MAX),
            body(remove(9), 0, u64::MAX),
            body(set_power(9, 1), 0, u64::MAX),
        ];
        let mut memory = SetMemory::new();
        for b in &odd {
            memory.note_applied(0, b);
        }
        let certs: Vec<SetChangeCert> = odd.iter().map(cert).collect();
        let no_seat = HkValidatorSet { validators: Arc::new(Vec::new()) };
        // One root on two seats: no certificate makes such a set, the rule still answers.
        let twin = HkValidatorSet {
            validators: Arc::new(vec![HkValidator::new(root(9), key(1), 1), HkValidator::new(root(9), key(2), 2)]),
        };
        let heavy = seats(&[(1, u64::MAX), (2, u64::MAX)]);
        for set in [&no_seat, &twin, &heavy] {
            for height in [0, 1, u64::MAX] {
                assert_eq!(memory.refuses(set, height, &[]), None);
                let _ = memory.refuses(set, height, &certs);
                let _ = memory.refuses(set, height, &certs[..1]);
            }
        }
        // On the twin set a remembered re-weight to 1 would change the seat that stands at 2.
        assert_eq!(memory.refuses(&twin, 5, &[cert(&odd[5])]), names(0, &odd[5]));
        // An empty memory names nothing.
        assert_eq!(SetMemory::new().refuses(&twin, 5, &certs), None);

        // Sixteen certificates about one root, and a list far longer than a block carries.
        let a = body(admit(9, 3), 100, 200);
        let r = body(remove(9), 100, 200);
        let memory = remembering(120, &[&a]);
        let with_9 = seats(&[(1, 4), (9, 3)]);
        let sixteen: Vec<SetChangeCert> = (0..16).map(|i| if i % 2 == 0 { cert(&r) } else { cert(&a) }).collect();
        assert_eq!(memory.refuses(&with_9, 150, &sixteen), names(1, &a));
        let long: Vec<SetChangeCert> =
            (0..3_000u64).map(|i| cert(&body(set_power((i % 251) as u8, i), 100, 200 + i))).collect();
        assert_eq!(memory.refuses(&with_9, 150, &long), None);

        // The heights' ends: at the highest height only the bodies whose window reaches it
        // are kept (five of the six), and a fold of a lower block moves nothing back.
        let mut edge = SetMemory::from_height(u64::MAX);
        edge.note_applied(u64::MAX, &odd[1]);
        edge.note_height(u64::MAX);
        assert_eq!(edge.view().applied_open, 1);
        edge.fold_block(0, &odd);
        assert_eq!(edge.view().applied_open, 5);
        assert_eq!((edge.view().known_from, edge.view().through), (u64::MAX, u64::MAX));
        let bytes = edge.encode(&GENESIS);
        assert_eq!(SetMemory::decode(&bytes, &GENESIS).map(|m| m.view()), Ok(edge.view()));
        assert_eq!(SetMemory::from_height(0).view().known_from, 1);
        assert_eq!(SetMemory::default().view(), SetMemory::new().view());
    }

    /// Commit's own function takes a remembered body exactly as it takes any other; the rule
    /// is what names it. Real approvals, one signature per body and root.
    /// Caught mutant: note a body that commit took as a no-op or declined, and the rule
    /// names a certificate that never changed the set.
    #[test]
    fn commit_takes_a_remembered_body_as_any_other_and_the_rule_names_it() {
        on_big_stack(|| {
            let founder = RootSecret::from_seed(&[1u8; 32]);
            let guest = RootSecret::from_seed(&[9u8; 32]);
            let guest_root = guest.public_bytes().to_vec();
            let alone = HkValidatorSet::new(vec![HkValidator::new(founder.public_bytes().to_vec(), key(1), 1)]);

            let admit_body = SetChangeBody {
                chain_id: CHAIN.into(),
                change: SetChange::Admit { root_pk: guest_root.clone(), public_key: key(9), voting_power: 1 },
                not_before: 100,
                not_after: 200,
            };
            let admit_cert =
                SetChangeCert { body: admit_body.clone(), approvals: vec![Approval::sign(&founder, &admit_body)] };
            let mut memory = SetMemory::new();

            // New: not named, and commit seats the root. Only then is the body noted.
            assert_eq!(memory.refuses(&alone, 110, std::slice::from_ref(&admit_cert)), None);
            let both = apply_set_change(&alone, &admit_cert, 110, CHAIN).unwrap().expect("the root is seated");
            memory.note_applied(110, &admit_body);
            assert_eq!(both.len(), 2);
            // While the root is seated the certificate changes nothing and is not named.
            assert_eq!(memory.refuses(&both, 120, std::slice::from_ref(&admit_cert)), None);

            // Both seats approve the removal.
            let remove_body = SetChangeBody {
                chain_id: CHAIN.into(),
                change: SetChange::Remove { root_pk: guest_root.clone() },
                not_before: 100,
                not_after: 200,
            };
            let remove_cert = SetChangeCert {
                body: remove_body.clone(),
                approvals: vec![Approval::sign(&founder, &remove_body), Approval::sign(&guest, &remove_body)],
            };
            assert_eq!(memory.refuses(&both, 130, std::slice::from_ref(&remove_cert)), None);
            let back = apply_set_change(&both, &remove_cert, 130, CHAIN).unwrap().expect("the root is unseated");
            memory.note_applied(130, &remove_body);
            assert_eq!(back.len(), 1);

            // The first certificate once more, inside its window: commit's function answers
            // as it always did, and the rule names the certificate.
            assert!(apply_set_change(&back, &admit_cert, 140, CHAIN).unwrap().is_some());
            assert_eq!(memory.refuses(&back, 140, std::slice::from_ref(&admit_cert)), names(0, &admit_body));
            // In a block behind another certificate it is named at its own place.
            let pair = [remove_cert.clone(), admit_cert.clone()];
            assert_eq!(memory.refuses(&back, 140, &pair), names(1, &admit_body));
            // A new body for the same change is a body the node never saw apply.
            let again = SetChangeBody { not_before: 141, not_after: 300, ..admit_body.clone() };
            assert_eq!(memory.refuses(&back, 150, &[cert(&again)]), None);
            // Past the window commit declines the old certificate and the rule is silent.
            assert!(apply_set_change(&back, &admit_cert, 201, CHAIN).is_err());
            assert_eq!(memory.refuses(&back, 201, std::slice::from_ref(&admit_cert)), None);
        });
    }

    /// Caught mutant: take the lock with a plain `unwrap` and every call after the join
    /// panics.
    #[test]
    fn the_shared_memory_answers_after_a_thread_ended_while_holding_its_lock() {
        let a = body(admit(9, 1), 100, 200);
        let shared = SharedSetMemory::new(remembering(120, &[&a]));
        let held = shared.clone();
        let ended = std::thread::spawn(move || {
            let _guard = held.inner.lock().unwrap();
            panic!("this thread ends while it holds the memory's lock");
        })
        .join();
        assert!(ended.is_err());
        assert!(shared.inner.is_poisoned());

        let set = seats(&[(1, 4)]);
        assert_eq!(shared.refuses(&set, 150, &[cert(&a)]), names(0, &a));
        assert_eq!(shared.view().applied_open, 1);
        let b = body(remove(1), 100, 300);
        shared.note_applied(151, &b);
        shared.note_height(152);
        shared.set_rebuilding(true);
        shared.absorb(&SetMemory::new());
        assert_eq!(shared.view().applied_open, 2);
        assert!(!shared.view().rebuilding);
        assert_eq!(shared.copy().view(), shared.view());
        assert_eq!(shared.stamped_bytes(&GENESIS, 160).len(), HEADER_LEN + 2 * ENTRY_LEN + CHECK_LEN);
        shared.install(SetMemory::new());
        assert_eq!(shared.view().applied_open, 0);
        assert_eq!(SharedSetMemory::default().view(), SetMemory::new().view());
    }

    /// Caught mutant: write the file as the memory stood before the stamp's height and the
    /// loaded `through` is lower; answer a failed write with anything but an error value and
    /// the third block fails.
    #[test]
    fn a_stamp_writes_the_memory_as_of_its_height_and_a_failed_write_is_a_value() {
        let dir = scratch("stamp");
        let path = dir.join(FILE_NAME);
        let a = body(admit(9, 1), 100, 200);
        let shared = SharedSetMemory::new(SetMemory::new());
        shared.note_applied(120, &a);

        shared.stamp(&path, &GENESIS, 160).expect("the scratch folder is writable");
        let back = load(&path, &GENESIS).expect("the stamped file is loaded");
        assert_eq!(back.view(), shared.view());
        assert_eq!((back.view().through, back.view().applied_open), (160, 1));

        // A later stamp takes the file's place; the closed entry is gone from both.
        shared.stamp(&path, &GENESIS, 201).expect("the scratch folder is writable");
        let back = load(&path, &GENESIS).expect("the stamped file is loaded");
        assert_eq!((back.view().through, back.view().applied_open), (201, 0));

        // A write that fails is an error value; the memory stands as stamped and answers.
        let nowhere = dir.join("absent").join(FILE_NAME);
        assert!(shared.stamp(&nowhere, &GENESIS, 300).is_err());
        assert_eq!(shared.view().through, 300);
        assert_eq!(shared.refuses(&seats(&[(1, 4)]), 301, &[cert(&a)]), None);
        // The file written before is still the one on disk.
        assert_eq!(load(&path, &GENESIS).map(|m| m.view().through), Ok(201));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Caught mutant: change either count and the totals over the cycles fail.
    #[test]
    fn the_back_off_carries_a_certificate_for_a_few_own_proposals_and_then_rests_it() {
        assert_eq!((BACKOFF_RIDES, BACKOFF_RESTS), (3, 12));
        let cycle = BACKOFF_RIDES + BACKOFF_RESTS;
        // The first own proposals carry it.
        for n in 0..BACKOFF_RIDES {
            assert!(backoff_rides(n), "own proposal {n}");
        }
        // The next ones leave it out.
        for n in BACKOFF_RIDES..cycle {
            assert!(!backoff_rides(n), "own proposal {n}");
        }
        // Then it rides again, and so on: the same share in every cycle.
        assert!(backoff_rides(cycle));
        assert!(!backoff_rides(cycle + BACKOFF_RIDES));
        for cycles in [1u64, 2, 7] {
            let rode = (0..cycles * cycle).filter(|n| backoff_rides(*n)).count() as u64;
            assert_eq!(rode, cycles * BACKOFF_RIDES);
        }
        // Any count answers.
        let _ = backoff_rides(u64::MAX);
    }
}
