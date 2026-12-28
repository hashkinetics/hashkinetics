//! hashsig — the hash-based signature primitive for HashKinetics consensus votes
//! and agent operational keys (0.9). Backed by the vendored `hbs-lms` crate
//! (RFC 8554 LMS/HSS) over **SHAKE-256**, consistent with the two-hash doctrine
//! (SHAKE outside circuits). Feature-gated behind `lms`.
//!
//! This is the SCMS operational-signing primitive: a STATEFUL hash signature whose
//! private key advances every time it signs (leaf index = one-time use). `hbs-lms`
//! exposes exactly the right shape — signing takes the key bytes plus a callback
//! that hands back the NEW key bytes, so state advancement is explicit and
//! persistable. HashKinetics' consensus rule (leaf index = nonce, equivocation =
//! slashable fraud proof) is designed to turn the classic stateful-HBS hazard into a
//! detectable, punishable event (a reused leaf is visible on-chain today; the slashing
//! path is specified, not built).
//!
//! Parameter set here: LM-OTS W2 + LMS H5 (32 signatures/tree) over SHAKE-256 — a
//! small tree suitable for KATs and short-lived session keys. Consensus validators
//! use a taller HSS multi-tree (see docs/HASHSIG-CONSENSUS-SWAP.md).
//!
//! ⚠ Reserve-then-sign: production signers MUST persist the advanced key bytes BEFORE
//! releasing the signature. `sign` does exactly that once a state file is attached
//! (`attach_persistence`); an unattached signer (tests, short-lived session keys) only
//! advances in memory.
//!
//! Durability model (R16, 2026-09-22): "persisted" means the bytes AND the directory
//! entry are fsynced (`crate::fsutil::write_atomic_private`: the routine every counter file
//! goes through, with a temp file that is its owner's alone from its first byte, so a signer
//! state file is never readable by another user). What that guarantees: after any crash, power loss
//! or reset the file holds a position ≥ every signature ever released. What it cannot
//! guarantee: storage that acknowledges fsync without honouring it, or a state file
//! restored from an older snapshot/backup — those are operational failures, and a
//! reused leaf is visible on-chain (the slashing path is specified, not built). The floor
//! described next is what a node sets against them from its own evidence.
//!
//! The floor (`HashSigner::raise_floor`, `leaf_index`). A signature that verifies under a
//! tree's key names the leaf it used (`leaf_index`), so a node that sees such a signature of
//! its own key knows that this leaf, and every leaf below it, is spent, whatever its state
//! file says. It tells the signer so by raising the floor to the leaf after it. A raise only
//! sets the floor in memory: it never lowers it and it writes nothing. The floor BINDS AT
//! ONCE all the same: `sign` first moves the position up to the floor, writes the state of
//! that position to the state file, and only then makes a signature; while that write fails
//! it signs nothing and the position stays where it was, and the same write is tried again at
//! the next request. So from the raise on no signature of this signer uses a leaf below the
//! floor. A floor at or above the capacity makes the tree used up. The floor an attach is
//! given (`attach_state`, `attach_persistence_with_floor`) is the same bound for the resume
//! position. A floor at the end of the tree that `attach_state` meets over this key's state
//! file at a lower position is written at that attach, before it answers: the file then
//! holds the record of a used-up tree, and while that write fails the tree is not attached.
//!
//! What the floor covers, and what it does not. It covers a state file that is older than
//! signatures of this key which the node comes to verify: a file put back from a copy while
//! the stored blocks are kept, a home made again from its key that syncs the chain, a second
//! signer once one of its signatures reaches this node. It does NOT cover:
//! - leaves spent after the last evidence: a signature that reached no block and that this
//!   node never verifies (a vote of a round that failed, a nil vote) raises nothing;
//! - an image of the whole home, taken back with its stored blocks, until later blocks are
//!   synced: until then the node holds no evidence newer than the image;
//! - the reserve's cursor: the floor is the main position's alone and moves no cursor of a
//!   reserve. A leaf inside a reserve's range is a value for whoever keeps that cursor, and
//!   the file of the reserve is the only record of its leaves.
//!
//! What a present state file may do (HR-7, v0.19.12): it resumes the tree only when it is
//! this key's. A file that cannot be read, is truncated, damaged or another key's never
//! resumes the tree (a short file used to fall through to leaf 0), and it does
//! not stop the node either: the tree is retired as used up, the damaged bytes are kept
//! beside the file when they can be read (an unreadable file leaves nothing to copy), the
//! file is rewritten with the record a used-up tree leaves, and the node moves on through
//! key rotation.
//!
//! The classed attach (`HashSigner::attach_state`) tells three things apart, by what one
//! reader (`read_state_entry`) read and by nothing else. ABSENT: the path names nothing.
//! BYTES: a regular file was read whole; its bytes are then this key's resumable state, the
//! record of a used-up tree, or damaged (an empty file is bytes, and so damaged). NOT
//! READABLE: an entry is there and its bytes could not be read whole and unchanged. Two arms
//! write: the damaged one (the retire described above), and this key's state below the end of
//! the tree under a floor at its end (the record of a used-up tree, see the floor above). An
//! absent path and an entry that is not readable are answered to the caller with nothing
//! written, nothing copied, nothing renamed and the signer left unattached, so a file this
//! process cannot read today is the same file when it can be read. A link at the path is
//! resolved through every link it leads over, and the file at the end is the one that is
//! read and, from then on, written: the link stays. A file that another file is renamed over
//! while it is read is read once more before it is answered as not readable.
//!
//! The reserve of a tree (`RESERVE_LEAVES`, `ReserveRecord`, `read_reserve`). The first 1,024
//! leaves of a consensus tree, 32 whole bottom trees, are its reserve, with a cursor of their
//! own in a second file, `signer_reserve_e{E}.bin`, which is also the record of the tree's
//! birth on this home. The main state file of a tree born with a reserve starts at position
//! 1,024 (`MAIN_BIRTH_POSITION`) and only moves up, so the two ranges never meet. This module
//! holds the file's format (encode and decode are pure and total), its ONE reader with the
//! classes of a reserve file stated once, the two writes, and the record's pure transitions.
//! When a reserve leaf may sign, and what it signs, is decided by the callers.
//!
//! The second cursor (`ReserveKey`, `ReserveSigner`). A reserve leaf signs through a cursor
//! of its own over the same tree: the key of the tree as its key generation left it, cut
//! before the main state file is attached (`HashSigner::reserve_key`), and the record of a
//! usable reserve file. One call (`ReserveSigner::sign`) holds the whole order, and no step
//! of it can be left out by a caller: the next leaf is taken from the record
//! (`ReserveRecord::taken`); the key state is opened at that leaf, and a key state that does
//! not open ends the call with nothing written and the leaf unused; the record with the
//! cursor BEHIND that leaf and with the leaf charged is written to the reserve file durably;
//! only then is a signature made, with exactly that leaf; and the leaf number of the
//! signature that was made is read back (`leaf_index`) and must be that leaf, below
//! `RESERVE_LEAVES`, or the signature is dropped. While the write fails nothing is signed and
//! the leaf stays unused. Whatever happens after the write, the leaf is given up: a failure
//! there costs a leaf and never uses one twice. After `RESERVE_KEY_FAILURES` failures of the
//! key state in a row a signer takes no further leaf until it is told to
//! (`ReserveSigner::clear_key_failures`) or a new signer is built for the tree.
//! The cursor rises without a signature for evidence of spent leaves
//! (`ReserveSigner::raise_to`), durably and never down. The main position of a tree and the
//! cursor of its reserve never meet: the reserve gives leaves below `RESERVE_LEAVES` only,
//! and a main state file born beside a reserve starts at `RESERVE_LEAVES`.
//!
//! What the reserve does NOT cover:
//! - The reserve file is the only record of the reserve's leaves. Evidence reaches it only
//!   where a reserve signature comes back to the node in a verified vote or proposal of a
//!   block or of a round (in a standing chain the reserve's precommits are in the blocks'
//!   certificates): the cursor then rises to the leaf after the evidence plus a margin of 8
//!   leaves. A reserve file put back from an older copy is covered that far and no further:
//!   a leaf spent beyond the last evidence and its margin is not known to anybody.
//! - A copy of a home is a second signer, for the reserve as for the main position, and it
//!   stays one across rotations: the copy holds the birth records too.
//! - A tree whose reserve file is gone, damaged, void, pending or another key's has no
//!   reserve, and a reserve file is never made a second time. A tree made by an earlier
//!   release has none.
//! - A seat whose tree has lost both its files,
//!   or whose reserve is spent, signs nothing
//!   until the other seats commit its next rotation.
//! - The budget of the reserve (`RESERVE_BUDGET`) is what a seat may spend on the votes of
//!   a standing chain. When it is spent, it gets further leaves only by the one release
//!   (`ReserveSigner::release`), which moves `RESERVE_RELEASE`
//!   more leaves to it, once per tree.
//! - The kept leaves have a floor (`ReserveRecord::kept`): a leaf is charged to the budget
//!   only while more leaves are left than are kept, so the leaves that a raise of the cursor
//!   passes and the leaves that are given up come out of the budget's side. The budget can
//!   therefore end before `RESERVE_BUDGET` leaves were charged to it. The release is refused,
//!   and stays to be made, while fewer than `RESERVE_RELEASE` leaves are left.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use hbs_lms::{
    keygen, verify as hss_verify, HssParameter, HssSigningSession, LmotsAlgorithm, LmsAlgorithm,
    Seed, Shake256_256, MAX_HSS_SIGNATURE_LENGTH,
};

#[cfg(test)]
use crate::fsutil::write_atomic;
use crate::fsutil::{create_new_durable, write_atomic_private};
use crate::hash::{shake256_32, shake256_n};

type H = Shake256_256;

const DOM_HASHSIG_SEED: &str = "hk/v1/hashsig-seed";

/// Consensus-grade capacity: two-level HSS (W2/H10 over W2/H5) over SHAKE-256 =
/// 2^15 = 32,768 signatures per validator key (≈ 3 h at 3 sigs/s; validators rotate to
/// a fresh tree under the SLH-DSA root before exhaustion). The top tree is built at
/// keygen; bottom trees are built lazily (once per 32 signatures). See
/// docs/HASHSIG-CONSENSUS-SWAP.md for the parameter rationale, `generate_consensus`
/// for the parameters themselves, and `CONSENSUS_SIG_LEN` for the signature length
/// they fix.
pub const CONSENSUS_CAPACITY: u64 = 1 << 15;

/// Aux-data cache size (bytes). hbs-lms caches upper Merkle-tree nodes here so signing
/// is O(tree-height) instead of O(2^height) — the difference between ~800 ms/sig and
/// ~tens of ms/sig for our H10 trees. 256 KiB comfortably caches useful levels.
///
/// R15 (2026-09-08, found by testnet-1 seat #1): until v0.18.2 this cache was silently
/// DISCARDED at every signature — hbs-lms compared its HMAC against everything after the
/// stored layers, and this buffer is longer than the finalized cache — so every vote
/// rebuilt the H10 authentication path from ~1,000 LM-OTS key generations (~450 ms).
/// Fixed in the vendored crate (`hss/aux.rs`), and the signer now keeps the expanded key
/// alive between signatures (`HssSigningSession`) instead of rebuilding the bottom tree
/// and re-signing its public key on every call.
pub const AUX_CACHE_SIZE: usize = 256 * 1024;

/// RZ-1 (external report 2026-10-14, fixed 2026-10-22): the shortest byte string that can be a
/// well-formed HSS signature over a 32-byte hash — one tree (level 0), LM-OTS W8 (34 chains),
/// LMS H5: 4 (level) + 4 (leaf) + 4 (LM-OTS type) + 32 (randomizer) + 32·34 (chains) + 4 (LMS
/// type) + 32·5 (path) = 1,296 bytes. `verify` refuses anything shorter before the parser sees
/// it. (The parser is total since the same fix; the floor is the cheap first refusal.)
pub const MIN_SIG_LEN: usize = 4 + 4 + 4 + 32 + 32 * 34 + 4 + 32 * 5;

/// The longest HSS signature the vendored crate can represent (eight levels of the tallest
/// trees, its own bound). `verify` refuses anything longer before the parser sees it.
pub const MAX_SIG_LEN: usize = MAX_HSS_SIGNATURE_LENGTH;

/// The exact length of a signature from a `generate_consensus` key — two levels, LM-OTS W2 (133
/// chains over a 32-byte hash), LMS H10 over H5: 4 (level) + [4 + (4 + 32 + 32·133) + 4 + 32·10
/// + 56] (the top tree's signature over the bottom public key, and that key) + [4 + (4 + 32 +
/// 32·133) + 4 + 32·5] (the bottom signature) = 9,140 bytes. Every consensus key is built by
/// `generate_consensus` (`HkPriv::from_seed` is the only path: genesis, keygen, rotation), so
/// every honest vote, proposal, part, extension and commit signature has exactly this length —
/// the consensus verifier refuses any other length before parsing a byte (RZ-1).
pub const CONSENSUS_SIG_LEN: usize =
    4 + (4 + (4 + 32 + 32 * 133) + 4 + 32 * 10 + 56) + (4 + (4 + 32 + 32 * 133) + 4 + 32 * 5);

/// The exact length of a public key from `generate_consensus`: 4 (the level count) + 4 (the top
/// tree's LMS type) + 4 (the top tree's LM-OTS type) + 16 (the top tree's identifier) + 32 (the
/// top tree's root hash) = 60 bytes.
pub const CONSENSUS_PK_LEN: usize = 4 + 4 + 4 + 16 + 32;

/// The first 12 bytes of every public key from `generate_consensus`, each number a big-endian
/// u32: the level count (2), the TOP tree's LMS type (6: height 10) and the TOP tree's LM-OTS
/// type (2: W2). The prefix names the level count and the top tree's two types only. The bottom
/// tree's types are in no public key (each signature carries them), so a key with this prefix
/// over another bottom tree has the shape; its signatures then have another length than
/// `CONSENSUS_SIG_LEN`, and the consensus verifier refuses those by their length. The 48 bytes
/// behind the prefix (the identifier and the root hash) are different for every key.
/// `the_shape_constant_is_the_prefix_of_a_generated_consensus_key` pins both constants against
/// a key that `generate_consensus` makes.
pub const CONSENSUS_PK_PREFIX: [u8; 12] = [0, 0, 0, 2, 0, 0, 0, 6, 0, 0, 0, 2];

/// Do these bytes have the shape of a consensus public key: exactly `CONSENSUS_PK_LEN` bytes
/// that start with `CONSENSUS_PK_PREFIX`? Every key `generate_consensus` makes has it. The
/// answer says nothing about who holds the key or whether its tree exists: it is the free
/// first look a node's own doors and the operator tools take at a key before they queue,
/// propose or sign anything that names it. It is not a rule of block validity: no block is
/// judged by it.
pub fn is_consensus_public_key(bytes: &[u8]) -> bool {
    bytes.len() == CONSENSUS_PK_LEN && bytes.starts_with(&CONSENSUS_PK_PREFIX)
}

/// The height of the top tree of a consensus key (LMS H10), as `generate_consensus` asks for it
/// and as `CONSENSUS_SIG_LEN` counts its authentication path.
const CONSENSUS_TOP_TREE_HEIGHT: u32 = 10;

/// The height of each bottom tree of a consensus key (LMS H5), as `generate_consensus` asks for
/// it and as `CONSENSUS_SIG_LEN` counts its authentication path.
const CONSENSUS_BOTTOM_TREE_HEIGHT: u32 = 5;

/// The leaves of the top tree of a consensus key: 1,024, one for each bottom tree the key can
/// ever build.
pub const TOP_TREE_LEAVES: u64 = 1 << CONSENSUS_TOP_TREE_HEIGHT;

/// The leaves of one bottom tree of a consensus key: 32, the signatures one bottom tree gives.
pub const BOTTOM_TREE_LEAVES: u64 = 1 << CONSENSUS_BOTTOM_TREE_HEIGHT;

// The two trees together are the whole key: 1,024 bottom trees of 32 leaves each.
const _: () = assert!(TOP_TREE_LEAVES * BOTTOM_TREE_LEAVES == CONSENSUS_CAPACITY);

/// The level word of a consensus signature (its first four bytes, a big-endian u32): the number
/// of signed public keys that stand in front of the bottom signature, one for a two-level key.
const CONSENSUS_SIG_LEVEL_WORD: u32 = 1;

/// Where the TOP tree's leaf number stands in a consensus signature: a big-endian u32 right
/// behind the level word. It is the first word of the top tree's signature over the bottom
/// tree's public key, and it says which bottom tree signed.
pub const TOP_LEAF_AT: usize = 4;

/// Where the BOTTOM tree's leaf number stands in a consensus signature: a big-endian u32 behind
/// the level word (4 bytes), the top tree's signature (4 + (4 + 32 + 32·133) + 4 + 32·10 = 4,620
/// bytes) and the bottom tree's public key (56 bytes). It is the first word of the bottom
/// signature, and it says which leaf of that bottom tree signed.
/// `the_leaf_words_stand_where_the_signature_layout_puts_them` pins both offsets against the
/// length formula of `CONSENSUS_SIG_LEN` and against a signature the vendored signer makes.
pub const BOTTOM_LEAF_AT: usize = 4680;

// The bottom tree's public key ends right in front of the bottom leaf word, and the bottom
// signature that starts with that word ends the signature.
const _: () = assert!(
    TOP_LEAF_AT + (4 + (4 + 32 + 32 * 133) + 4 + 32 * CONSENSUS_TOP_TREE_HEIGHT as usize) + 56 == BOTTOM_LEAF_AT
);
const _: () = assert!(
    BOTTOM_LEAF_AT + (4 + (4 + 32 + 32 * 133) + 4 + 32 * CONSENSUS_BOTTOM_TREE_HEIGHT as usize) == CONSENSUS_SIG_LEN
);

/// The leaf number of a consensus signature: the position its signer stood at before it made
/// this signature, which is the one-time leaf the signature used, counted over the whole key
/// (top leaf × `BOTTOM_TREE_LEAVES` + bottom leaf: 0 for a key's first signature,
/// `CONSENSUS_CAPACITY` − 1 for its last). A signer's position only moves up and every
/// signature uses the leaf at the position, so two signatures of one key carry one leaf number
/// only when they used one leaf. With it a node can tell which leaf a signature of its own key
/// used.
///
/// `Some` only for exactly `CONSENSUS_SIG_LEN` bytes whose level word is that of a two-level
/// key, whose top leaf is inside the top tree (below `TOP_TREE_LEAVES`) and whose bottom leaf
/// is inside a bottom tree (below `BOTTOM_TREE_LEAVES`); `None` for anything else. It reads
/// these three words and nothing more. It checks no signature: the number says which leaf was
/// used only for a signature that verifies under the key in question. Total: no input panics,
/// and no byte outside `sig` is read.
pub fn leaf_index(sig: &[u8]) -> Option<u64> {
    if sig.len() != CONSENSUS_SIG_LEN || be_word(sig, 0)? != CONSENSUS_SIG_LEVEL_WORD {
        return None;
    }
    let top = u64::from(be_word(sig, TOP_LEAF_AT)?);
    let bottom = u64::from(be_word(sig, BOTTOM_LEAF_AT)?);
    if top >= TOP_TREE_LEAVES || bottom >= BOTTOM_TREE_LEAVES {
        return None;
    }
    Some(top * BOTTOM_TREE_LEAVES + bottom)
}

/// The big-endian u32 whose four bytes start at `at`, the byte order in which the vendored
/// serializer writes a level word and a leaf number; `None` when those four bytes are not all
/// inside `bytes`.
fn be_word(bytes: &[u8], at: usize) -> Option<u32> {
    let word: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(word))
}

/// A stateful hash-based signer. `state` is the LMS/HSS private key bytes (advances on
/// every `sign`); `aux` is the hbs-lms authentication-path cache (empty ⇒ no cache);
/// `capacity` is the total signatures the tree can ever produce; `persist`, when set,
/// is the file the monotone state is durably written to BEFORE each signature is
/// released (reserve-then-sign — no reuse under any failure that preserves the last
/// durable write).
pub struct HashSigner {
    state: Vec<u8>,
    aux: Vec<u8>,
    used: u64,
    capacity: u64,
    persist: Option<PathBuf>,
    /// The expanded HSS key kept between signatures (R15). Always derived from `state`;
    /// dropped whenever `state` is replaced from outside or a persistence write fails.
    session: Option<HssSigningSession<H>>,
    /// HR-7 (v0.19.12): the account of a damaged or foreign state file the last attach
    /// retired, kept until the caller takes it to log (`take_damage_report`; this crate does
    /// not log).
    damage_report: Option<String>,
    /// The floor: a lower bound on the leaf the next signature uses (`raise_floor`). It is
    /// kept in memory, it only rises, and `sign` moves the position up to it, in the state
    /// file first, before it makes a signature. 0: no floor.
    floor: u64,
}

/// Public verifying key bytes (LMS/HSS public key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashSigPublic(pub Vec<u8>);

/// `aux_size == 0` ⇒ no cache (fine for tiny H5 keys). Otherwise keygen fills an
/// `aux_size`-byte cache that signing reuses.
fn gen_with(
    params: &[HssParameter<H>],
    capacity: u64,
    aux_size: usize,
    seed32: &[u8; 32],
) -> (HashSigner, HashSigPublic) {
    let mut seed = Seed::<H>::default();
    let need = seed.as_mut_slice().len();
    let expanded = shake256_n(DOM_HASHSIG_SEED, &[seed32], need);
    seed.as_mut_slice().copy_from_slice(&expanded);

    let mut aux = vec![0u8; aux_size];
    let (sk, vk) = if aux_size > 0 {
        let mut a: &mut [u8] = &mut aux;
        keygen::<H>(params, &seed, Some(&mut a)).expect("hbs-lms keygen (aux)")
    } else {
        keygen::<H>(params, &seed, None).expect("hbs-lms keygen")
    };
    (
        HashSigner {
            state: sk.as_slice().to_vec(),
            aux,
            used: 0,
            capacity,
            persist: None,
            session: None,
            damage_report: None,
            floor: 0,
        },
        HashSigPublic(vk.as_slice().to_vec()),
    )
}

/// The key state the vendored crate leaves after the LAST leaf of a tree: its `increment`
/// refuses to move past the final leaf and wipes the key instead — counter 0, every
/// parameter slot the end marker `0xff`, an all-zero seed (`ReferenceImplPrivateKey::wipe`,
/// `hss/reference_impl_private_key.rs`). `sign` persists exactly this behind a header of
/// `capacity`, so `encode_blob(capacity, &exhausted_state(n))` is the honest record of a
/// used-up tree — and the record HR-7 (v0.19.12) writes over a damaged or foreign state file,
/// because every release reads it as `used == capacity` and signs nothing from it. Layout: the
/// 8-byte counter, 8 parameter slots (the crate's `MAX_ALLOWED_HSS_LEVELS`, 8 by default), then
/// the seed; `hr7_the_last_leaf_record_is_the_used_up_shape_and_attaches_unchanged` pins it
/// against a tree signed to its end.
fn exhausted_state(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    for b in v.iter_mut().skip(8).take(8) {
        *b = 0xff;
    }
    v
}

/// HR-7 (v0.19.12): keep the bytes of a damaged or foreign state file beside it, as
/// `<file name>.damaged-<unix seconds>`, before the file is rewritten. The copy is created new
/// (owner-only on Unix: the bytes may hold the tree's key), its data fsynced, and it is never
/// read again; its directory entry is made durable by the directory fsync of the rewrite that
/// follows in the same directory. A name already taken gets a `-<n>` suffix, so no earlier
/// copy is overwritten; a copy that cannot be written whole is removed.
///
/// At most [`MAX_DAMAGED_COPIES`] copies are kept beside one file: while that many names of
/// the form `<file name>.damaged-…` stand in the directory no further copy is made and the
/// answer is `Ok(None)`. The copies that stand are never removed or replaced here. A
/// directory whose names cannot be listed counts as holding none.
fn keep_damaged_copy(path: &Path, bytes: &[u8]) -> std::io::Result<Option<PathBuf>> {
    use std::io::Write;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the state file path has no file name"))?
        .to_string_lossy()
        .into_owned();
    if damaged_copies_beside(path, &name) >= MAX_DAMAGED_COPIES {
        return Ok(None);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for n in 0u32..100 {
        let suffix = if n == 0 { String::new() } else { format!("-{n}") };
        let copy = path.with_file_name(format!("{name}.damaged-{secs}{suffix}"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&copy) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&copy);
            return Err(e);
        }
        return Ok(Some(copy));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "every damaged-copy name for this second is taken",
    ))
}

/// How many copies of damaged bytes are kept beside one state file at most
/// (`keep_damaged_copy`).
const MAX_DAMAGED_COPIES: usize = 3;

/// How many names of the form `<name>.damaged-…` stand in the directory of `path`, `name`
/// being the file name of `path`. A directory that cannot be listed answers 0.
fn damaged_copies_beside(path: &Path, name: &str) -> usize {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let prefix = format!("{name}.damaged-");
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .count(),
        Err(_) => 0,
    }
}

/// Serialize the monotone signer state as `used(8 LE) ‖ hbs-lms-state`.
fn encode_blob(used: u64, state: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + state.len());
    v.extend_from_slice(&used.to_le_bytes());
    v.extend_from_slice(state);
    v
}

// The state file is written by `crate::fsutil::write_atomic_private` (imported above): a temp
// file created new with mode 0600 + fsync(file) + rename + fsync(directory), so the file is its
// owner's alone from its first byte and a link at the temp name is never written through. The
// write returns only once the bytes and the directory entry are on stable storage (the module
// docs of `fsutil` say why both are needed), and the signature that depends on the write is
// released only after it returns. These places write the file: `sign`, before each signature
// is released and when it settles a raised floor; the retire of a damaged or foreign file
// (`retire_damaged`, reached from `attach_persistence_with_floor` and from `attach_state`),
// once, with the record of a used-up tree; and `attach_state` for a floor at the end of the
// tree over this key's state at a lower position, with the same record.

/// The leaf counter hbs-lms keeps inside the compressed private key (first 8 bytes, big
/// endian: `CompressedUsedLeafsIndexes::count`). It is the ground truth of the position;
/// `used` in our blob header mirrors it.
fn state_count(state: &[u8]) -> Option<u64> {
    state.get(..8).map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")))
}

/// The same compressed private key moved to leaf `count` (the key is seed + parameters +
/// position; nothing else changes). Used to fast-forward past leaves that may have been
/// consumed but whose record is not trusted — skipping leaves is always safe, reusing one
/// never is.
fn state_at(state: &[u8], count: u64) -> Vec<u8> {
    let mut v = state.to_vec();
    if v.len() >= 8 {
        v[..8].copy_from_slice(&count.to_be_bytes());
    }
    v
}

/// What stands at a state path, as [`read_state_entry`] found it. The class is decided only by
/// what was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateEntry {
    /// The path names nothing: no file, no directory, no link.
    Absent,
    /// A regular file, read whole. `real` is the path that was read and that is written from
    /// here on: the path itself, or the file a link at the path leads to. The bytes can be
    /// anything, also none at all: what they are worth is the attach's to judge.
    Bytes { real: PathBuf, bytes: Vec<u8> },
    /// An entry is at the path and its bytes could not be read whole and unchanged. The text
    /// says why. Nothing is known about the file's content.
    NotReadable(String),
}

/// The ONE reader of a signer state path. It answers one of three classes and decides them
/// only by what it read; it writes nothing, creates nothing and removes nothing.
///
/// - [`StateEntry::Absent`]: the path names nothing at all (a link that leads nowhere is an
///   entry, so it is not absent).
/// - [`StateEntry::Bytes`]: a regular file, read whole through one open handle, with the path
///   that was read. An empty file is bytes.
/// - [`StateEntry::NotReadable`]: the entry cannot be inspected; it is a link that cannot be
///   followed; it is not a regular file (a directory, a pipe, a device: never opened, so a pipe
///   cannot block the caller); the open or the read answers an error; the read gave fewer bytes
///   than the length the open file reported; the length or the time of the open file changed
///   between the look before and the look after the read; or the name no longer leads to the
///   file that was read (another file was renamed over it meanwhile).
///
/// A link at `path` is resolved here, through every link it leads over: the answer carries
/// the path of the file at the end, and the caller reads and writes that path from then on,
/// so the link stays what it is.
///
/// A file whose name leads to another file after the read (a write of the file renames a new
/// file over it) is read once more, and the second read's answer is the answer: a reader
/// that meets one write of a healthy file answers its bytes, not that it cannot be read.
pub fn read_state_entry(path: &Path) -> StateEntry {
    read_state_entry_twice(path, |file, bytes| {
        use std::io::Read;
        file.read_to_end(bytes).map(|_| ())
    })
}

/// The reason [`read_state_entry_with`] gives for a file whose name led to another file after
/// the read.
const NAME_TAKEN_WHILE_READ: &str = "another file took its name while it was read";

/// [`read_state_entry_with`], and once more when its answer is that another file took the
/// name while the file was read (`NAME_TAKEN_WHILE_READ`): the second answer is handed on
/// whatever it is, and there is no third read. Every other answer is handed on at once.
/// `read` is the read of the open file, called once for each of the two.
fn read_state_entry_twice(
    path: &Path,
    mut read: impl FnMut(&mut std::fs::File, &mut Vec<u8>) -> std::io::Result<()>,
) -> StateEntry {
    match read_state_entry_with(path, |file, bytes| read(file, bytes)) {
        StateEntry::NotReadable(why) if why == NAME_TAKEN_WHILE_READ => {
            read_state_entry_with(path, |file, bytes| read(file, bytes))
        }
        entry => entry,
    }
}

/// [`read_state_entry`] with the read of the open file handed in: `read` fills `bytes` from
/// `file`. Everything around the read (the classes, the two looks at the open file, the look
/// at the name) is the code that ships; the tests hand in a read that gives fewer bytes or
/// that changes the file while it is read.
fn read_state_entry_with(
    path: &Path,
    read: impl FnOnce(&mut std::fs::File, &mut Vec<u8>) -> std::io::Result<()>,
) -> StateEntry {
    let entry = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StateEntry::Absent,
        Err(e) => return StateEntry::NotReadable(format!("its directory entry cannot be inspected: {e}")),
        Ok(entry) => entry,
    };
    let (real, entry) = if entry.file_type().is_symlink() {
        let real = match std::fs::canonicalize(path) {
            Ok(real) => real,
            Err(e) => return StateEntry::NotReadable(format!("it is a link that cannot be followed to a file: {e}")),
        };
        match std::fs::symlink_metadata(&real) {
            Ok(entry) => (real, entry),
            Err(e) => {
                return StateEntry::NotReadable(format!("the file its link leads to cannot be inspected: {e}"))
            }
        }
    } else {
        (path.to_path_buf(), entry)
    };
    if !entry.is_file() {
        return StateEntry::NotReadable("it is not a regular file".to_string());
    }
    let mut file = match std::fs::File::open(&real) {
        Ok(file) => file,
        Err(e) => return StateEntry::NotReadable(format!("it cannot be opened: {e}")),
    };
    let before = match file.metadata() {
        Ok(look) => look,
        Err(e) => return StateEntry::NotReadable(format!("the open file cannot be inspected: {e}")),
    };
    if !before.is_file() {
        return StateEntry::NotReadable("it is not a regular file".to_string());
    }
    let mut bytes = Vec::new();
    if let Err(e) = read(&mut file, &mut bytes) {
        return StateEntry::NotReadable(format!("it cannot be read: {e}"));
    }
    let got = bytes.len() as u64;
    if got < before.len() {
        return StateEntry::NotReadable(format!(
            "the read gave {got} bytes of the {} the open file reported",
            before.len()
        ));
    }
    let after = match file.metadata() {
        Ok(look) => look,
        Err(e) => return StateEntry::NotReadable(format!("the open file cannot be inspected after the read: {e}")),
    };
    if got != before.len() || after.len() != before.len() || after.modified().ok() != before.modified().ok() {
        return StateEntry::NotReadable("its length or its time changed while it was read".to_string());
    }
    match std::fs::symlink_metadata(&real) {
        Ok(named) if same_file(&named, &after) => {}
        Ok(_) => return StateEntry::NotReadable(NAME_TAKEN_WHILE_READ.to_string()),
        Err(e) => return StateEntry::NotReadable(format!("its name cannot be inspected after the read: {e}")),
    }
    StateEntry::Bytes { real, bytes }
}

/// Are these two looks looks at one file? On Unix: the same device and the same file number.
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Off Unix a look carries no file number: the length and the time stand in for it.
#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

/// What [`HashSigner::attach_state`] found at the state path, and what the signer is after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttachOutcome {
    /// The file holds this key's own state: the signer is attached to it and stands at
    /// `position`, the highest of the file's position, the floor and the signer's own. The
    /// next signature uses the leaf `position`. Nothing was written.
    Resumed { position: u64 },
    /// The file is the record of a used-up tree, or the floor lies at the end of the tree: the
    /// signer is attached and signs nothing. Nothing was written, with one exception: where
    /// the floor lies at the end of the tree and the file held this key's state at a position
    /// below it, the record of a used-up tree was written to the file, durably, before this
    /// answer, so that no later attach resumes the tree from that file.
    UsedUp,
    /// The path names nothing. Nothing was written, and the signer is NOT attached: it is as
    /// it was before the call. What an absent file means is the caller's to decide.
    Absent,
    /// The bytes were read whole and are not this key's resumable state (an empty file, a short
    /// one, another key's, a damaged one). The tree is retired as used up, as
    /// [`HashSigner::attach_persistence_with_floor`] retires it: the bytes are kept beside the
    /// file, the file is rewritten with the record of a used-up tree, the signer is attached
    /// and signs nothing, and `take_damage_report` hands out one line. The only outcome that
    /// writes.
    Damaged,
    /// An entry is at the path and could not be read ([`StateEntry::NotReadable`]; the text
    /// says why). Nothing was written, copied or renamed, and the signer is NOT attached: it
    /// is as it was before the call. The same call can be made again later.
    ///
    /// It is also the answer when the file was read, holds this key's state below the end of
    /// the tree, the floor lies at the end of the tree, and the record of a used-up tree
    /// could not be written to the file (the text names the write's error). The file is as
    /// it was, the signer is NOT attached and is as it was before the call, and the same
    /// call, made again later, tries the same write.
    NotReadable(String),
}

/// Why [`HashSigner::sign_or_cause`] gave no signature. In every case no signature left the
/// signer, and the leaf it would have used is still unused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignRefusal {
    /// The tree is used up: every leaf is spent, or the tree was retired.
    UsedUp,
    /// The key state could not be opened, or the signing step itself answered an error.
    KeyState,
    /// The state file could not be written with the next position, so the signature that was
    /// made is dropped and the same leaf is used by the next call. `error` is the write's own.
    /// It is also the answer while the position of a raised floor could not be written
    /// (`HashSigner::raise_floor`): then no signature was made at all. The position in this
    /// signer has not moved. The file can stand one position higher all the same: a write
    /// that fails at its last step, the sync of the directory, has already renamed the new
    /// state over the file. That is safe: no signature left for that position, and the next
    /// write carries the same position or a higher one.
    StateNotWritten { path: PathBuf, error: String },
}

// ── The reserve of a tree: its first leaves and the file that records them ──────────────────

/// The leaves at the front of a consensus tree that are its RESERVE: leaves 0 to 1,023, the
/// first 32 bottom trees whole, so no bottom tree (and no leaf of the top tree) is shared
/// between the reserve and the leaves behind it. The reserve has a cursor of its own, kept in
/// the reserve file ([`ReserveRecord`]); the main state file never counts these leaves.
pub const RESERVE_LEAVES: u64 = 32 * BOTTOM_TREE_LEAVES;

/// The position at which the MAIN state file of a tree with a reserve is born: the first leaf
/// behind the reserve. A main position only moves up, so a main file born here never reaches
/// a reserve leaf, whatever release moves it.
pub const MAIN_BIRTH_POSITION: u64 = RESERVE_LEAVES;

/// The reserve's BUDGET: how many of its leaves may go to signatures that are charged to it
/// ([`ReserveCharge::Standing`], and [`ReserveCharge::Repeat`] while budget is left). The
/// one release ([`ReserveRecord::with_release`]) adds [`RESERVE_RELEASE`] to it.
pub const RESERVE_BUDGET: u64 = 768;

/// The reserve's KEPT part: the leaves the budget never reaches. They serve
/// [`ReserveCharge::Marked`] and the lock repeats made after the budget has ended. The kept
/// part has a floor ([`ReserveRecord::kept`]): no leaf is charged to the budget while no
/// more leaves are left than are kept.
pub const RESERVE_KEPT: u64 = RESERVE_LEAVES - RESERVE_BUDGET;

/// How many lock repeats ([`ReserveCharge::Repeat`] with `lock`) a tree's reserve signs after
/// its budget has ended (it is spent, or the leaves that are left are the kept ones). The
/// count is kept in the reserve file.
pub const RESERVE_LOCK_REPEATS: u64 = 64;

/// How many failures of the key state in a row a [`ReserveSigner`] takes before it tries no
/// further leaf ([`ReserveSigner::is_key_held`]).
pub const RESERVE_KEY_FAILURES: u32 = 3;

/// How many kept leaves the one release moves to the budget.
pub const RESERVE_RELEASE: u64 = 64;

// The reserve is whole bottom trees at the front of the tree, the budget and the kept part
// are the whole reserve, and the lock repeats and the release both fit into the kept part.
const _: () = assert!(RESERVE_LEAVES % BOTTOM_TREE_LEAVES == 0 && RESERVE_LEAVES < CONSENSUS_CAPACITY);
const _: () = assert!(RESERVE_BUDGET + RESERVE_KEPT == RESERVE_LEAVES);
const _: () = assert!(RESERVE_LOCK_REPEATS + RESERVE_RELEASE <= RESERVE_KEPT);

/// May a main state file of a tree stand at `position`, given whether a live reserve file of
/// that tree exists on the home (`live_reserve`: the reader's class
/// [`ReserveClass::Usable`])? A main position below [`RESERVE_LEAVES`] is refused while a
/// live reserve file of that tree exists: the leaves below it are the reserve's, under the
/// reserve's own cursor. Without a live reserve file every position is allowed (a tree that
/// has no reserve signs from its front). Pure; the caller acts on the answer.
pub fn main_position_allowed(position: u64, live_reserve: bool) -> bool {
    !(live_reserve && position < RESERVE_LEAVES)
}

/// The first eight bytes of every reserve file.
pub const RESERVE_MAGIC: [u8; 8] = *b"HKRESERV";

/// The format version of the reserve file: a little-endian u32 behind the magic.
pub const RESERVE_VERSION: u32 = 1;

/// The length of one certificate digest in a reserve record.
pub const RESERVE_DIGEST_LEN: usize = 32;

/// How many certificate digests one reserve record lists at most.
pub const RESERVE_MAX_DIGESTS: usize = 4;

/// The longest certificate a pending reserve record holds, in bytes.
pub const RESERVE_MAX_CERT_LEN: usize = 256 * 1024;

/// The length of the check value that ends a reserve file.
const RESERVE_CHECK_LEN: usize = 32;

// Where each field of a reserve file stands (see `ReserveRecord::encode` for the layout).
const RESERVE_AT_VERSION: usize = 8;
const RESERVE_AT_EPOCH: usize = 12;
const RESERVE_AT_KEY_ID: usize = 20;
const RESERVE_AT_STATUS: usize = 52;
const RESERVE_AT_RELEASED: usize = 53;
const RESERVE_AT_DIGEST_COUNT: usize = 54;
const RESERVE_AT_SPARE: usize = 55;
const RESERVE_AT_CURSOR: usize = 56;
const RESERVE_AT_BUDGET_USED: usize = 64;
const RESERVE_AT_MARKED_SPENT: usize = 72;
const RESERVE_AT_REPEAT_SPENT: usize = 80;
const RESERVE_AT_LOCK_REPEATS: usize = 88;
const RESERVE_AT_DIGESTS: usize = 96;
const RESERVE_AT_CERT_LEN: usize = RESERVE_AT_DIGESTS + RESERVE_MAX_DIGESTS * RESERVE_DIGEST_LEN;
const RESERVE_AT_CERT: usize = RESERVE_AT_CERT_LEN + 4;

/// The length of the shortest reserve file: every fixed field, no certificate bytes, and the
/// check value. A file is exactly this long plus the certificate length it states.
pub const RESERVE_MIN_LEN: usize = RESERVE_AT_CERT + RESERVE_CHECK_LEN;

const _: () = assert!(RESERVE_AT_KEY_ID + 32 == RESERVE_AT_STATUS && RESERVE_AT_LOCK_REPEATS + 8 == RESERVE_AT_DIGESTS);
const _: () = assert!(RESERVE_AT_CERT_LEN == 224 && RESERVE_AT_CERT == 228 && RESERVE_MIN_LEN == 260);

/// The tag of a reserve record's key id, used for nothing else.
const DOM_RESERVE_KEY_ID: &str = "hk/v1/signer-reserve-key-id";

/// The tag of a reserve file's check value, used for nothing else.
const DOM_RESERVE_CHECK: &str = "hk/v1/signer-reserve-check";

/// The key id a reserve record carries: SHAKE-256 of the tree's public key bytes under a tag
/// of its own. It says which tree a reserve file belongs to.
pub fn reserve_key_id(public_key: &[u8]) -> [u8; 32] {
    shake256_32(DOM_RESERVE_KEY_ID, &[public_key])
}

/// The check value over `body`, everything of a reserve file in front of the check value.
fn reserve_check(body: &[u8]) -> [u8; RESERVE_CHECK_LEN] {
    shake256_32(DOM_RESERVE_CHECK, &[body])
}

/// The name of the reserve file of the tree of `epoch`, in the node's home:
/// `signer_reserve_e{E}.bin`, for epoch 0 too. No name of a main state file has this form.
pub fn reserve_file_name(epoch: u64) -> String {
    format!("signer_reserve_e{epoch}.bin")
}

/// The epoch a reserve file name carries: `Some` only for exactly the name
/// [`reserve_file_name`] gives for that epoch (no sign, no leading zero, nothing in front or
/// behind), `None` for every other name. Reads the name only.
pub fn reserve_file_epoch(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("signer_reserve_e")?.strip_suffix(".bin")?;
    let epoch: u64 = digits.parse().ok()?;
    if reserve_file_name(epoch) == name {
        Some(epoch)
    } else {
        None
    }
}

/// Where a reserve record stands in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveStatus {
    /// The tree's certificate was issued on this home and has not been made live: the record
    /// holds the certificate's bytes. No reserve leaf signs.
    Pending,
    /// The tree is live on this home: the reserve's leaves are under this record's cursor.
    Live,
    /// The record is closed for good: no reserve leaf of this tree signs on this home.
    Void,
}

impl ReserveStatus {
    /// The byte that stands for this status in the file. Zero stands for none, so a file of
    /// zero bytes carries no status.
    fn byte(self) -> u8 {
        match self {
            ReserveStatus::Pending => 1,
            ReserveStatus::Live => 2,
            ReserveStatus::Void => 3,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(ReserveStatus::Pending),
            2 => Some(ReserveStatus::Live),
            3 => Some(ReserveStatus::Void),
            _ => None,
        }
    }
}

impl std::fmt::Display for ReserveStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ReserveStatus::Pending => "pending",
            ReserveStatus::Live => "live",
            ReserveStatus::Void => "void",
        })
    }
}

/// What a reserve leaf is taken for ([`ReserveRecord::taken`]): it decides which count the
/// leaf is charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveCharge {
    /// A signature for a marked value (a value that carries this seat's own rotation
    /// certificate). Not charged to the budget; counted on its own; bounded only by the
    /// reserve's last leaf.
    Marked,
    /// A signature in a standing chain. Charged to the budget, and refused once the budget
    /// is spent or the leaves that are left are the kept ones ([`ReserveRecord::kept`]).
    Standing,
    /// A signature made again for a place the seat has signed before. Charged to the budget
    /// while budget is left ([`ReserveRecord::budget_left`]). After that only a repeat of a
    /// lock (`lock`) is still taken, at most [`RESERVE_LOCK_REPEATS`] times per tree, counted
    /// on its own. Every repeat is also counted as a repeat.
    Repeat { lock: bool },
}

/// Why a transition of a reserve record is refused, or why a signer of the reserve asked its
/// record for no leaf ([`ReserveRefusal::KeyNotOpened`], [`ReserveRefusal::KeyHeld`]). The
/// record is unchanged in every case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveRefusal {
    /// The transition is for a pending record, and the record has this status.
    NotPending(ReserveStatus),
    /// The transition is for a live record, and the record has this status.
    NotLive(ReserveStatus),
    /// The record already lists [`RESERVE_MAX_DIGESTS`] certificate digests.
    DigestsFull,
    /// The record already lists this certificate digest.
    DigestListed,
    /// A pending record holds its certificate's bytes, and none were given.
    CertificateEmpty,
    /// The certificate is longer than [`RESERVE_MAX_CERT_LEN`].
    CertificateTooLong { len: usize },
    /// Every leaf of the reserve is spent: the cursor stands at [`RESERVE_LEAVES`].
    Spent,
    /// The budget is spent, and the charge is one the budget has to carry.
    BudgetSpent,
    /// The budget is spent and [`RESERVE_LOCK_REPEATS`] lock repeats have been made since.
    LockRepeatsSpent,
    /// The one release of this tree has been made.
    Released,
    /// The budget is not spent, and the leaves that are left are the kept ones: `left`
    /// leaves are left and `kept` of them are kept for marked values and lock repeats
    /// ([`ReserveRecord::kept`]), so the charge, which the budget has to carry, takes none.
    KeptLeaves { left: u64, kept: u64 },
    /// The release is not made, and stays to be made: `left` leaves are left, fewer than
    /// the [`RESERVE_RELEASE`] it moves.
    TooFewLeft { left: u64 },
    /// The key state of the reserve could not be opened at `leaf`, the leaf the record would
    /// have given. Nothing was written and the leaf is not spent ([`ReserveSigner::sign`]).
    KeyNotOpened { leaf: u64 },
    /// The key state of the reserve failed `failures` times in a row, so the signer takes no
    /// further leaf ([`ReserveSigner::is_key_held`]). Nothing was written.
    KeyHeld { failures: u32 },
}

impl std::fmt::Display for ReserveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReserveRefusal::NotPending(status) => write!(f, "the reserve record is {status}, not pending"),
            ReserveRefusal::NotLive(status) => write!(f, "the reserve record is {status}, not live"),
            ReserveRefusal::DigestsFull => {
                write!(f, "the reserve record already lists {RESERVE_MAX_DIGESTS} certificate digests")
            }
            ReserveRefusal::DigestListed => write!(f, "the reserve record already lists this certificate digest"),
            ReserveRefusal::CertificateEmpty => {
                write!(f, "a pending reserve record holds its certificate's bytes, and none were given")
            }
            ReserveRefusal::CertificateTooLong { len } => write!(
                f,
                "the certificate is {len} bytes; a reserve record holds at most {RESERVE_MAX_CERT_LEN}"
            ),
            ReserveRefusal::Spent => write!(f, "every leaf of the reserve is spent"),
            ReserveRefusal::BudgetSpent => write!(f, "the reserve's budget is spent"),
            ReserveRefusal::LockRepeatsSpent => write!(
                f,
                "the reserve's budget is spent and its {RESERVE_LOCK_REPEATS} lock repeats have been made"
            ),
            ReserveRefusal::Released => write!(f, "the reserve's one release has been made"),
            ReserveRefusal::KeptLeaves { left, kept } => write!(
                f,
                "the reserve has {left} leaves left and keeps {kept} for marked values and lock repeats, so none is \
                 charged to its budget"
            ),
            ReserveRefusal::TooFewLeft { left } => write!(
                f,
                "the reserve has {left} leaves left, fewer than the {RESERVE_RELEASE} a release moves: the release \
                 is not made and stays to be made"
            ),
            ReserveRefusal::KeyNotOpened { leaf } => write!(
                f,
                "the key state of the reserve could not be opened at leaf {leaf}; nothing was written and that leaf \
                 is not spent"
            ),
            ReserveRefusal::KeyHeld { failures } => write!(
                f,
                "the key state of the reserve failed {failures} times in a row, so no further reserve leaf is tried"
            ),
        }
    }
}

/// Why bytes are not a reserve record ([`ReserveRecord::decode`]), or not the record of the
/// tree that was asked for ([`read_reserve_entry`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveDefect {
    /// Fewer bytes than the shortest reserve file ([`RESERVE_MIN_LEN`]).
    Short { len: usize },
    /// The first eight bytes are not [`RESERVE_MAGIC`].
    Magic,
    /// The version is not [`RESERVE_VERSION`].
    Version { found: u32 },
    /// The certificate length the bytes state is above [`RESERVE_MAX_CERT_LEN`].
    CertificateLength { stated: usize },
    /// The bytes are `len` long, and the certificate length they state makes a file of
    /// `stated` bytes.
    Length { len: usize, stated: usize },
    /// The check value at the end is not the check value of the bytes in front of it.
    Check,
    /// The check value holds and the named field is outside what a record can hold.
    Field(&'static str),
    /// A whole record of another epoch than the one asked for.
    Epoch { found: u64, asked: u64 },
}

impl std::fmt::Display for ReserveDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReserveDefect::Short { len } => {
                write!(f, "{len} bytes; the shortest reserve file has {RESERVE_MIN_LEN}")
            }
            ReserveDefect::Magic => write!(f, "it does not start as a reserve file starts"),
            ReserveDefect::Version { found } => {
                write!(f, "its format version is {found}; this node reads version {RESERVE_VERSION}")
            }
            ReserveDefect::CertificateLength { stated } => write!(
                f,
                "it states a certificate of {stated} bytes; a reserve file holds at most {RESERVE_MAX_CERT_LEN}"
            ),
            ReserveDefect::Length { len, stated } => {
                write!(f, "{len} bytes; the certificate length it states makes a file of {stated}")
            }
            ReserveDefect::Check => write!(f, "its check value does not hold"),
            ReserveDefect::Field(field) => write!(f, "its {field} is outside what a reserve record can hold"),
            ReserveDefect::Epoch { found, asked } => {
                write!(f, "it is the record of epoch {found}, not of epoch {asked}")
            }
        }
    }
}

/// The little-endian u64 whose eight bytes start at `at`; `None` when they are not all inside
/// `bytes`.
fn le_u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let word: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(word))
}

/// The little-endian u32 whose four bytes start at `at`; `None` when they are not all inside
/// `bytes`.
fn le_u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let word: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(word))
}

/// The 32 bytes that start at `at`; `None` when they are not all inside `bytes`.
fn block_at(bytes: &[u8], at: usize) -> Option<[u8; 32]> {
    bytes.get(at..at.checked_add(32)?)?.try_into().ok()
}

/// The certificate bytes of a pending record, checked: not empty and at most
/// [`RESERVE_MAX_CERT_LEN`] bytes.
fn checked_certificate(certificate: &[u8]) -> Result<Vec<u8>, ReserveRefusal> {
    if certificate.is_empty() {
        return Err(ReserveRefusal::CertificateEmpty);
    }
    if certificate.len() > RESERVE_MAX_CERT_LEN {
        return Err(ReserveRefusal::CertificateTooLong { len: certificate.len() });
    }
    Ok(certificate.to_vec())
}

/// The record a reserve file (`signer_reserve_e{E}.bin`) holds: the birth record of one tree
/// on this home, and from the moment the tree is live the cursor and the counts of its
/// reserve leaves.
///
/// A value of this type is always a record the file format can hold: it is made only by
/// [`born_pending`](Self::born_pending), [`born_live`](Self::born_live),
/// [`decode`](Self::decode) and the transitions below, and each of them keeps every field
/// inside its bounds. So [`encode`](Self::encode) cannot fail, and `decode(encode(r)) == r`.
///
/// What it holds:
/// - the epoch and the key id of the tree ([`reserve_key_id`] of its public key);
/// - the status ([`ReserveStatus`]);
/// - the cursor: the reserve leaf the next reserve signature uses, 0 to
///   [`RESERVE_LEAVES`]; at [`RESERVE_LEAVES`] every reserve leaf is spent;
/// - the budget used: the leaves charged to the budget, never above the budget's limit
///   ([`RESERVE_BUDGET`], plus [`RESERVE_RELEASE`] once the release is made);
/// - the marked leaves ([`ReserveCharge::Marked`]) and the repeat leaves
///   ([`ReserveCharge::Repeat`]), two counts of leaves spent;
/// - the lock repeats made after the budget had ended (spent, or closed for the kept
///   leaves, see [`kept`](Self::kept)), never above [`RESERVE_LOCK_REPEATS`];
/// - whether the one release has been made;
/// - up to [`RESERVE_MAX_DIGESTS`] digests of certificates issued on this home for this
///   tree, oldest first;
/// - while the record is pending, and only then: the bytes of the newest of those
///   certificates.
///
/// Every leaf the cursor passes through [`taken`](Self::taken) is charged to exactly one of
/// the budget, the marked leaves and the lock repeats, so their sum is never above the
/// cursor; the cursor can stand above the sum, because [`raised_to`](Self::raised_to) moves
/// it alone.
///
/// The transitions are pure: each answers a NEW record and leaves this one as it is. The
/// caller writes the new record ([`write_reserve`]) before it acts on it: a leaf taken from
/// the reserve signs only after the record with the cursor behind it is on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveRecord {
    epoch: u64,
    key_id: [u8; 32],
    status: ReserveStatus,
    released: bool,
    cursor: u64,
    budget_used: u64,
    marked_spent: u64,
    repeat_spent: u64,
    lock_repeats: u64,
    digests: Vec<[u8; RESERVE_DIGEST_LEN]>,
    certificate: Vec<u8>,
}

impl ReserveRecord {
    /// The record an issuer writes when it issues the certificate that brings the tree of
    /// `epoch` with the public key `public_key`: PENDING, the cursor and every count at 0,
    /// one digest (`digest`, the digest of that certificate) and the certificate's bytes.
    /// Refused when `certificate` is empty or longer than [`RESERVE_MAX_CERT_LEN`].
    pub fn born_pending(
        epoch: u64,
        public_key: &[u8],
        digest: [u8; RESERVE_DIGEST_LEN],
        certificate: &[u8],
    ) -> Result<Self, ReserveRefusal> {
        let certificate = checked_certificate(certificate)?;
        Ok(Self { status: ReserveStatus::Pending, digests: vec![digest], certificate, ..Self::born_live(epoch, public_key) })
    }

    /// The record of a tree that is made together with its key (a key generation on this
    /// home, where no certificate brings the tree): LIVE, the cursor and every count at 0, no
    /// digest and no certificate.
    pub fn born_live(epoch: u64, public_key: &[u8]) -> Self {
        Self {
            epoch,
            key_id: reserve_key_id(public_key),
            status: ReserveStatus::Live,
            released: false,
            cursor: 0,
            budget_used: 0,
            marked_spent: 0,
            repeat_spent: 0,
            lock_repeats: 0,
            digests: Vec::new(),
            certificate: Vec::new(),
        }
    }

    /// The epoch of the tree this record belongs to.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The key id of the tree this record belongs to.
    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    /// Is this the record of the tree with the public key `public_key`?
    pub fn is_for_key(&self, public_key: &[u8]) -> bool {
        self.key_id == reserve_key_id(public_key)
    }

    /// The status of the record.
    pub fn status(&self) -> ReserveStatus {
        self.status
    }

    /// The reserve leaf the next reserve signature uses; [`RESERVE_LEAVES`] when every leaf
    /// is spent.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// The reserve leaves that are left: [`RESERVE_LEAVES`] less the cursor.
    pub fn left(&self) -> u64 {
        RESERVE_LEAVES.saturating_sub(self.cursor)
    }

    /// The leaves charged to the budget so far.
    pub fn budget_used(&self) -> u64 {
        self.budget_used
    }

    /// The budget's limit: [`RESERVE_BUDGET`], plus [`RESERVE_RELEASE`] once the release is
    /// made.
    pub fn budget_limit(&self) -> u64 {
        if self.released {
            RESERVE_BUDGET + RESERVE_RELEASE
        } else {
            RESERVE_BUDGET
        }
    }

    /// How many more leaves can be charged to the budget: the limit less what is used, and
    /// never more than the leaves that are left above the kept ones ([`kept`](Self::kept)).
    /// Never below 0. For a live record it is 0 exactly when [`taken`](Self::taken) refuses
    /// a charge the budget has to carry.
    pub fn budget_left(&self) -> u64 {
        self.budget_limit().saturating_sub(self.budget_used).min(self.left().saturating_sub(self.kept()))
    }

    /// The leaves the budget does not reach as the record stands, the floor of the kept
    /// part: [`RESERVE_KEPT`], less [`RESERVE_RELEASE`] once the release is made, less the
    /// leaves already spent for marked values and for lock repeats, and never below 0. A
    /// leaf is charged to the budget only while more leaves are left than this. So a leaf
    /// the cursor passes without a charge (a raise, a leaf that is given up) comes out of
    /// the budget's side, and the kept leaves stay for what they are kept for.
    pub fn kept(&self) -> u64 {
        let whole = if self.released { RESERVE_KEPT - RESERVE_RELEASE } else { RESERVE_KEPT };
        whole.saturating_sub(self.marked_spent).saturating_sub(self.lock_repeats)
    }

    /// The leaves spent for marked values ([`ReserveCharge::Marked`]).
    pub fn marked_spent(&self) -> u64 {
        self.marked_spent
    }

    /// The leaves spent for repeats ([`ReserveCharge::Repeat`]), charged to the budget or not.
    pub fn repeat_spent(&self) -> u64 {
        self.repeat_spent
    }

    /// The lock repeats made after the budget had ended: it was spent, or the leaves that
    /// were left were the kept ones.
    pub fn lock_repeats(&self) -> u64 {
        self.lock_repeats
    }

    /// Has the one release been made?
    pub fn is_released(&self) -> bool {
        self.released
    }

    /// The digests of the certificates issued on this home for this tree, oldest first.
    pub fn digests(&self) -> &[[u8; RESERVE_DIGEST_LEN]] {
        &self.digests
    }

    /// Does the record list `digest`?
    pub fn lists(&self, digest: &[u8; RESERVE_DIGEST_LEN]) -> bool {
        self.digests.contains(digest)
    }

    /// The bytes of the newest certificate, while the record is pending; `None` for a live
    /// and for a void record, which hold none.
    pub fn certificate(&self) -> Option<&[u8]> {
        match self.status {
            ReserveStatus::Pending => Some(&self.certificate[..]),
            ReserveStatus::Live | ReserveStatus::Void => None,
        }
    }

    /// The bytes of the reserve file for this record. Every number little-endian:
    ///
    /// | at | bytes | field |
    /// |---|---|---|
    /// | 0 | 8 | [`RESERVE_MAGIC`] |
    /// | 8 | 4 | [`RESERVE_VERSION`] |
    /// | 12 | 8 | the epoch |
    /// | 20 | 32 | the key id |
    /// | 52 | 1 | the status: 1 pending, 2 live, 3 void |
    /// | 53 | 1 | the release: 0 not made, 1 made |
    /// | 54 | 1 | the number of digests, 0 to 4 |
    /// | 55 | 1 | a spare byte, 0 |
    /// | 56 | 8 | the cursor |
    /// | 64 | 8 | the budget used |
    /// | 72 | 8 | the marked leaves |
    /// | 80 | 8 | the repeat leaves |
    /// | 88 | 8 | the lock repeats after the budget |
    /// | 96 | 4 × 32 | the digest slots, the unused ones all zero |
    /// | 224 | 4 | the length of the certificate's bytes (0 unless pending) |
    /// | 228 | that length | the certificate's bytes |
    /// | behind them | 32 | the check value: SHAKE-256 over every byte in front of it, under its own tag |
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESERVE_MIN_LEN + self.certificate.len());
        out.extend_from_slice(&RESERVE_MAGIC);
        out.extend_from_slice(&RESERVE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.key_id);
        out.push(self.status.byte());
        out.push(u8::from(self.released));
        out.push(self.digests.len() as u8);
        out.push(0);
        out.extend_from_slice(&self.cursor.to_le_bytes());
        out.extend_from_slice(&self.budget_used.to_le_bytes());
        out.extend_from_slice(&self.marked_spent.to_le_bytes());
        out.extend_from_slice(&self.repeat_spent.to_le_bytes());
        out.extend_from_slice(&self.lock_repeats.to_le_bytes());
        for slot in 0..RESERVE_MAX_DIGESTS {
            match self.digests.get(slot) {
                Some(digest) => out.extend_from_slice(digest),
                None => out.extend_from_slice(&[0u8; RESERVE_DIGEST_LEN]),
            }
        }
        out.extend_from_slice(&(self.certificate.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.certificate);
        let check = reserve_check(&out);
        out.extend_from_slice(&check);
        out
    }

    /// Read the bytes of a reserve file. Pure and total: any bytes at all are answered with a
    /// record or with the defect that was found first, never with a panic, and the only
    /// allocation made from a length in the bytes (the certificate's) is made after that
    /// length was found to be exactly what the bytes hold.
    ///
    /// In this order: at least [`RESERVE_MIN_LEN`] bytes; the magic; the version; the stated
    /// certificate length at most [`RESERVE_MAX_CERT_LEN`] and the bytes exactly as long as
    /// it makes the file; the check value over every byte in front of it; then every field
    /// inside its bounds (the status one of the three; the release 0 or 1; at most
    /// [`RESERVE_MAX_DIGESTS`] digests; the spare byte 0; the cursor at most
    /// [`RESERVE_LEAVES`]; the budget used at most its limit; the marked and the repeat
    /// leaves at most [`RESERVE_LEAVES`]; the lock repeats at most [`RESERVE_LOCK_REPEATS`];
    /// the budget used, the marked leaves and the lock repeats together at most the cursor;
    /// the repeat leaves at least the lock repeats and at most the budget used plus the lock
    /// repeats; the unused digest slots all zero; a pending record with at least one digest
    /// and with certificate bytes, any other record without certificate bytes).
    ///
    /// There is no reading of damaged bytes as a fresh record: a file that fails here gives
    /// no cursor at all.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReserveDefect> {
        let len = bytes.len();
        if len < RESERVE_MIN_LEN {
            return Err(ReserveDefect::Short { len });
        }
        if bytes.get(..RESERVE_AT_VERSION) != Some(&RESERVE_MAGIC[..]) {
            return Err(ReserveDefect::Magic);
        }
        let version = le_u32_at(bytes, RESERVE_AT_VERSION).ok_or(ReserveDefect::Short { len })?;
        if version != RESERVE_VERSION {
            return Err(ReserveDefect::Version { found: version });
        }
        let cert_len = le_u32_at(bytes, RESERVE_AT_CERT_LEN).ok_or(ReserveDefect::Short { len })? as usize;
        if cert_len > RESERVE_MAX_CERT_LEN {
            return Err(ReserveDefect::CertificateLength { stated: cert_len });
        }
        let stated = RESERVE_MIN_LEN + cert_len;
        if len != stated {
            return Err(ReserveDefect::Length { len, stated });
        }
        let (body, check) = bytes.split_at(len - RESERVE_CHECK_LEN);
        if check != &reserve_check(body)[..] {
            return Err(ReserveDefect::Check);
        }

        let short = ReserveDefect::Short { len };
        let epoch = le_u64_at(body, RESERVE_AT_EPOCH).ok_or(short.clone())?;
        let key_id = block_at(body, RESERVE_AT_KEY_ID).ok_or(short.clone())?;
        let status = body
            .get(RESERVE_AT_STATUS)
            .copied()
            .and_then(ReserveStatus::from_byte)
            .ok_or(ReserveDefect::Field("status"))?;
        let released = match body.get(RESERVE_AT_RELEASED).copied() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(ReserveDefect::Field("release flag")),
        };
        let digest_count = match body.get(RESERVE_AT_DIGEST_COUNT).copied() {
            Some(count) if usize::from(count) <= RESERVE_MAX_DIGESTS => usize::from(count),
            _ => return Err(ReserveDefect::Field("digest count")),
        };
        if body.get(RESERVE_AT_SPARE).copied() != Some(0) {
            return Err(ReserveDefect::Field("spare byte"));
        }
        let cursor = le_u64_at(body, RESERVE_AT_CURSOR).ok_or(short.clone())?;
        if cursor > RESERVE_LEAVES {
            return Err(ReserveDefect::Field("cursor"));
        }
        let budget_used = le_u64_at(body, RESERVE_AT_BUDGET_USED).ok_or(short.clone())?;
        let budget_limit = if released { RESERVE_BUDGET + RESERVE_RELEASE } else { RESERVE_BUDGET };
        if budget_used > budget_limit {
            return Err(ReserveDefect::Field("budget used"));
        }
        let marked_spent = le_u64_at(body, RESERVE_AT_MARKED_SPENT).ok_or(short.clone())?;
        if marked_spent > RESERVE_LEAVES {
            return Err(ReserveDefect::Field("marked leaves"));
        }
        let repeat_spent = le_u64_at(body, RESERVE_AT_REPEAT_SPENT).ok_or(short.clone())?;
        if repeat_spent > RESERVE_LEAVES {
            return Err(ReserveDefect::Field("repeat leaves"));
        }
        let lock_repeats = le_u64_at(body, RESERVE_AT_LOCK_REPEATS).ok_or(short.clone())?;
        if lock_repeats > RESERVE_LOCK_REPEATS {
            return Err(ReserveDefect::Field("lock repeats"));
        }
        // Each of the three is bounded above, so the sums cannot overflow.
        if budget_used + marked_spent + lock_repeats > cursor {
            return Err(ReserveDefect::Field("counts against the cursor"));
        }
        if repeat_spent < lock_repeats || repeat_spent > budget_used + lock_repeats {
            return Err(ReserveDefect::Field("repeat leaves against their charges"));
        }
        let mut digests = Vec::with_capacity(digest_count);
        for slot in 0..RESERVE_MAX_DIGESTS {
            let digest = block_at(body, RESERVE_AT_DIGESTS + slot * RESERVE_DIGEST_LEN).ok_or(short.clone())?;
            if slot < digest_count {
                digests.push(digest);
            } else if digest != [0u8; RESERVE_DIGEST_LEN] {
                return Err(ReserveDefect::Field("unused digest slots"));
            }
        }
        // Exactly `cert_len` bytes by the length check above.
        let certificate = body.get(RESERVE_AT_CERT..).ok_or(short)?.to_vec();
        match status {
            ReserveStatus::Pending => {
                if digests.is_empty() {
                    return Err(ReserveDefect::Field("digests of a pending record"));
                }
                if certificate.is_empty() {
                    return Err(ReserveDefect::Field("certificate of a pending record"));
                }
            }
            ReserveStatus::Live | ReserveStatus::Void => {
                if !certificate.is_empty() {
                    return Err(ReserveDefect::Field("certificate of a record that is not pending"));
                }
            }
        }
        Ok(Self {
            epoch,
            key_id,
            status,
            released,
            cursor,
            budget_used,
            marked_spent,
            repeat_spent,
            lock_repeats,
            digests,
            certificate,
        })
    }

    /// PENDING to LIVE: the record of a tree whose certificate has committed. The
    /// certificate's bytes go, the digests stay, and so does everything else. Refused for a
    /// record that is not pending.
    pub fn made_live(&self) -> Result<Self, ReserveRefusal> {
        if self.status != ReserveStatus::Pending {
            return Err(ReserveRefusal::NotPending(self.status));
        }
        Ok(Self { status: ReserveStatus::Live, certificate: Vec::new(), ..self.clone() })
    }

    /// Any status to VOID: the record is closed for good. The certificate's bytes go; the
    /// digests, the cursor and the counts stay as they are. A void record is answered as it
    /// is.
    pub fn voided(&self) -> Self {
        Self { status: ReserveStatus::Void, certificate: Vec::new(), ..self.clone() }
    }

    /// Add the digest of one more certificate issued for this tree to a PENDING record;
    /// `certificate` is that certificate, whose bytes take the place of the ones the record
    /// held. Refused for a record that is not pending, for a digest the record already
    /// lists, for the fifth digest ([`ReserveRefusal::DigestsFull`]), and for certificate
    /// bytes that are empty or too long.
    pub fn with_digest(
        &self,
        digest: [u8; RESERVE_DIGEST_LEN],
        certificate: &[u8],
    ) -> Result<Self, ReserveRefusal> {
        if self.status != ReserveStatus::Pending {
            return Err(ReserveRefusal::NotPending(self.status));
        }
        if self.lists(&digest) {
            return Err(ReserveRefusal::DigestListed);
        }
        if self.digests.len() >= RESERVE_MAX_DIGESTS {
            return Err(ReserveRefusal::DigestsFull);
        }
        let certificate = checked_certificate(certificate)?;
        let mut next = self.clone();
        next.digests.push(digest);
        next.certificate = certificate;
        Ok(next)
    }

    /// Take the next reserve leaf of a LIVE record for `charge`: the answer is the leaf (the
    /// cursor as it stands) and the record to write BEFORE that leaf signs, with the cursor
    /// one higher and the leaf charged:
    /// - [`ReserveCharge::Marked`]: to the marked leaves, never to the budget;
    /// - [`ReserveCharge::Standing`]: to the budget;
    /// - [`ReserveCharge::Repeat`]: to the budget while budget is left, and after that, for a
    ///   lock only, to the lock repeats; to the repeat leaves in both cases.
    ///
    /// Budget is left while fewer leaves are charged to it than its limit AND more leaves
    /// are left than are kept ([`kept`](Self::kept)).
    ///
    /// Refused, with nothing changed: a record that is not live; a cursor at or above
    /// [`RESERVE_LEAVES`] ([`ReserveRefusal::Spent`], before the charge is looked at); a
    /// charge to a spent budget ([`ReserveRefusal::BudgetSpent`]); a charge to a budget that
    /// is not spent while the leaves that are left are the kept ones
    /// ([`ReserveRefusal::KeptLeaves`]); a lock repeat past [`RESERVE_LOCK_REPEATS`]
    /// ([`ReserveRefusal::LockRepeatsSpent`]). So the cursor only moves up, one leaf at a
    /// time, a leaf number at or above [`RESERVE_LEAVES`] is never answered, and no count
    /// passes its bound.
    pub fn taken(&self, charge: ReserveCharge) -> Result<(u64, Self), ReserveRefusal> {
        if self.status != ReserveStatus::Live {
            return Err(ReserveRefusal::NotLive(self.status));
        }
        if self.cursor >= RESERVE_LEAVES {
            return Err(ReserveRefusal::Spent);
        }
        // Why the budget takes no leaf, when it takes none: it is spent, or the leaves
        // that are left are the kept ones.
        let budget_closed = if self.budget_used >= self.budget_limit() {
            Some(ReserveRefusal::BudgetSpent)
        } else if self.left() <= self.kept() {
            Some(ReserveRefusal::KeptLeaves { left: self.left(), kept: self.kept() })
        } else {
            None
        };
        let mut next = self.clone();
        match charge {
            ReserveCharge::Marked => next.marked_spent += 1,
            ReserveCharge::Standing => {
                if let Some(why) = budget_closed {
                    return Err(why);
                }
                next.budget_used += 1;
            }
            ReserveCharge::Repeat { lock } => {
                match budget_closed {
                    None => next.budget_used += 1,
                    Some(why) if !lock => return Err(why),
                    Some(_) if self.lock_repeats >= RESERVE_LOCK_REPEATS => {
                        return Err(ReserveRefusal::LockRepeatsSpent)
                    }
                    Some(_) => next.lock_repeats += 1,
                }
                next.repeat_spent += 1;
            }
        }
        let leaf = self.cursor;
        next.cursor = leaf + 1;
        Ok((leaf, next))
    }

    /// Raise the cursor to `cursor` when it stands lower, charging nothing: for leaves that
    /// are known to be spent, or are given up, without a record of their own. A target above
    /// [`RESERVE_LEAVES`] is [`RESERVE_LEAVES`] (every leaf spent). `None` when the cursor
    /// already stands at or above the target: the cursor never falls, and there is nothing
    /// to write.
    pub fn raised_to(&self, cursor: u64) -> Option<Self> {
        let target = cursor.min(RESERVE_LEAVES);
        if target <= self.cursor {
            return None;
        }
        Some(Self { cursor: target, ..self.clone() })
    }

    /// The one RELEASE of a live record: [`RESERVE_RELEASE`] of the kept leaves move to the
    /// budget, whose limit is that much higher from then on, and the kept part is that much
    /// smaller ([`kept`](Self::kept)). Refused for a record that is not live, and for a
    /// record whose release has been made: it is made once per tree. Refused too, with the
    /// release NOT made and still to be made, while fewer than [`RESERVE_RELEASE`] leaves
    /// are left ([`ReserveRefusal::TooFewLeft`], which names the leaves that are left).
    ///
    /// What the release adds to [`budget_left`](Self::budget_left) is at most
    /// [`RESERVE_RELEASE`]: it is less where the cursor was raised after the budget had
    /// ended, because those leaves come out of the budget's side too.
    pub fn with_release(&self) -> Result<Self, ReserveRefusal> {
        if self.status != ReserveStatus::Live {
            return Err(ReserveRefusal::NotLive(self.status));
        }
        if self.released {
            return Err(ReserveRefusal::Released);
        }
        if self.left() < RESERVE_RELEASE {
            return Err(ReserveRefusal::TooFewLeft { left: self.left() });
        }
        Ok(Self { released: true, ..self.clone() })
    }
}

/// What stands at a reserve file's path, as [`read_reserve_entry`] found it, before any key
/// is looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveEntry {
    /// The path names nothing.
    Absent,
    /// A regular file, read whole: a record of the epoch that was asked for, whose check
    /// value holds. `real` is the path that was read (the path itself, or the file a link at
    /// the path leads to): a later write of this record's successor goes there.
    Record { real: PathBuf, record: ReserveRecord },
    /// A regular file, read whole, that is no such record: too short, damaged, or the record
    /// of another epoch. `defect` says which.
    Unusable { real: PathBuf, defect: ReserveDefect },
    /// An entry is at the path and its bytes could not be read whole and unchanged (the text
    /// says why). Nothing is known about its content.
    NotReadable(String),
}

/// The class of a reserve file for one tree: the answer of [`read_reserve`]. The classes are
/// stated here, once:
///
/// - USABLE: the file was read whole, its record is of the epoch and of the key that were
///   asked for, and its status is live. Only this class lets a reserve leaf sign.
/// - NO RESERVE: nothing is at the path; or the file is short, damaged or of another epoch;
///   or its record is another key's; or its status is void or pending. The tree has no
///   reserve to sign with. The file is kept as it is.
/// - NOT READABLE: an entry is there and could not be read. Nothing is known; the same read
///   is made again later, as for a main state file that cannot be read.
///
/// The reader never writes, rewrites, renames or removes anything, in any class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveClass {
    /// Whole, live and this key's. `real` is the path to write the record's successors to.
    Usable { real: PathBuf, record: ReserveRecord },
    /// No reserve, and why.
    NoReserve(NoReserve),
    /// The entry could not be read (the text says why).
    NotReadable(String),
}

/// Why a tree has no reserve on this home ([`ReserveClass::NoReserve`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoReserve {
    /// The path names nothing.
    Absent,
    /// The file is short, damaged or the record of another epoch.
    Unusable { real: PathBuf, defect: ReserveDefect },
    /// A whole record of the epoch asked for, with the key id of another key.
    AnotherKey { real: PathBuf, record: ReserveRecord },
    /// A whole record of this tree whose status is void.
    Void { real: PathBuf, record: ReserveRecord },
    /// A whole record of this tree whose status is pending: the tree's birth record, with the
    /// digests and the certificate it holds.
    Pending { real: PathBuf, record: ReserveRecord },
}

impl ReserveEntry {
    /// The class of this entry for the tree with the public key `public_key` (the epoch was
    /// given to the reader). See [`ReserveClass`] for the classes.
    pub fn class(self, public_key: &[u8]) -> ReserveClass {
        match self {
            ReserveEntry::Absent => ReserveClass::NoReserve(NoReserve::Absent),
            ReserveEntry::NotReadable(why) => ReserveClass::NotReadable(why),
            ReserveEntry::Unusable { real, defect } => ReserveClass::NoReserve(NoReserve::Unusable { real, defect }),
            ReserveEntry::Record { real, record } => {
                if !record.is_for_key(public_key) {
                    return ReserveClass::NoReserve(NoReserve::AnotherKey { real, record });
                }
                let status = record.status;
                match status {
                    ReserveStatus::Live => ReserveClass::Usable { real, record },
                    ReserveStatus::Void => ReserveClass::NoReserve(NoReserve::Void { real, record }),
                    ReserveStatus::Pending => ReserveClass::NoReserve(NoReserve::Pending { real, record }),
                }
            }
        }
    }
}

impl ReserveClass {
    /// The record of a usable reserve; `None` in every other class.
    pub fn usable(&self) -> Option<&ReserveRecord> {
        match self {
            ReserveClass::Usable { record, .. } => Some(record),
            ReserveClass::NoReserve(_) | ReserveClass::NotReadable(_) => None,
        }
    }

    /// Is this the PENDING record of this tree, and does it list `digest`? True only for a
    /// whole pending record of the epoch and the key that were asked for whose digest list
    /// holds `digest`: the certificate with that digest was issued on this home and its tree
    /// has not been made live.
    pub fn is_pending_with(&self, digest: &[u8; RESERVE_DIGEST_LEN]) -> bool {
        match self {
            ReserveClass::NoReserve(NoReserve::Pending { record, .. }) => record.lists(digest),
            _ => false,
        }
    }
}

/// The ONE reader of a reserve file's path: what stands at `path`, read as the record of the
/// tree of `epoch`. The path is read through [`read_state_entry`], the reader of the main
/// state file, with the same three answers of the file system (nothing there; a regular file
/// read whole; an entry that could not be read) and the same treatment of a link. Bytes that
/// were read are judged by [`ReserveRecord::decode`] alone, and a whole record of another
/// epoch is no record of this tree. It writes nothing, creates nothing and removes nothing.
pub fn read_reserve_entry(path: &Path, epoch: u64) -> ReserveEntry {
    reserve_entry_of(read_state_entry(path), epoch)
}

/// The judging half of [`read_reserve_entry`]: `entry` is what the reader found at the path.
fn reserve_entry_of(entry: StateEntry, epoch: u64) -> ReserveEntry {
    match entry {
        StateEntry::Absent => ReserveEntry::Absent,
        StateEntry::NotReadable(why) => ReserveEntry::NotReadable(why),
        StateEntry::Bytes { real, bytes } => match ReserveRecord::decode(&bytes) {
            Ok(record) if record.epoch == epoch => ReserveEntry::Record { real, record },
            Ok(record) => {
                ReserveEntry::Unusable { real, defect: ReserveDefect::Epoch { found: record.epoch, asked: epoch } }
            }
            Err(defect) => ReserveEntry::Unusable { real, defect },
        },
    }
}

/// Read the reserve file at `path` for the tree of `epoch` with the public key `public_key`
/// and answer its class ([`ReserveClass`]): [`read_reserve_entry`], then
/// [`ReserveEntry::class`]. Nothing is written in any class.
pub fn read_reserve(path: &Path, epoch: u64, public_key: &[u8]) -> ReserveClass {
    read_reserve_entry(path, epoch).class(public_key)
}

/// Durably replace the reserve file at `path` with `record`, in a file that is its owner's
/// alone from its first byte (`fsutil::write_atomic_private`: temp file, fsync, rename, fsync
/// of the directory). The call returns only once the record is on stable storage; whatever
/// depends on the record (a reserve signature, a promotion) is done after it returns. A
/// missing directory is an error and nothing is made.
pub fn write_reserve(path: &Path, record: &ReserveRecord) -> std::io::Result<()> {
    write_atomic_private(path, &record.encode())
}

/// Make the reserve file at `path` with `record` ONLY where no entry of that name exists,
/// durably and private from its first byte (`fsutil::create_new_durable`), and answer
/// whether this call made it. `Ok(false)`: an entry already has the name and is untouched: a
/// reserve file is born once and never made a second time. An error can come after the file
/// was made: the caller reads the path again rather than assume that it is absent.
pub fn create_reserve(path: &Path, record: &ReserveRecord) -> std::io::Result<bool> {
    create_new_durable(path, &record.encode())
}

impl HashSigner {
    /// The bytes of this tree's MAIN state file as it is born beside a reserve: the tree's
    /// own key state at position [`MAIN_BIRTH_POSITION`], behind a header of that position.
    /// Every attach reads those bytes as this key's state and resumes at that position or
    /// above it.
    ///
    /// `Some` only for a tree as its key generation left it: nothing signed, attached to no
    /// file, the counter inside its key state at 0, and more leaves than the reserve holds.
    /// `None` for any other signer, which has a position of its own.
    pub fn main_birth_record(&self) -> Option<Vec<u8>> {
        if self.capacity <= MAIN_BIRTH_POSITION
            || self.used != 0
            || self.persist.is_some()
            || state_count(&self.state) != Some(0)
        {
            return None;
        }
        Some(encode_blob(MAIN_BIRTH_POSITION, &state_at(&self.state, MAIN_BIRTH_POSITION)))
    }

    /// Make this tree's main state file at `path` at its birth position
    /// ([`main_birth_record`](Self::main_birth_record)), ONLY where no entry of that name
    /// exists, durably and private from its first byte (`fsutil::create_new_durable`), and
    /// answer whether this call made it. `Ok(false)`: an entry already has the name and is
    /// untouched. An error when this signer is not a tree as its key generation left it
    /// (nothing is made), and for whatever the creation answers. The signer itself is not
    /// changed and not attached: attach it, or a signer of the same tree, to the file
    /// afterwards.
    pub fn create_main_at_birth(&self, path: &Path) -> std::io::Result<bool> {
        match self.main_birth_record() {
            Some(record) => create_new_durable(path, &record),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "only a tree as its key generation left it has a main state file to be born",
            )),
        }
    }
}

// ── The second cursor: signing with the leaves of a reserve ────────────────────────────────

/// The leaf number of a signature that was made with a RESERVE leaf: `Some` only when the
/// bytes have a leaf number ([`leaf_index`]) and that leaf lies inside the reserve (below
/// [`RESERVE_LEAVES`]); `None` for every other byte string, a signature from the main range
/// of a tree included. It is the read-back a reserve signature passes before it is handed
/// on: a signature that is answered `None` here was not made with a reserve leaf. It checks
/// no signature. Total.
pub fn reserve_leaf_of(sig: &[u8]) -> Option<u64> {
    leaf_index(sig).filter(|leaf| *leaf < RESERVE_LEAVES)
}

/// How many 64-bit words hold one bit for each leaf of a reserve.
const RESERVE_LEAF_WORDS: usize = (RESERVE_LEAVES / 64) as usize;

const _: () = assert!(RESERVE_LEAF_WORDS as u64 * 64 == RESERVE_LEAVES);

/// The key of a tree as its key generation left it, cut for the tree's RESERVE
/// ([`HashSigner::reserve_key`]): the key state with its counter at leaf 0, a copy of the
/// authentication-path cache, and the key id of the tree's public key. It signs nothing by
/// itself: a [`ReserveSigner`] is built from it and from the record of a usable reserve
/// file ([`ReserveKey::signer`]). It is cut BEFORE the tree's main state file is attached,
/// because an attach that finds the tree used up or damaged leaves no key state in the
/// signer to cut from.
pub struct ReserveKey {
    state: Vec<u8>,
    aux: Vec<u8>,
    key_id: [u8; 32],
}

impl std::fmt::Debug for ReserveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key state holds the tree's seed: it is never printed.
        f.write_str("ReserveKey(..)")
    }
}

impl ReserveKey {
    /// The key id of the tree this key was cut from ([`reserve_key_id`] of the public key
    /// that was named at the cut).
    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    /// The signer of this tree's reserve over `record`, the record that was read from the
    /// file `real` ([`ReserveClass::Usable`]). `Ok` only for a LIVE record that carries this
    /// tree's key id; for any other record the key is handed back and nothing signs. The
    /// caller hands in what the ONE reader ([`read_reserve`]) answered for this tree and
    /// nothing else: the reader is what compared the epoch.
    pub fn signer(self, real: PathBuf, record: ReserveRecord) -> Result<ReserveSigner, ReserveKey> {
        if record.status != ReserveStatus::Live || record.key_id != self.key_id {
            return Err(self);
        }
        Ok(ReserveSigner {
            key: self,
            real,
            record,
            session: None,
            taken_here: [0u64; RESERVE_LEAF_WORDS],
            made: 0,
            key_failures: 0,
            key_report: None,
        })
    }
}

/// Why [`ReserveSigner::sign`] or [`ReserveSigner::release`] gave nothing. No signature left
/// the signer in any of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveSignRefusal {
    /// The record gave no leaf (or no release), and says why; or no leaf was asked of it,
    /// because the key state could not be opened at the leaf it would have given
    /// ([`ReserveRefusal::KeyNotOpened`]) or because this signer takes no further leaf
    /// ([`ReserveRefusal::KeyHeld`]). Nothing was written and the cursor has not moved.
    Record(ReserveRefusal),
    /// The reserve file could not be written with the record behind the leaf (`error` is the
    /// write's own). Nothing was signed, the cursor in this signer has not moved, and the
    /// next call takes the same leaf. The file can stand one leaf higher all the same: a
    /// write that fails at its last step, the sync of the directory, has already renamed
    /// the new record over the file. That is safe: no signature left for that leaf, and the
    /// next write carries the same cursor or a higher one.
    NotWritten { path: PathBuf, error: String },
    /// The file holds the cursor behind `leaf`, and the signing step answered an error (the
    /// key state had been opened at that leaf before the file was written). No signature was
    /// made; the leaf is given up.
    KeyState { leaf: u64 },
    /// The file holds the cursor behind `leaf`, and the signature that was made does not
    /// carry that leaf number (`found` is what it carries). The signature was dropped; the
    /// leaf is given up.
    AnotherLeaf { leaf: u64, found: Option<u64> },
}

impl std::fmt::Display for ReserveSignRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReserveSignRefusal::Record(why) => write!(f, "{why}"),
            ReserveSignRefusal::NotWritten { path, error } => write!(
                f,
                "the reserve file {} could not be written ({error}; temp file {}), so nothing was signed and no \
                 reserve leaf was spent",
                path.display(),
                path.with_extension("tmp").display()
            ),
            ReserveSignRefusal::KeyState { leaf } => write!(
                f,
                "the key state of the reserve gave no signature at leaf {leaf}; that leaf is given up and nothing \
                 was signed"
            ),
            ReserveSignRefusal::AnotherLeaf { leaf, found } => write!(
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

/// The SECOND CURSOR of a tree: the signer of its reserve. It holds the tree's key as its
/// key generation left it ([`ReserveKey`]), the record of the reserve as this process last
/// wrote or read it, and the path of the reserve file. It is attached to no main state file
/// and moves no main position; the main signer of the tree ([`HashSigner`]) and this one
/// share nothing that either of them changes.
///
/// The record in this signer is the truth of this process: every change of it
/// ([`sign`](Self::sign), [`raise_to`](Self::raise_to), [`release`](Self::release)) is in the
/// reserve file, durably, BEFORE this signer adopts it and before anything is done that
/// depends on it. So the file never stands below what this signer has signed with, and a
/// signer built again from the file (a new process) goes on at or above every leaf this one
/// used. Nothing else may write the reserve file of a tree while a signer over it lives.
pub struct ReserveSigner {
    key: ReserveKey,
    /// The path that was read and that is written ([`ReserveClass::Usable`]'s `real`).
    real: PathBuf,
    record: ReserveRecord,
    /// The expanded key kept between two signatures, with the leaf its next signature uses.
    /// It is used only for exactly that leaf; any other leaf opens the key state anew.
    session: Option<(HssSigningSession<H>, u64)>,
    /// One bit for each leaf this signer itself took from the record ([`took`](Self::took)).
    taken_here: [u64; RESERVE_LEAF_WORDS],
    /// How many signatures the signing step of this signer has made
    /// ([`signatures_made`](Self::signatures_made)).
    made: u64,
    /// How many times in a row the key state failed: it could not be opened at a leaf, or
    /// the signing step answered an error ([`key_failures`](Self::key_failures)).
    key_failures: u32,
    /// The one line about the row of failures that ended the taking of leaves, kept until
    /// the caller takes it to log ([`take_key_report`](Self::take_key_report)).
    key_report: Option<String>,
}

impl std::fmt::Debug for ReserveSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReserveSigner")
            .field("file", &self.real)
            .field("cursor", &self.record.cursor)
            .field("made", &self.made)
            .finish()
    }
}

impl ReserveSigner {
    /// The record of the reserve as it stands: what the reserve file holds.
    pub fn record(&self) -> &ReserveRecord {
        &self.record
    }

    /// The reserve file this signer writes.
    pub fn path(&self) -> &Path {
        &self.real
    }

    /// Did THIS signer take `leaf` from the record for a signature of its own? True only for
    /// a leaf [`sign`](Self::sign) took in this process; false for every leaf the cursor
    /// passed before this signer was built, for a leaf the cursor was raised over, and for a
    /// number that is no reserve leaf.
    pub fn took(&self, leaf: u64) -> bool {
        if leaf >= RESERVE_LEAVES {
            return false;
        }
        self.taken_here.get((leaf / 64) as usize).map_or(false, |word| word & (1u64 << (leaf % 64)) != 0)
    }

    /// How many signatures the signing step of this signer has made, the ones that were
    /// dropped by the read-back included. A call that ends before the signing step (a
    /// refusal of the record, a write that fails) does not count.
    pub fn signatures_made(&self) -> u64 {
        self.made
    }

    /// How many times in a row the key state of this signer has failed: it could not be
    /// opened at a leaf (no leaf was spent), or the signing step answered an error (that
    /// leaf was given up). A signature that is made ends the row, and so does
    /// [`clear_key_failures`](Self::clear_key_failures).
    pub fn key_failures(&self) -> u32 {
        self.key_failures
    }

    /// Does this signer take no further leaf, because its key state failed
    /// [`RESERVE_KEY_FAILURES`] times in a row? While it does, [`sign`](Self::sign) answers
    /// [`ReserveRefusal::KeyHeld`] before the record is asked: nothing is written and no leaf
    /// is spent. It ends with [`clear_key_failures`](Self::clear_key_failures), and a signer
    /// built anew for the tree starts without it. A raise of the cursor and the release are
    /// not held.
    pub fn is_key_held(&self) -> bool {
        self.key_failures >= RESERVE_KEY_FAILURES
    }

    /// End the row of key-state failures: the next [`sign`](Self::sign) tries a leaf again.
    /// For the caller that has seen the tree's key state work since (its main cursor made a
    /// signature). Nothing is written.
    pub fn clear_key_failures(&mut self) {
        self.key_failures = 0;
    }

    /// The one line about the row of key-state failures that made this signer take no
    /// further leaf, handed out once for the caller to log as an error (this crate does not
    /// log); `None` when no such row has ended the taking of leaves since the last call.
    pub fn take_key_report(&mut self) -> Option<String> {
        self.key_report.take()
    }

    /// Count one failure of the key state at `leaf`, and leave the one line for the caller
    /// when the row reaches [`RESERVE_KEY_FAILURES`].
    fn key_failed(&mut self, leaf: u64) {
        self.key_failures = self.key_failures.saturating_add(1);
        if self.key_failures == RESERVE_KEY_FAILURES {
            self.key_report = Some(format!(
                "the key state of the reserve in {} failed {RESERVE_KEY_FAILURES} times in a row, last at leaf \
                 {leaf}: no further reserve leaf is tried by this process for this tree until its ordinary leaves \
                 sign again or the seat's tree changes; the reserve file is kept as it is",
                self.real.display()
            ));
        }
    }

    /// Sign `msg` with the next leaf of the reserve, charged to `charge`, in this order:
    ///
    /// 1. The leaf is taken from the record ([`ReserveRecord::taken`]): the cursor as it
    ///    stands, with the record that has the cursor one higher and the leaf charged. A
    ///    record that gives no leaf ends the call ([`ReserveSignRefusal::Record`]); nothing
    ///    is written.
    /// 2. The key state is opened at that leaf, unless the session kept from the signature
    ///    before stands there. A key state that does not open ends the call
    ///    ([`ReserveRefusal::KeyNotOpened`]): nothing is written and the leaf is not spent.
    /// 3. That record is written to the reserve file, durably ([`write_reserve`]). While the
    ///    write fails the call ends here ([`ReserveSignRefusal::NotWritten`]): no signature
    ///    is made, the record in this signer is the one of before, and the next call takes
    ///    the same leaf.
    /// 4. Only now this signer adopts the record, and the signature is made with exactly the
    ///    leaf of step 1.
    /// 5. The leaf number of the signature that was made is read back ([`leaf_index`]): it
    ///    must be the leaf of step 1 and lie below [`RESERVE_LEAVES`]. A signature that
    ///    fails this is dropped ([`ReserveSignRefusal::AnotherLeaf`]).
    ///
    /// `Ok` carries the signature and its leaf. After step 3 the leaf is spent whatever
    /// follows: a failure in step 4 or 5 gives the leaf up and never hands it out again.
    ///
    /// A key state that fails in step 2 or in step 4 is counted
    /// ([`key_failures`](Self::key_failures)). After [`RESERVE_KEY_FAILURES`] such failures
    /// in a row the call ends before step 1 ([`ReserveRefusal::KeyHeld`]), so a failure that
    /// repeats costs at most that many leaves ([`is_key_held`](Self::is_key_held)).
    pub fn sign(&mut self, charge: ReserveCharge, msg: &[u8]) -> Result<(Vec<u8>, u64), ReserveSignRefusal> {
        if self.is_key_held() {
            return Err(ReserveSignRefusal::Record(ReserveRefusal::KeyHeld { failures: self.key_failures }));
        }
        let (leaf, next) = self.record.taken(charge).map_err(ReserveSignRefusal::Record)?;
        // `taken` answers no leaf at or above the end of the reserve; nothing is written for
        // one that would be.
        if leaf >= RESERVE_LEAVES {
            return Err(ReserveSignRefusal::Record(ReserveRefusal::Spent));
        }
        // The key state is opened at the leaf before the file says that the leaf is taken.
        let session = match self.session.take() {
            Some((session, stands_at)) if stands_at == leaf => session,
            _ => match HssSigningSession::<H>::open(&state_at(&self.key.state, leaf)) {
                Ok(session) => session,
                Err(_) => {
                    self.key_failed(leaf);
                    return Err(ReserveSignRefusal::Record(ReserveRefusal::KeyNotOpened { leaf }));
                }
            },
        };
        if let Err(e) = write_reserve(&self.real, &next) {
            // The session stands at the leaf the next call takes.
            self.session = Some((session, leaf));
            return Err(ReserveSignRefusal::NotWritten { path: self.real.clone(), error: e.to_string() });
        }
        // The file holds the cursor behind this leaf: the leaf is this signature's or nobody's.
        self.record = next;
        if let Some(word) = self.taken_here.get_mut((leaf / 64) as usize) {
            *word |= 1u64 << (leaf % 64);
        }
        let signature = self.sign_with_leaf(session, leaf, msg)?;
        Ok((signature, leaf))
    }

    /// Steps 4 and 5 of [`sign`](Self::sign): one signature with exactly `leaf`, made with
    /// `session`, the key state opened at that leaf, and the read-back of its leaf number.
    fn sign_with_leaf(
        &mut self,
        mut session: HssSigningSession<H>,
        leaf: u64,
        msg: &[u8],
    ) -> Result<Vec<u8>, ReserveSignRefusal> {
        if leaf >= RESERVE_LEAVES {
            return Err(ReserveSignRefusal::AnotherLeaf { leaf, found: None });
        }
        let made = if self.key.aux.is_empty() {
            session.sign(msg, None)
        } else {
            let mut a: &mut [u8] = &mut self.key.aux;
            session.sign(msg, Some(&mut a))
        };
        let signature = match made {
            Ok(signature) => signature.as_ref().to_vec(),
            Err(_) => {
                self.key_failed(leaf);
                return Err(ReserveSignRefusal::KeyState { leaf });
            }
        };
        self.made = self.made.saturating_add(1);
        let found = leaf_index(&signature);
        if found != Some(leaf) || reserve_leaf_of(&signature) != Some(leaf) {
            return Err(ReserveSignRefusal::AnotherLeaf { leaf, found });
        }
        session.commit();
        self.key_failures = 0;
        if leaf + 1 < RESERVE_LEAVES {
            self.session = Some((session, leaf + 1));
        }
        Ok(signature)
    }

    /// Raise the cursor to `cursor` when it stands lower ([`ReserveRecord::raised_to`]):
    /// leaves that are known to be spent without this record. The higher cursor is in the
    /// reserve file, durably, before this signer adopts it. `Ok(true)`: the file and this
    /// signer hold the higher cursor. `Ok(false)`: the cursor already stood at or above the
    /// target; nothing was written, and the cursor never falls. `Err`: the file could not be
    /// written, and the cursor is where it was. A target above [`RESERVE_LEAVES`] is the end
    /// of the reserve.
    pub fn raise_to(&mut self, cursor: u64) -> std::io::Result<bool> {
        let Some(next) = self.record.raised_to(cursor) else {
            return Ok(false);
        };
        write_reserve(&self.real, &next)?;
        self.record = next;
        self.session = None;
        Ok(true)
    }

    /// The one RELEASE of this tree's reserve ([`ReserveRecord::with_release`]):
    /// [`RESERVE_RELEASE`] kept leaves move to the budget. The record with the release is in
    /// the reserve file, durably, before this signer adopts it, so the release stays made
    /// for every later process. A second release is refused
    /// ([`ReserveRefusal::Released`]), and so is a release whose record cannot be written
    /// ([`ReserveSignRefusal::NotWritten`]: nothing changed). While fewer than
    /// [`RESERVE_RELEASE`] leaves are left the release is refused with the leaves that are
    /// left ([`ReserveRefusal::TooFewLeft`]): nothing is written, and the release is not
    /// made and stays to be made.
    pub fn release(&mut self) -> Result<(), ReserveSignRefusal> {
        let next = self.record.with_release().map_err(ReserveSignRefusal::Record)?;
        if let Err(e) = write_reserve(&self.real, &next) {
            return Err(ReserveSignRefusal::NotWritten { path: self.real.clone(), error: e.to_string() });
        }
        self.record = next;
        Ok(())
    }
}

impl HashSigner {
    /// Cut the key of this tree for its RESERVE ([`ReserveKey`]); `public_key` is the
    /// tree's public key, as its key generation answered it beside this signer.
    ///
    /// `Some` only for a tree as its key generation left it: nothing signed, attached to no
    /// file, the counter inside its key state at 0, and more leaves than the reserve holds.
    /// `None` for any other signer: a signer that has a position of its own may hold a key
    /// state that is no longer the tree's whole key (a used-up tree holds none at all). The
    /// signer itself is not changed.
    pub fn reserve_key(&self, public_key: &[u8]) -> Option<ReserveKey> {
        if self.capacity <= RESERVE_LEAVES
            || self.used != 0
            || self.persist.is_some()
            || state_count(&self.state) != Some(0)
        {
            return None;
        }
        Some(ReserveKey { state: self.state.clone(), aux: self.aux.clone(), key_id: reserve_key_id(public_key) })
    }
}

/// Deterministically generate a KAT/session keypair from a 32-byte seed.
/// Single LMS tree, H5 = 32 signatures — for tests and short-lived session keys.
pub fn generate(seed32: &[u8; 32]) -> (HashSigner, HashSigPublic) {
    let params = [HssParameter::<H>::new(LmotsAlgorithm::LmotsW2, LmsAlgorithm::LmsH5)];
    gen_with(&params, 32, 0, seed32)
}

/// Deterministically generate a **consensus** keypair (two-level HSS, ~1M signatures)
/// from a 32-byte seed, WITH the aux cache so per-vote signing is fast. The public key
/// is recoverable from the seed; the advancing private state persists separately.
pub fn generate_consensus(seed32: &[u8; 32]) -> (HashSigner, HashSigPublic) {
    // HSS top H10 / bottom H5 = 2^15 ≈ 32,768 signatures/validator. The BOTTOM tree is
    // the one rebuilt frequently (every 32 sigs), so keeping it small (H5 = 32 leaves)
    // is what makes per-signature signing fast (~ms) instead of rebuilding a 1,024-leaf
    // H10 subtree every time. The top H10 is rebuilt rarely and its path is aux-cached.
    // 32K sigs ≈ many hours of blocks; validators rotate to a fresh tree via the
    // SLH-DSA root before exhaustion (SCMS, plan §3.3).
    let params = [
        HssParameter::<H>::new(LmotsAlgorithm::LmotsW2, LmsAlgorithm::LmsH10),
        HssParameter::<H>::new(LmotsAlgorithm::LmotsW2, LmsAlgorithm::LmsH5),
    ];
    gen_with(&params, CONSENSUS_CAPACITY, AUX_CACHE_SIZE, seed32)
}

impl HashSigner {
    /// Signatures remaining before the key is exhausted (the built-in count cap): the leaves
    /// from the position the next signature uses (`position`) to the end of the tree. A floor
    /// above the written position counts at once, so a floor at or above the capacity
    /// answers 0.
    pub fn remaining(&self) -> u64 {
        self.capacity.saturating_sub(self.used.max(self.floor))
    }

    /// Raise the floor to `floor` when it stands lower, and answer the floor as it stands
    /// then. The floor is a lower bound on the leaf the next signature uses: evidence that
    /// every leaf below it is spent. This call only sets the floor in memory. It never lowers
    /// it, it writes nothing, and it does not touch the position or the key state. `sign`
    /// does the rest before its next signature: it moves the position up to the floor, writes
    /// that state to the state file first, and signs nothing while that write fails (see the
    /// module docs). A floor at or below the position changes nothing. A floor at or above
    /// the capacity makes the tree used up: `remaining` answers 0 from now on and `sign`
    /// gives no signature.
    pub fn raise_floor(&mut self, floor: u64) -> u64 {
        self.floor = self.floor.max(floor);
        self.floor
    }

    /// The floor as it stands (`raise_floor`); 0 when none was raised.
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// The leaf the next signature uses: the higher of the written position (`used`) and the
    /// floor, and the capacity for a tree that is used up.
    pub fn position(&self) -> u64 {
        self.used.max(self.floor).min(self.capacity)
    }

    /// Current private-key state bytes — persist these (atomically) after every sign
    /// so a restart does not reuse a leaf (directory-fsynced write; see the module header
    /// for what that covers). This IS the monotone signer state.
    pub fn state_bytes(&self) -> &[u8] {
        &self.state
    }

    /// Reload persisted state (e.g. on validator restart). The advancing hbs-lms
    /// private-key bytes encode the leaf position; the public key is unchanged.
    /// ⚠ Never load an OLDER state than the last one persisted — that reuses leaves.
    pub fn load_state(&mut self, bytes: Vec<u8>) {
        self.state = bytes;
        self.session = None;
    }

    /// Signatures already produced by this tree.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// The one-line account of the damaged or foreign state file the last attach retired as
    /// used up (HR-7, v0.19.12), handed out once for the caller to log as an error (this
    /// crate does not log); `None` after any other attach.
    pub fn take_damage_report(&mut self) -> Option<String> {
        self.damage_report.take()
    }

    /// Attach a durable state file and adopt any state already on disk. Call this once,
    /// right after keygen, on the ONE signer that will advance this tree:
    /// - if `path` holds this key's state, resume past the last durable leaf (the whole
    ///   point of surviving a restart); a file at the end of its tree attaches used up;
    /// - if `path` is missing, leave the fresh state in place; the first `sign` creates it;
    /// - anything else present (unreadable, truncated, damaged, another key's) retires the
    ///   tree as used up (HR-7; see `attach_persistence_with_floor`).
    ///
    /// The public key is seed-derived and unchanged; only the leaf position moves.
    ///
    /// Tests only. A node attaches a tree through `attach_state`, which starts no tree for a
    /// missing file and rewrites no file it could not read.
    pub fn attach_persistence(&mut self, path: PathBuf) -> std::io::Result<()> {
        self.attach_persistence_with_floor(path, 0)
    }

    /// `attach_persistence` with a lower bound on the resume position. `floor` is any
    /// independent evidence of leaves already spent — for a validator, the leaf index of
    /// the last vote it knows it released (votes carry their leaf index on-chain), or a
    /// conservative over-estimate. The signer resumes at the HIGHEST of: the file's `used`,
    /// the position inside the file's key state, `floor`, and its own in-memory position.
    /// Skipping leaves costs capacity; reusing one costs the key — so every disagreement
    /// is resolved upwards (R16, defence in depth behind the durable write).
    ///
    /// HR-7 (v0.19.12): a PRESENT file the signer cannot resume from neither falls through to
    /// leaf 0 (as a 0–7-byte file — an interrupted copy, a disk-full restore, media damage, a
    /// planted file — used to) nor triggers a
    /// refusal that stops the node (a node that cannot start cannot sync the rotation that
    /// revives it, and a refusal inside commit recurs at every restart): the tree is retired
    /// as used up. Present means the directory entry exists — only NotFound is "missing"
    /// (`Path::exists` also answers "missing" for a dangling link and for any metadata error).
    /// Retired: an entry that cannot be inspected, followed to a regular file or read; fewer
    /// bytes than the 8-byte header; a key state whose length is not this key's; a header or a
    /// key-state counter past the capacity; and, while the resume position is below the
    /// capacity, parameter and seed bytes other than this key's (`HssSigningSession::open`
    /// only parses and checks the length, so a damaged body would fail or panic at the first
    /// vote and another key's would sign under that key) or a key state that cannot be opened.
    /// Then, in order: the bytes, when they could be read, are kept beside the file as
    /// `<file name>.damaged-<unix seconds>` (an entry that cannot be inspected, followed or
    /// read leaves nothing to copy, and the report says so); the path is rewritten with the
    /// record a used-up tree leaves (`exhausted_state` behind a header of `capacity`, read as
    /// used up by every release), whether or not a copy was kept; the tree is held used up
    /// (`remaining() == 0`, `sign` answers `None`) whatever those two steps answered;
    /// `take_damage_report` hands the caller one line to log. A file whose
    /// position reaches the capacity (the honest record of a used-up tree) attaches used up
    /// with nothing kept or rewritten. A MISSING file keeps its meaning: the signer starts at
    /// the computed position and the first `sign` creates the file. No outcome is an `Err`.
    ///
    /// Tests only, as `attach_persistence`: a node attaches through `attach_state`. A floor
    /// at the end of the tree is not written by this call; the next `sign` writes it.
    pub fn attach_persistence_with_floor(&mut self, path: PathBuf, floor: u64) -> std::io::Result<()> {
        self.damage_report = None;
        let resume = self.used.max(floor).max(self.floor);
        let blob = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.retire_damaged(path, None, format!("its directory entry cannot be inspected: {e}"));
                return Ok(());
            }
            Ok(_) => {
                let read = match std::fs::metadata(&path) {
                    Err(e) => Err(format!("it cannot be followed to a file: {e}")),
                    Ok(meta) if !meta.is_file() => Err("it is not a regular file".to_string()),
                    Ok(_) => std::fs::read(&path).map_err(|e| format!("it cannot be read: {e}")),
                };
                match read {
                    Ok(blob) => Some(blob),
                    Err(defect) => {
                        self.retire_damaged(path, None, defect);
                        return Ok(());
                    }
                }
            }
        };
        match blob {
            // No file yet: the computed position over the generated key; the first `sign`
            // creates the file and opens the session.
            None => {
                let state = state_at(&self.state, resume);
                self.adopt(path, resume, state, None);
            }
            Some(blob) => match self.resume_from(&blob, resume) {
                Ok((position, state, session)) => self.adopt(path, position, state, session),
                Err(defect) => self.retire_damaged(path, Some(&blob), defect),
            },
        }
        Ok(())
    }

    /// The classed attach: read what stands at `path` through the one reader
    /// ([`read_state_entry`]) and act on its class alone. `floor` is a lower bound on the
    /// resume position, as in `attach_persistence_with_floor`: this attach never resumes below
    /// it, and never below the signer's own position.
    ///
    /// - Bytes that are this key's state: the signer is attached to the file that was read and
    ///   stands at the highest of the file's position, `floor` and its own
    ///   ([`AttachOutcome::Resumed`]); at the end of the tree it is attached used up
    ///   ([`AttachOutcome::UsedUp`]). Nothing is written, with one exception: when that
    ///   highest position is the end of the tree and the file itself stands below it (the
    ///   floor is what ends the tree), the record of a used-up tree is written to the file
    ///   FIRST, through the durable write every state write uses, so that an attach without
    ///   that floor, by this release or an older one, finds the tree used up too. While
    ///   that write fails the answer is [`AttachOutcome::NotReadable`] with the write's
    ///   error: the file is as it was, and the signer is left as it was, NOT attached.
    /// - Bytes that are anything else, an empty file included: the tree is retired as used up,
    ///   exactly as `attach_persistence_with_floor` retires it, at the file that was read
    ///   ([`AttachOutcome::Damaged`]). It writes the record of a used-up tree too.
    /// - Nothing at the path ([`AttachOutcome::Absent`]) and an entry that could not be read
    ///   ([`AttachOutcome::NotReadable`]): nothing is written, copied, renamed or created, and
    ///   the signer is left as it was, NOT attached to `path`. The caller holds such a signer
    ///   back from signing; it can make the same call again later, and what an absent file
    ///   means is the caller's to decide.
    ///
    /// Where `path` is a link, the signer is attached to the file the link leads to: every
    /// later state write goes to that file, through a temp file beside it, and the link stays.
    /// `take_damage_report` hands out a line after `Damaged`, and `None` after every other
    /// outcome.
    pub fn attach_state(&mut self, path: PathBuf, floor: u64) -> AttachOutcome {
        let entry = read_state_entry(&path);
        self.attach_entry(entry, floor)
    }

    /// The acting half of `attach_state`: `entry` is what the reader found at the state path.
    fn attach_entry(&mut self, entry: StateEntry, floor: u64) -> AttachOutcome {
        self.damage_report = None;
        match entry {
            StateEntry::Absent => AttachOutcome::Absent,
            StateEntry::NotReadable(why) => AttachOutcome::NotReadable(why),
            StateEntry::Bytes { real, bytes } => match self.resume_from(&bytes, self.used.max(floor).max(self.floor)) {
                Ok((position, state, session)) => {
                    // A floor that ends the tree over a file that would still resume it: the
                    // file takes the record of a used-up tree before the tree is attached.
                    if position >= self.capacity && self.resumes_below_the_end(&bytes) {
                        let used_up = encode_blob(self.capacity, &exhausted_state(self.state.len()));
                        if let Err(e) = write_atomic_private(&real, &used_up) {
                            return AttachOutcome::NotReadable(format!(
                                "it holds this key's state below the end of the tree, the floor stands at the end, \
                                 and the record of a used-up tree could not be written to it ({e}; temp file {})",
                                real.with_extension("tmp").display()
                            ));
                        }
                    }
                    self.adopt(real, position, state, session);
                    if self.used >= self.capacity {
                        AttachOutcome::UsedUp
                    } else {
                        AttachOutcome::Resumed { position: self.used }
                    }
                }
                Err(defect) => {
                    self.retire_damaged(real, Some(&bytes), defect);
                    AttachOutcome::Damaged
                }
            },
        }
    }

    /// Are these the bytes of a state file from which an attach without a floor would resume
    /// this tree: this key's key state (its length, its parameter and seed bytes) with the
    /// header and the counter inside the key state both below the capacity? `false` for
    /// every other byte string, the record of a used-up tree and another key's file
    /// included. Reads the bytes only.
    fn resumes_below_the_end(&self, blob: &[u8]) -> bool {
        let (Some(header), Some(state)) = (blob.get(..8), blob.get(8..)) else {
            return false;
        };
        let file_used = u64::from_le_bytes(header.try_into().expect("8 bytes"));
        state.len() == self.state.len()
            && file_used < self.capacity
            && state_count(state).unwrap_or(0) < self.capacity
            && state.get(8..) == self.state.get(8..)
    }

    /// HR-7 (v0.19.12): judge the bytes of a PRESENT state file against this key, replacing
    /// nothing. `Ok` carries the position to resume at — the highest of `resume`, the header
    /// and the key state's own counter (every disagreement resolved upwards, R16) — with the
    /// key state moved there and the session `sign` will use, opened now behind the same panic
    /// boundary `verify` uses and kept; a position at the capacity is a used-up tree, with
    /// nothing to compare or open. `Err` names the defect of a damaged or foreign file.
    fn resume_from(
        &self,
        blob: &[u8],
        resume: u64,
    ) -> Result<(u64, Vec<u8>, Option<HssSigningSession<H>>), String> {
        if blob.len() < 8 {
            return Err(format!("{} bytes; the header alone is 8", blob.len()));
        }
        let file_used = u64::from_le_bytes(blob[..8].try_into().expect("8 bytes"));
        let state = &blob[8..];
        if state.len() != self.state.len() {
            return Err(format!(
                "{} bytes of key state after the header; this key's state is {} bytes",
                state.len(),
                self.state.len()
            ));
        }
        if file_used > self.capacity {
            return Err(format!("the header claims {file_used} used leaves; the tree has {}", self.capacity));
        }
        let in_state = state_count(state).unwrap_or(0);
        if in_state > self.capacity {
            return Err(format!(
                "the key state's counter claims {in_state} used leaves; the tree has {}",
                self.capacity
            ));
        }
        let resume = resume.max(file_used).max(in_state);
        if resume >= self.capacity {
            return Ok((resume, Vec::new(), None));
        }
        // Compared before anything is replaced: the counter moves, the parameters and the seed
        // never do, so another key's file or a damaged one differs here.
        if state.get(8..) != self.state.get(8..) {
            return Err("its parameter and seed bytes are not this key's (another key's file, or a damaged one)".to_string());
        }
        let next = state_at(state, resume);
        match catch_unwind(AssertUnwindSafe(|| HssSigningSession::<H>::open(&next))) {
            Ok(Ok(session)) => Ok((resume, next, Some(session))),
            Ok(Err(_)) | Err(_) => Err("its key state cannot be opened".to_string()),
        }
    }

    /// Adopt `path` at `position`, `state` being the key state moved there. A position at the
    /// capacity is held exactly as the last leaf's signature leaves a tree — the wiped key,
    /// `used == capacity`, no session — so `sign` answers `None` from the first call.
    fn adopt(&mut self, path: PathBuf, position: u64, state: Vec<u8>, session: Option<HssSigningSession<H>>) {
        if position >= self.capacity {
            self.state = exhausted_state(self.state.len());
            self.used = self.capacity;
            self.session = None;
        } else {
            self.state = state;
            self.used = position;
            self.session = session;
        }
        self.persist = Some(path);
    }

    /// HR-7 (v0.19.12): retire the tree over a damaged or foreign state file; `damaged` holds
    /// the file's bytes when they could be read. In order: keep those bytes beside the file
    /// when there are any (an unreadable file leaves nothing to copy, and the report says so);
    /// rewrite the path with the record a used-up tree leaves, through the durable write `sign`
    /// uses, with or without a copy (the path is never missing, so a crash in between leaves
    /// the damaged file for the next start to handle again); hold the tree used up in memory
    /// whatever either step answered; leave one line for the caller to log.
    fn retire_damaged(&mut self, path: PathBuf, damaged: Option<&[u8]>, defect: String) {
        let used_up = exhausted_state(self.state.len());
        let kept = match damaged {
            Some(bytes) => match keep_damaged_copy(&path, bytes) {
                Ok(Some(copy)) => format!("the damaged bytes are kept in {}", copy.display()),
                Ok(None) => format!(
                    "{MAX_DAMAGED_COPIES} copies of damaged bytes already stand beside the file, so no further copy \
                     is kept"
                ),
                Err(e) => format!("no copy of the damaged bytes could be kept ({e})"),
            },
            None => "no copy of the damaged bytes could be kept (the file could not be read)".to_string(),
        };
        let rewritten = match write_atomic_private(&path, &encode_blob(self.capacity, &used_up)) {
            Ok(()) => "the file now records the tree as used up".to_string(),
            Err(e) => format!(
                "the file could not be rewritten as used up ({e}; temp file {}), so do not start an older release on \
                 this home",
                path.with_extension("tmp").display()
            ),
        };
        self.damage_report = Some(format!(
            "consensus signer state file {} is damaged or not this key's ({defect}): this tree is retired as used up and \
             will never sign again; the node keeps running, and if this is the validator's current key it moves to a fresh \
             epoch through key rotation (a running node issues the certificate for its next key by itself; \
             `hk-node issue-rotation` is the offline command for a home whose node is stopped); never restore a \
             signer state file from a backup and never copy one between hosts; {kept}; {rewritten}",
            path.display()
        ));
        self.state = used_up;
        self.used = self.capacity;
        self.session = None;
        self.persist = Some(path);
    }

    /// Sign `msg`, advancing the key state. Returns the signature bytes, or `None`
    /// if the key is exhausted or signing fails.
    ///
    /// R15: the expanded HSS key lives in `self.session` between calls, so a signature costs
    /// one LM-OTS signature plus the bottom tree's authentication path — not a rebuild of the
    /// bottom tree and a fresh top-tree signature over it (that only happens on rollover,
    /// once per 32 signatures, and after a restart).
    ///
    /// Reserve-then-sign discipline, unchanged: the ADVANCED compressed state is written
    /// durably BEFORE the signature is released and before the in-memory key adopts it. If
    /// the durable write fails we release nothing, roll the session back (the next call
    /// rebuilds it from the persisted state) and the same leaf is retried — never reused,
    /// because the signature computed here never leaves this function.
    ///
    /// The state file is written through `fsutil::write_atomic_private`: the file is its
    /// owner's alone from its first byte. `sign_or_cause` is the same call with the cause of a
    /// refusal.
    pub fn sign(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        self.sign_or_cause(msg).ok()
    }

    /// `sign`, with the cause when no signature is given ([`SignRefusal`]): the tree is used
    /// up, the key state could not be opened or advanced, or the state file could not be
    /// written. Whatever the cause, nothing was released and the position has not moved: the
    /// next call uses the same leaf.
    ///
    /// A floor above the position is settled first (`settle_floor`): the position moves up
    /// to the floor, in the state file before in memory, and only then is a signature made,
    /// with the leaf at the floor. While that write fails the answer is
    /// [`SignRefusal::StateNotWritten`], no signature was made, and the position stays below
    /// the floor until a later call can write it. A floor that has been settled stays
    /// settled, also when the write of the signature behind it then fails: the position is
    /// the floor's, in the file and in memory, and the next call signs with that leaf.
    pub fn sign_or_cause(&mut self, msg: &[u8]) -> Result<Vec<u8>, SignRefusal> {
        self.settle_floor()?;
        if self.remaining() == 0 {
            return Err(SignRefusal::UsedUp);
        }
        if self.session.is_none() {
            self.session = Some(HssSigningSession::<H>::open(&self.state).map_err(|_| SignRefusal::KeyState)?);
        }
        let sig = {
            let session = self.session.as_mut().ok_or(SignRefusal::KeyState)?;
            let res = if self.aux.is_empty() {
                session.sign(msg, None)
            } else {
                // Use the aux cache when present (consensus keys) — O(height) top-tree paths.
                let mut a: &mut [u8] = &mut self.aux;
                session.sign(msg, Some(&mut a))
            };
            match res {
                Ok(sig) => sig,
                Err(_) => {
                    self.session = None;
                    return Err(SignRefusal::KeyState);
                }
            }
        };
        let next = match self.session.as_ref().and_then(|session| session.pending_private_key()) {
            Some(key) => key.as_slice().to_vec(),
            None => return Err(SignRefusal::KeyState),
        };
        if let Some(path) = &self.persist {
            if let Err(e) = write_atomic_private(path, &encode_blob(self.used + 1, &next)) {
                if let Some(session) = self.session.as_mut() {
                    session.rollback();
                }
                return Err(SignRefusal::StateNotWritten { path: path.clone(), error: e.to_string() });
            }
        }
        match self.session.as_mut() {
            Some(session) => session.commit(),
            None => return Err(SignRefusal::KeyState),
        }
        self.state = next;
        self.used += 1;
        Ok(sig.as_ref().to_vec())
    }

    /// Move the position up to the floor when the floor stands above it; nothing is done
    /// otherwise. The key state of the floor's position (the record of a used-up tree for a
    /// floor at or above the capacity) is written to the state file FIRST, through the
    /// durable write every state write uses, and only when that write has returned does the
    /// signer adopt the position in memory. When the write fails nothing is adopted: the
    /// position, the key state and the open session are what they were, the floor stands,
    /// and the error names the file. A signer that is attached to no file moves in memory
    /// only, as its signatures do.
    fn settle_floor(&mut self) -> Result<(), SignRefusal> {
        let target = self.floor.min(self.capacity);
        if target <= self.used {
            return Ok(());
        }
        let state = if target >= self.capacity {
            exhausted_state(self.state.len())
        } else {
            state_at(&self.state, target)
        };
        if let Some(path) = &self.persist {
            if let Err(e) = write_atomic_private(path, &encode_blob(target, &state)) {
                return Err(SignRefusal::StateNotWritten { path: path.clone(), error: e.to_string() });
            }
        }
        self.state = state;
        self.used = target;
        self.session = None;
        Ok(())
    }

    /// The pre-R15 signing path — a fresh expansion through `hbs_lms::sign` on every call.
    /// Kept as the reference the cached path is tested against (byte-identical signatures,
    /// identical state advance); not used by the node.
    #[cfg(test)]
    fn sign_uncached(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        use hbs_lms::sign as hss_sign;
        if self.remaining() == 0 {
            return None;
        }
        let current = self.state.clone();
        let mut advanced: Option<Vec<u8>> = None;
        let mut update = |new_key: &[u8]| {
            advanced = Some(new_key.to_vec());
            Ok(())
        };
        let sig = if self.aux.is_empty() {
            hss_sign::<H>(msg, &current, &mut update, None).ok()?
        } else {
            let mut a: &mut [u8] = &mut self.aux;
            hss_sign::<H>(msg, &current, &mut update, Some(&mut a)).ok()?
        };
        if let Some(ns) = advanced {
            if let Some(path) = &self.persist {
                if write_atomic(path, &encode_blob(self.used + 1, &ns)).is_err() {
                    return None;
                }
            }
            self.state = ns;
            self.used += 1;
            self.session = None;
        }
        Some(sig.as_ref().to_vec())
    }
}

/// Verify a signature against a public key. Stateless, order-free. Total: a malformed `sig` is
/// `false`, never a panic (RZ-1, external report 2026-10-14 — the vendored parser sliced the
/// caller's bytes unchecked, so an empty, truncated or mis-typed signature unwound through the
/// consensus actor, which ractor then stopped for good while the node stayed up). Three layers:
/// the length window here, the parser made total in the vendored crate, and the panic boundary
/// around the call.
pub fn verify(msg: &[u8], sig: &[u8], public: &HashSigPublic) -> bool {
    if sig.len() < MIN_SIG_LEN || sig.len() > MAX_SIG_LEN {
        return false;
    }
    verify_guarded(msg, sig, &public.0)
}

/// The verify call behind a panic boundary. The parser is total since RZ-1 (every read is
/// bounds-checked, every type lookup is a `?`, the level is bounded), so this boundary should
/// never fire; it is the last line — a panic anywhere below becomes `false` instead of unwinding
/// into the caller's actor or rayon worker. `AssertUnwindSafe` is sound: the closure borrows
/// immutable data only, so nothing is left half-updated if it unwinds. (The default panic hook
/// still prints a caught panic to stderr; that line is the signal that a parser hole survived.)
fn verify_guarded(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    guarded(|| hss_verify::<H>(msg, sig, pk).is_ok())
}

/// The panic boundary itself: `f`'s verdict, or `false` if `f` unwinds. Kept as its own
/// function so the test that pins the boundary exercises the code that ships.
fn guarded(f: impl FnOnce() -> bool) -> bool {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(false)
}

// ⚠ Stack note: hbs-lms keygen/sign allocate large fixed arrays on the stack.
// Run LMS operations on a thread with a generous stack (≥ 8 MiB). The consensus
// signing provider (0.9 swap) must build its tokio runtime / signer thread with an
// enlarged stack for the same reason — see docs/HASHSIG-CONSENSUS-SWAP.md.
#[cfg(test)]
fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_state_advances() {
        on_big_stack(|| {
            let (mut signer, pk) = generate(&[7u8; 32]);
            assert_eq!(signer.remaining(), 32);

            let m1 = b"hashkinetics prevote height=1";
            let s1 = signer.sign(m1).expect("sign 1");
            assert!(verify(m1, &s1, &pk));
            assert_eq!(signer.remaining(), 31);

            // A second signature uses a DIFFERENT leaf (state advanced) and still verifies.
            let m2 = b"hashkinetics precommit height=1";
            let s2 = signer.sign(m2).expect("sign 2");
            assert!(verify(m2, &s2, &pk));
            assert_ne!(s1, s2);
            assert_eq!(signer.remaining(), 30);
        });
    }

    #[test]
    fn tampered_signature_and_wrong_message_rejected() {
        on_big_stack(|| {
            let (mut signer, pk) = generate(&[9u8; 32]);
            let msg = b"authorize spend";
            let mut sig = signer.sign(msg).unwrap();
            assert!(verify(msg, &sig, &pk));

            // Flip a byte in the middle of the signature.
            let mid = sig.len() / 2;
            sig[mid] ^= 1;
            assert!(!verify(msg, &sig, &pk));

            // Original-shaped but wrong message.
            let (mut s2, pk2) = generate(&[9u8; 32]);
            let good = s2.sign(msg).unwrap();
            assert!(!verify(b"different message", &good, &pk2));
        });
    }

    #[test]
    fn deterministic_keygen() {
        on_big_stack(|| {
            let (_, a) = generate(&[1u8; 32]);
            let (_, b) = generate(&[1u8; 32]);
            let (_, c) = generate(&[2u8; 32]);
            assert_eq!(a, b);
            assert_ne!(a, c);
        });
    }

    #[test]
    fn wrong_key_rejected() {
        on_big_stack(|| {
            let (mut s1, _pk1) = generate(&[3u8; 32]);
            let (_s2, pk2) = generate(&[4u8; 32]);
            let msg = b"cross-key check";
            let sig = s1.sign(msg).unwrap();
            assert!(!verify(msg, &sig, &pk2));
        });
    }

    #[test]
    fn consensus_key_signs_verifies_advances_and_persists() {
        on_big_stack(|| {
            let (mut signer, pk) = generate_consensus(&[42u8; 32]);
            assert_eq!(signer.remaining(), CONSENSUS_CAPACITY);

            // Two consensus messages (a prevote + a precommit).
            let m1 = b"hk consensus prevote h=1 r=0";
            let s1 = signer.sign(m1).expect("consensus sign 1");
            assert!(verify(m1, &s1, &pk));

            // Persist state after signing (the reserve-then-sign discipline),
            // then reconstruct a fresh signer from seed + persisted state.
            let persisted = signer.state_bytes().to_vec();
            let m2 = b"hk consensus precommit h=1 r=0";
            let s2 = signer.sign(m2).expect("consensus sign 2");
            assert!(verify(m2, &s2, &pk));
            assert_ne!(s1, s2);

            // A restarted validator: same seed → same public key; load persisted state.
            let (mut restarted, pk2) = generate_consensus(&[42u8; 32]);
            assert_eq!(pk, pk2); // public key is seed-derived, restart-stable
            restarted.load_state(persisted);
            let s2b = restarted.sign(m2).expect("post-restart sign");
            assert!(verify(m2, &s2b, &pk));
        });
    }

    #[test]
    fn file_persistence_survives_restart_without_leaf_reuse() {
        on_big_stack(|| {
            let path = std::env::temp_dir()
                .join(format!("hk_consensus_state_{}.bin", std::process::id()));
            let _ = std::fs::remove_file(&path);

            // Fresh signer; attach the durable file (absent ⇒ starts at leaf 0).
            let (mut s1, pk) = generate_consensus(&[77u8; 32]);
            s1.attach_persistence(path.clone()).unwrap();
            assert_eq!(s1.used(), 0);

            let a = s1.sign(b"h=1 prevote").expect("sign a");
            let b = s1.sign(b"h=1 precommit").expect("sign b");
            assert!(verify(b"h=1 prevote", &a, &pk));
            assert!(verify(b"h=1 precommit", &b, &pk));
            assert_eq!(s1.used(), 2); // file now records used = 2
            drop(s1);

            // "Restart": a new signer from the SAME seed re-attaches the SAME file and
            // must resume PAST the last durable leaf — never reusing leaves 0 or 1.
            let (mut s2, pk2) = generate_consensus(&[77u8; 32]);
            assert_eq!(pk, pk2); // seed-derived, restart-stable
            s2.attach_persistence(path.clone()).unwrap();
            assert_eq!(s2.used(), 2);

            let c = s2.sign(b"h=2 prevote").expect("post-restart sign");
            assert!(verify(b"h=2 prevote", &c, &pk));
            assert_ne!(a, c);
            assert_ne!(b, c);
            assert_eq!(s2.used(), 3);

            let _ = std::fs::remove_file(&path);
        });
    }

    /// R15: the cached session path must be byte-identical to the pre-R15 fresh-expansion
    /// path for the same seed — signatures AND advancing state — across two bottom-tree
    /// rollovers (H5 = 32 leaves; 70 signatures cross 32 and 64).
    #[test]
    fn r15_cached_signing_matches_uncached_across_rollover() {
        on_big_stack(|| {
            let (mut cached, pk) = generate_consensus(&[15u8; 32]);
            let (mut reference, pk2) = generate_consensus(&[15u8; 32]);
            assert_eq!(pk, pk2);
            for i in 0u32..70 {
                let msg = format!("hk vote h={} r=0", i);
                let a = cached.sign(msg.as_bytes()).expect("cached sign");
                let b = reference.sign_uncached(msg.as_bytes()).expect("uncached sign");
                assert_eq!(a, b, "signature {} differs between cached and uncached", i);
                assert_eq!(cached.state_bytes(), reference.state_bytes(), "state {} differs", i);
                assert_eq!(cached.used(), reference.used());
                assert!(verify(msg.as_bytes(), &a, &pk), "signature {} must verify", i);
            }
            assert_eq!(cached.remaining(), CONSENSUS_CAPACITY - 70);
        });
    }

    /// R15: a failed durable write releases nothing and retries the SAME leaf next time.
    #[test]
    fn r15_persistence_failure_retries_the_same_leaf() {
        on_big_stack(|| {
            let (mut signer, pk) = generate_consensus(&[16u8; 32]);
            let (mut reference, _) = generate_consensus(&[16u8; 32]);
            // One good signature first so the session is warm.
            let m0 = b"h=1 prevote";
            assert_eq!(signer.sign(m0).unwrap(), reference.sign_uncached(m0).unwrap());

            // A persistence path whose parent directory does not exist: write_atomic fails.
            let bad = std::env::temp_dir()
                .join(format!("hk_r15_missing_dir_{}", std::process::id()))
                .join("state.bin");
            signer.persist = Some(bad);
            let m1 = b"h=1 precommit";
            assert!(signer.sign(m1).is_none(), "a failed durable write must release nothing");
            assert_eq!(signer.used(), 1, "the leaf counter must not advance");

            // Persistence restored: the same leaf signs — identical bytes to the reference,
            // which never failed.
            signer.persist = None;
            let again = signer.sign(m1).expect("sign after the failure");
            assert_eq!(again, reference.sign_uncached(m1).unwrap(), "the same leaf must be used");
            assert!(verify(m1, &again, &pk));
            assert_eq!(signer.state_bytes(), reference.state_bytes());
        });
    }

    /// R15: a restart (fresh keygen + persisted state) continues with the session exactly
    /// where the reference path would — no leaf skipped, none reused.
    #[test]
    fn r15_restart_resumes_identically() {
        on_big_stack(|| {
            let path = std::env::temp_dir()
                .join(format!("hk_r15_restart_{}.bin", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let (mut s1, pk) = generate_consensus(&[17u8; 32]);
            let (mut reference, _) = generate_consensus(&[17u8; 32]);
            s1.attach_persistence(path.clone()).unwrap();
            for i in 0..40u32 {
                let msg = format!("h={} vote", i);
                assert_eq!(s1.sign(msg.as_bytes()).unwrap(), reference.sign_uncached(msg.as_bytes()).unwrap());
            }
            drop(s1);
            let (mut s2, pk2) = generate_consensus(&[17u8; 32]);
            assert_eq!(pk, pk2);
            s2.attach_persistence(path.clone()).unwrap();
            assert_eq!(s2.used(), 40);
            for i in 40..45u32 {
                let msg = format!("h={} vote", i);
                let a = s2.sign(msg.as_bytes()).expect("post-restart sign");
                assert_eq!(a, reference.sign_uncached(msg.as_bytes()).unwrap(), "post-restart {} differs", i);
                assert!(verify(msg.as_bytes(), &a, &pk));
            }
            let _ = std::fs::remove_file(&path);
        });
    }

    /// R15 receipt: cached signing must be at least 5x faster than the fresh-expansion path
    /// (the fresh path does a whole bottom-tree build + a top-tree signature per call).
    /// Prints both medians; run with `-- --nocapture` for the numbers.
    #[test]
    fn r15_cached_signing_is_faster() {
        on_big_stack(|| {
            let (mut cached, _) = generate_consensus(&[18u8; 32]);
            let (mut reference, _) = generate_consensus(&[18u8; 32]);
            let n = 12u32;
            let bench = |f: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>| -> u128 {
                let mut samples: Vec<u128> = Vec::new();
                for i in 0..n {
                    let msg = format!("bench {}", i);
                    let t = std::time::Instant::now();
                    f(msg.as_bytes()).expect("sign");
                    samples.push(t.elapsed().as_micros());
                }
                samples.sort();
                samples[samples.len() / 2]
            };
            let warm = cached.sign(b"warm").unwrap();
            assert!(!warm.is_empty());
            let fast = bench(&mut |m| cached.sign(m));
            let slow = bench(&mut |m| reference.sign_uncached(m));
            println!("R15 median per signature: cached {} us, uncached {} us", fast, slow);
            assert!(fast * 5 <= slow, "cached ({} us) should be >= 5x faster than uncached ({} us)", fast, slow);
        });
    }

    /// R16: the position lives in the first 8 bytes of the hbs-lms state (big endian) and
    /// fast-forwarding it is exactly equivalent to having signed that many times — the
    /// assumption `state_at` / `attach_persistence_with_floor` rest on.
    #[test]
    fn r16_fast_forwarded_state_signs_like_the_reference() {
        on_big_stack(|| {
            let (mut reference, pk) = generate_consensus(&[19u8; 32]);
            for i in 0..37u32 {
                reference.sign_uncached(format!("h={} vote", i).as_bytes()).unwrap();
            }
            assert_eq!(state_count(reference.state_bytes()), Some(37));

            let (mut jumped, pk2) = generate_consensus(&[19u8; 32]);
            assert_eq!(pk, pk2);
            let fresh = jumped.state_bytes().to_vec();
            assert_eq!(state_count(&fresh), Some(0));
            jumped.load_state(state_at(&fresh, 37));
            jumped.used = 37;
            assert_eq!(jumped.state_bytes(), reference.state_bytes(), "fast-forward must equal 37 real advances");

            let m = b"h=37 vote";
            let a = jumped.sign(m).unwrap();
            let b = reference.sign_uncached(m).unwrap();
            assert_eq!(a, b, "leaf 37 must sign identically");
            assert!(verify(m, &a, &pk));
        });
    }

    /// R16: a STALE state file (the reporter's scenario — an old file surviving a crash) is
    /// resolved upwards. (a) The file's header and the position inside its key state
    /// disagree → the higher wins. (b) The node's own evidence (`floor`) beats the file.
    /// (c) In every case the resumed signer never re-signs a leaf the reference already spent.
    #[test]
    fn r16_stale_state_file_resumes_upwards_never_reuses() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_r16_{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("state.bin");
            let _ = std::fs::remove_file(&path);

            let (mut s1, pk) = generate_consensus(&[20u8; 32]);
            let (mut reference, _) = generate_consensus(&[20u8; 32]);
            s1.attach_persistence(path.clone()).unwrap();
            let mut released: Vec<Vec<u8>> = Vec::new();
            let mut stale_blob: Option<Vec<u8>> = None;
            for i in 0..6u32 {
                let msg = format!("h={} vote", i);
                let a = s1.sign(msg.as_bytes()).expect("sign");
                assert_eq!(a, reference.sign_uncached(msg.as_bytes()).unwrap());
                released.push(a);
                if i == 1 {
                    stale_blob = Some(std::fs::read(&path).unwrap()); // the file as it was after leaf 1
                }
            }
            drop(s1);

            // (a) Simulate the lost rename: the file on disk is the OLD blob (used = 2)...
            // but with the key state inside it pointing at leaf 4, as if headers and state
            // disagreed. The higher position must win.
            let stale = stale_blob.unwrap();
            let mut disagreeing = stale[..8].to_vec();
            disagreeing.extend_from_slice(&state_at(&stale[8..], 4));
            std::fs::write(&path, &disagreeing).unwrap();
            let (mut s2, pk2) = generate_consensus(&[20u8; 32]);
            assert_eq!(pk, pk2);
            s2.attach_persistence(path.clone()).unwrap();
            assert_eq!(s2.used(), 4, "the position inside the key state (4) beats the header (2)");
            assert_eq!(state_count(s2.state_bytes()), Some(4));
            drop(s2);

            // (b) The plain stale blob (used = 2) plus the node's evidence that leaf 5 was
            // released → resume at 6, skipping 2..5. Nothing released is ever re-signed.
            std::fs::write(&path, &stale).unwrap();
            let (mut s3, _) = generate_consensus(&[20u8; 32]);
            s3.attach_persistence_with_floor(path.clone(), 6).unwrap();
            assert_eq!(s3.used(), 6);
            let msg = b"h=6 vote";
            let a = s3.sign(msg).expect("sign after resume");
            assert_eq!(a, reference.sign_uncached(msg).unwrap(), "must continue at leaf 6 exactly");
            assert!(verify(msg, &a, &pk));
            for old in &released {
                assert_ne!(&a, old, "a released signature's leaf was reused");
            }
            // The write that resumed us is durable and self-consistent on disk.
            let now = std::fs::read(&path).unwrap();
            assert_eq!(u64::from_le_bytes(now[..8].try_into().unwrap()), 7);
            assert_eq!(state_count(&now[8..]), Some(7));

            // (c) A floor below the file changes nothing: the file's position (7) wins.
            drop(s3);
            let (mut s4, _) = generate_consensus(&[20u8; 32]);
            s4.attach_persistence_with_floor(path.clone(), 3).unwrap();
            assert_eq!(s4.used(), 7);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// RZ-1 (external report 2026-10-14): a malformed signature is REJECTED, never a panic. The
    /// vendored parser is exercised directly (no boundary) on every prefix of a real signature,
    /// bogus levels and type codes, the level-overflow blob and pseudo-random blobs, so this
    /// pins the parser's totality; then the same inputs go through `verify` (window + boundary).
    #[test]
    fn rz1_malformed_signatures_are_rejected_not_panics() {
        on_big_stack(|| {
            let (mut signer, pk) = generate(&[21u8; 32]);
            let msg = b"hk/v1/consensus-vote prevote h=7 r=0";
            let good = signer.sign(msg).expect("sign");
            assert!(verify(msg, &good, &pk));
            // One W2/H5 tree over a 32-byte hash.
            let lmots_len = 4 + 32 + 32 * 133;
            let lms_sig_len = 4 + lmots_len + 4 + 32 * 5;
            assert_eq!(good.len(), 4 + lms_sig_len);
            assert!(good.len() >= MIN_SIG_LEN && good.len() <= MAX_SIG_LEN);

            let raw = |sig: &[u8]| hss_verify::<H>(msg, sig, &pk.0).is_ok();
            // The parser itself: every prefix (the reporter's panics were n = 0 and n = 10).
            for n in 0..good.len() {
                assert!(!raw(&good[..n]), "prefix of {n} bytes must be refused by the parser");
            }
            // Bogus level (bytes 0..4), including the values that overflowed the level array.
            for level in [1u32, 7, 8, 1_000, u32::MAX] {
                let mut bad = good.clone();
                bad[..4].copy_from_slice(&level.to_be_bytes());
                assert!(!raw(&bad), "level {level} must be refused by the parser");
                assert!(!verify(msg, &bad, &pk));
            }
            // Full length, bogus LM-OTS type (bytes 8..12) and LMS type (after the LM-OTS part).
            let lms_type_at = 4 + 4 + lmots_len;
            for at in [8, lms_type_at] {
                for code in [0u32, 99, u32::MAX] {
                    let mut bad = good.clone();
                    bad[at..at + 4].copy_from_slice(&code.to_be_bytes());
                    assert!(!raw(&bad), "type code {code} at {at} must be refused by the parser");
                    assert!(!verify(msg, &bad, &pk));
                }
            }
            // A leaf number beyond the H5 tree (bytes 4..8).
            let mut bad = good.clone();
            bad[4..8].copy_from_slice(&32u32.to_be_bytes());
            assert!(!raw(&bad) && !verify(msg, &bad, &pk));
            // The level-overflow blob: level 8 followed by eight well-formed (signature, public
            // key) pairs — the bottom signature stands in for each level's signature and a
            // W2/H5 public key header for each key — then the bottom signature.
            let mut overflow = 8u32.to_be_bytes().to_vec();
            let mut pk56 = vec![0u8; 56];
            pk56[..4].copy_from_slice(&5u32.to_be_bytes()); // LMS H5
            pk56[4..8].copy_from_slice(&2u32.to_be_bytes()); // LM-OTS W2
            for _ in 0..8 {
                overflow.extend_from_slice(&good[4..]);
                overflow.extend_from_slice(&pk56);
            }
            overflow.extend_from_slice(&good[4..]);
            assert!(!raw(&overflow), "a level-8 blob must be refused, not overflow the array");
            assert!(!verify(msg, &overflow, &pk));

            // `verify`: the window refuses these before the parser; the parser would too.
            assert!(!verify(msg, &[], &pk));
            assert!(!verify(msg, &good[..10], &pk));
            assert!(!verify(msg, &good[..good.len() - 1], &pk));
            // One byte appended: inside the window, so the parser's strictness refuses it
            // (trailing bytes used to be ignored, and this used to verify).
            let mut longer = good.clone();
            longer.push(0);
            assert!(!raw(&longer) && !verify(msg, &longer, &pk));
            assert!(!verify(msg, &vec![0u8; MIN_SIG_LEN - 1], &pk));
            assert!(!verify(msg, &vec![0u8; MIN_SIG_LEN], &pk));
            assert!(!verify(msg, &vec![0u8; CONSENSUS_SIG_LEN], &pk));
            assert!(!verify(msg, &vec![0u8; MAX_SIG_LEN], &pk));
            assert!(!verify(msg, &vec![0u8; MAX_SIG_LEN + 1], &pk));
            assert!(!verify(msg, &vec![0xFFu8; MAX_SIG_LEN], &pk));

            // Pseudo-random blobs (xorshift, fixed seed): never a panic, never a false accept.
            let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
            let mut next = move || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };
            // (a) Random bytes, random length; two of three get a level the bound admits
            //     (0..=2), so the readers below the level see random input too.
            for i in 0..500u32 {
                let len = (next() % 12_000) as usize;
                let mut blob: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if i % 3 != 0 && blob.len() >= 4 {
                    blob[..4].copy_from_slice(&(i % 3).to_be_bytes());
                }
                assert!(!raw(&blob));
                assert!(!verify(msg, &blob, &pk));
            }
            // (b) Every (LM-OTS, LMS) parameter pair the parser admits, at exactly its own
            //     length, with valid type codes, a leaf inside the tree and random everything
            //     else: the parser accepts the shape, the verifier refuses the content. The
            //     W2/H5 pair matches the key, so that one runs the whole LM-OTS verify on
            //     random data; the other nineteen are refused at the parameter compare.
            for (wt, chains) in [(1u32, 265usize), (2, 133), (3, 67), (4, 34)] {
                for (ht, height) in [(5u32, 5usize), (6, 10), (7, 15), (8, 20), (9, 25)] {
                    let lmots = 4 + 32 + 32 * chains;
                    let len = 4 + 4 + lmots + 4 + 32 * height;
                    for _ in 0..5 {
                        let mut blob: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                        blob[..4].copy_from_slice(&0u32.to_be_bytes());
                        let leaf = (next() % (1u64 << height)) as u32;
                        blob[4..8].copy_from_slice(&leaf.to_be_bytes());
                        blob[8..12].copy_from_slice(&wt.to_be_bytes());
                        let lms_at = 4 + 4 + lmots;
                        blob[lms_at..lms_at + 4].copy_from_slice(&ht.to_be_bytes());
                        assert!(!raw(&blob), "W type {wt} / H type {ht} random content must be refused");
                        assert!(!verify(msg, &blob, &pk));
                    }
                }
            }
            // (c) The real signature's shape with every non-structural field randomised
            //     (randomizer, chains, path), the leaf kept inside the tree: the full verify
            //     path on random data, two hundred times.
            for _ in 0..200 {
                let mut blob = good.clone();
                for i in (12..lms_type_at).chain(lms_type_at + 4..good.len()) {
                    blob[i] = next() as u8;
                }
                blob[4..8].copy_from_slice(&((next() % 32) as u32).to_be_bytes());
                assert!(!raw(&blob));
                assert!(!verify(msg, &blob, &pk));
            }
            assert!(verify(msg, &good, &pk), "the real signature still verifies");
        });
    }

    /// RZ-1: the consensus key's signature length is a protocol constant — the consensus
    /// verifier refuses every other length before parsing, so this must never drift silently.
    #[test]
    fn rz1_consensus_signature_length_is_pinned() {
        on_big_stack(|| {
            let (mut signer, pk) = generate_consensus(&[22u8; 32]);
            let msg = b"hk/v1/consensus-vote precommit h=7 r=0";
            // Across a bottom-tree rollover (H5 = 32 leaves) the length is unchanged.
            for i in 0..34u32 {
                let sig = signer.sign(msg).expect("sign");
                assert_eq!(sig.len(), CONSENSUS_SIG_LEN, "signature {i} length");
                assert!(verify(msg, &sig, &pk));
            }
            assert_eq!(CONSENSUS_SIG_LEN, 9140);
            assert_eq!(MIN_SIG_LEN, 1296);
            assert!(MIN_SIG_LEN < CONSENSUS_SIG_LEN && CONSENSUS_SIG_LEN < MAX_SIG_LEN);
            // The parser, with no boundary, on every prefix of a two-level signature.
            let good = signer.sign(msg).expect("sign");
            for n in (0..good.len()).step_by(7).chain([good.len() - 1]) {
                assert!(hss_verify::<H>(msg, &good[..n], &pk.0).is_err(), "prefix {n}");
            }
        });
    }

    /// RZ-1: the panic boundary that ships (`guarded`, behind `verify_guarded`) maps an
    /// unwinding closure to `false` and passes a verdict through. The parser no longer panics
    /// on any input, so the boundary is exercised with a closure that does. (The default
    /// panic hook prints the simulated panic to stderr; that line is expected here.)
    #[test]
    fn rz1_panic_boundary_maps_a_panic_to_false() {
        assert!(!guarded(|| -> bool { panic!("simulated parser hole") }));
        assert!(guarded(|| true));
        assert!(!guarded(|| false));
    }

    /// A fresh copy of a just-generated signer, for one attach each: the keygen (the H10 top
    /// tree) is the slow part, so the HR-7 cases share one.
    fn twin(s: &HashSigner) -> HashSigner {
        HashSigner {
            state: s.state.clone(),
            aux: s.aux.clone(),
            used: s.used,
            capacity: s.capacity,
            persist: None,
            session: None,
            damage_report: None,
            floor: 0,
        }
    }

    /// The `<file name>.damaged-…` copies kept beside `path`, sorted.
    fn damaged_copies(path: &std::path::Path) -> Vec<PathBuf> {
        let prefix = format!("{}.damaged-", path.file_name().unwrap().to_string_lossy());
        let mut copies: Vec<PathBuf> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.file_name().map_or(false, |n| n.to_string_lossy().starts_with(&prefix)))
            .collect();
        copies.sort();
        copies
    }

    /// HR-7 (v0.19.12): `bytes` become the state file of a twin of `pristine` in
    /// `base/<case>/`, and the attach must retire the tree: used up (`remaining() == 0`,
    /// `sign` is `None`), the path rewritten with the used-up record (header = capacity), the
    /// original bytes in exactly one `.damaged-…` copy (every case given here can be read; an
    /// unreadable file leaves nothing to copy, see the mode-000 test), one report naming the
    /// path, the defect, the copy and the remedy — and a second start reads the rewritten file
    /// as an honest used-up record (no report, no second copy, nothing rewritten).
    fn assert_retired(base: &std::path::Path, case: &str, pristine: &HashSigner, bytes: &[u8], defect: &str) {
        let dir = base.join(case.replace(' ', "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("consensus_state.bin");
        std::fs::write(&path, bytes).unwrap();
        let mut s = twin(pristine);
        s.attach_persistence(path.clone()).unwrap();
        assert_eq!((s.used(), s.remaining()), (s.capacity, 0), "{case}: attached used up");
        assert!(s.sign(b"h=1 vote").is_none(), "{case}: a retired tree signs nothing");
        let used_up = encode_blob(s.capacity, &exhausted_state(pristine.state.len()));
        assert_eq!(std::fs::read(&path).unwrap(), used_up, "{case}: the path holds the used-up record");
        let copies = damaged_copies(&path);
        assert_eq!(copies.len(), 1, "{case}: exactly one copy");
        assert_eq!(std::fs::read(&copies[0]).unwrap(), bytes, "{case}: the copy holds the damaged bytes");
        let report = s.take_damage_report().unwrap_or_else(|| panic!("{case}: no report"));
        for needle in [path.display().to_string(), defect.to_string(), copies[0].display().to_string()] {
            assert!(report.contains(&needle), "{case}: `{needle}` missing from: {report}");
        }
        for needle in ["retired as used up", "hk-node issue-rotation", "never restore", "the file now records the tree as used up"] {
            assert!(report.contains(needle), "{case}: `{needle}` missing from: {report}");
        }
        assert!(s.take_damage_report().is_none(), "{case}: the report is handed out once");
        let mut again = twin(pristine);
        again.attach_persistence(path.clone()).unwrap();
        assert_eq!(again.remaining(), 0, "{case}: still used up after a restart");
        assert!(again.take_damage_report().is_none(), "{case}: the rewritten file is an honest used-up record");
        assert_eq!(damaged_copies(&path).len(), 1, "{case}: no second copy");
        assert_eq!(std::fs::read(&path).unwrap(), used_up, "{case}: nothing rewritten again");
    }

    /// HR-7 (v0.19.12): every damaged or foreign state file is retired as used up — never
    /// resumed, never signed under another key, never a refusal that stops the node — while
    /// the honest used-up record and a good file keep their meaning. One keygen serves every
    /// case (plus one for the other key).
    /// - Too short to carry a position: the reporter's 3-byte file; 0 and 7 bytes; a header
    ///   alone; a header and a short key state. KILL: let a short file fall through to the
    ///   fresh state (the pre-HR-7 shape) and it attaches at leaf 0; answer it with `Err`
    ///   and `attach_persistence(..).unwrap()` panics.
    /// - The right length but not this key's parameters or seed: one flipped parameter byte,
    ///   one flipped seed byte, a real file another key's signer wrote. KILL: drop the
    ///   parameter + seed comparison and each attaches mid-tree (a flipped parameter fails or
    ///   panics at the first vote; the other key's file signs under the other key).
    /// - A header or a key-state counter past the capacity. KILL: drop either check and the
    ///   file attaches used up but unreported and unrewritten (no copy, the bad file stays).
    /// - The honest used-up record attaches used up with no report, no copy, nothing
    ///   rewritten. KILL: compare parameters and seed at the capacity too (the record's key is
    ///   wiped) and it is reported and copied as damage.
    /// - A missing file starts at leaf 0; this key's own file resumes at its position and
    ///   signs, and the next record is that position + 1. KILL: a check that refuses this
    ///   key's own file (comparing the counter bytes too, say) retires it.
    #[test]
    fn hr7_a_damaged_or_foreign_state_file_is_retired_as_used_up() {
        on_big_stack(|| {
            let base = std::env::temp_dir().join(format!("hk_hr7_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let (pristine, pk) = generate_consensus(&[23u8; 32]);
            let real = pristine.state.clone();

            // Too short to carry a position.
            assert_retired(&base, "reporter 3 bytes", &pristine, &[1, 2, 3], "3 bytes; the header alone is 8");
            assert_retired(&base, "0 bytes", &pristine, &[], "0 bytes; the header alone is 8");
            assert_retired(&base, "7 bytes", &pristine, &[0xA5; 7], "7 bytes; the header alone is 8");
            assert_retired(&base, "header only", &pristine, &5u64.to_le_bytes(), "0 bytes of key state after the header");
            let mut short = 5u64.to_le_bytes().to_vec();
            short.extend_from_slice(&[9, 9, 9]);
            assert_retired(&base, "short body", &pristine, &short, "3 bytes of key state after the header");

            // The right length, not this key's parameters or seed.
            let foreign_defect = "parameter and seed bytes are not this key's";
            let mut param = state_at(&real, 3);
            param[8] ^= 0x01;
            assert_retired(&base, "flipped parameter byte", &pristine, &encode_blob(3, &param), foreign_defect);
            let mut seed = state_at(&real, 3);
            seed[16 + 5] ^= 0x80;
            assert_retired(&base, "flipped seed byte", &pristine, &encode_blob(3, &seed), foreign_defect);
            let other_dir = base.join("other_key_source");
            std::fs::create_dir_all(&other_dir).unwrap();
            let other_path = other_dir.join("consensus_state.bin");
            let (mut other, other_pk) = generate_consensus(&[24u8; 32]);
            other.attach_persistence(other_path.clone()).unwrap();
            for m in [b"h=1 vote", b"h=2 vote"] {
                let sig = other.sign(m).expect("the other key signs");
                assert!(verify(m, &sig, &other_pk));
            }
            let foreign = std::fs::read(&other_path).unwrap();
            assert_eq!(foreign.len(), 8 + real.len(), "a well-formed file of the same length");
            assert_eq!(u64::from_le_bytes(foreign[..8].try_into().unwrap()), 2);
            assert_retired(&base, "other key file", &pristine, &foreign, foreign_defect);

            // A counter past the capacity.
            assert_retired(
                &base,
                "header past capacity",
                &pristine,
                &encode_blob(CONSENSUS_CAPACITY + 1, &real),
                &format!("the header claims {} used leaves; the tree has {CONSENSUS_CAPACITY}", CONSENSUS_CAPACITY + 1),
            );
            assert_retired(
                &base,
                "key state past capacity",
                &pristine,
                &encode_blob(0, &state_at(&real, CONSENSUS_CAPACITY + 7)),
                &format!("the key state's counter claims {} used leaves", CONSENSUS_CAPACITY + 7),
            );

            // The honest used-up record: used up, nothing reported, kept or rewritten.
            let honest_dir = base.join("honest_used_up");
            std::fs::create_dir_all(&honest_dir).unwrap();
            let honest_path = honest_dir.join("consensus_state.bin");
            let honest = encode_blob(CONSENSUS_CAPACITY, &exhausted_state(real.len()));
            std::fs::write(&honest_path, &honest).unwrap();
            let mut h = twin(&pristine);
            h.attach_persistence(honest_path.clone()).unwrap();
            assert_eq!((h.used(), h.remaining()), (CONSENSUS_CAPACITY, 0));
            assert!(h.sign(b"h=1 vote").is_none());
            assert!(h.take_damage_report().is_none(), "the honest record is not damage");
            assert!(damaged_copies(&honest_path).is_empty());
            assert_eq!(std::fs::read(&honest_path).unwrap(), honest, "the honest record is left as it is");

            // No file yet: leaf 0, and the first sign creates the file …
            let good_dir = base.join("good");
            std::fs::create_dir_all(&good_dir).unwrap();
            let good_path = good_dir.join("consensus_state.bin");
            let mut s = twin(&pristine);
            s.attach_persistence(good_path.clone()).unwrap();
            assert_eq!(s.used(), 0);
            assert!(s.take_damage_report().is_none());
            for i in 0..3u32 {
                let m = format!("h={i} vote");
                let sig = s.sign(m.as_bytes()).expect("sign");
                assert!(verify(m.as_bytes(), &sig, &pk));
            }
            drop(s);
            // … and this key's own file resumes at its position and signs; the next record is
            // that position + 1.
            let mut r = twin(&pristine);
            r.attach_persistence(good_path.clone()).unwrap();
            assert_eq!(r.used(), 3);
            assert!(r.take_damage_report().is_none());
            let sig = r.sign(b"h=3 vote").expect("sign after resume");
            assert!(verify(b"h=3 vote", &sig, &pk));
            let now = std::fs::read(&good_path).unwrap();
            assert_eq!(u64::from_le_bytes(now[..8].try_into().unwrap()), 4);
            assert_eq!(state_count(&now[8..]), Some(4));
            assert!(damaged_copies(&good_path).is_empty());
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// HR-7 (v0.19.12): the record a tree's LAST signature persists is exactly
    /// `encode_blob(capacity, &exhausted_state(..))` (the vendored crate wipes the key at its
    /// final leaf), so the record the retire path writes is the one every release already reads
    /// as used up; a signer attached to it holds the tree used up, with no report, no copy and
    /// the file unchanged. The small H5 key reaches its end in 32 signatures, and its key state
    /// has the consensus key's layout (counter, parameter slots, seed).
    /// KILL: change `exhausted_state`'s layout (the counter, the `0xff` parameter slots, the
    /// zero seed) and the record no longer matches; treat the record as damage and a report
    /// and a copy appear.
    #[test]
    fn hr7_the_last_leaf_record_is_the_used_up_shape_and_attaches_unchanged() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_hr7_end_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("state.bin");
            let (pristine, pk) = generate(&[26u8; 32]);
            assert_eq!(pristine.state.len(), 8 + 8 + 32, "counter, parameter slots, seed");
            let mut s = twin(&pristine);
            s.attach_persistence(path.clone()).unwrap();
            for i in 0..32u32 {
                let m = format!("h={i} vote");
                let sig = s.sign(m.as_bytes()).unwrap_or_else(|| panic!("leaf {i} signs"));
                assert!(verify(m.as_bytes(), &sig, &pk));
            }
            assert_eq!(s.remaining(), 0);
            assert!(s.sign(b"past the end").is_none());
            let record = std::fs::read(&path).unwrap();
            assert_eq!(record, encode_blob(32, &exhausted_state(pristine.state.len())), "the last leaf's record");
            assert_eq!(s.state_bytes(), &exhausted_state(pristine.state.len())[..], "and the key it leaves in memory");
            let mut again = twin(&pristine);
            again.attach_persistence(path.clone()).unwrap();
            assert_eq!((again.used(), again.remaining()), (32, 0));
            assert!(again.sign(b"after a restart").is_none());
            assert!(again.take_damage_report().is_none(), "the last leaf's record is not damage");
            assert!(damaged_copies(&path).is_empty());
            assert_eq!(std::fs::read(&path).unwrap(), record, "nothing rewritten");
            assert_eq!(again.state_bytes(), s.state_bytes(), "held exactly as the last signature left it");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// HR-7 (v0.19.12): a present directory entry that cannot be read as a file — a directory,
    /// a symbolic link to nothing — is retired as used up. `Path::exists` answers "missing" for
    /// the dangling link, and the old attach started a fresh tree at leaf 0 there, whose first
    /// signature would have replaced the link. No bytes means no copy; the dangling link is
    /// replaced by the used-up record; the directory cannot be, and the report says so.
    /// KILL: decide "missing" with `Path::exists` or `fs::metadata` (both follow the link) and
    /// the dangling link attaches a fresh tree — `remaining()` is the capacity.
    #[test]
    fn hr7_an_unreadable_state_entry_is_retired_as_used_up() {
        on_big_stack(|| {
            let base = std::env::temp_dir().join(format!("hk_hr7_entry_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let (pristine, _) = generate(&[25u8; 32]);
            let path = base.join("directory").join("consensus_state.bin");
            std::fs::create_dir_all(&path).unwrap();
            let mut s = twin(&pristine);
            s.attach_persistence(path.clone()).unwrap();
            assert_eq!(s.remaining(), 0, "a directory: attached used up");
            assert!(s.sign(b"h=1 vote").is_none());
            let report = s.take_damage_report().expect("a report");
            for needle in ["it is not a regular file", "no copy of the damaged bytes could be kept", "could not be rewritten as used up"] {
                assert!(report.contains(needle), "`{needle}` missing from: {report}");
            }
            assert!(path.is_dir(), "the directory is left in place");
            #[cfg(unix)]
            {
                let dir = base.join("dangling");
                std::fs::create_dir_all(&dir).unwrap();
                let path = dir.join("consensus_state.bin");
                std::os::unix::fs::symlink(dir.join("unmounted").join("consensus_state.bin"), &path).unwrap();
                assert!(!path.exists(), "Path::exists calls a dangling link missing");
                let mut s = twin(&pristine);
                s.attach_persistence(path.clone()).unwrap();
                assert_eq!(s.remaining(), 0, "a dangling link: attached used up, not a fresh tree");
                let report = s.take_damage_report().expect("a report");
                for needle in ["it cannot be followed to a file", "the file now records the tree as used up"] {
                    assert!(report.contains(needle), "`{needle}` missing from: {report}");
                }
                assert!(!std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "the link is replaced");
                assert_eq!(std::fs::read(&path).unwrap(), encode_blob(s.capacity, &exhausted_state(pristine.state.len())));
            }
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// HR-7 (v0.19.12): a PRESENT regular file this process cannot read (mode 000: the entry
    /// exists, `fs::read` fails) is retired as used up, never taken for a missing file —
    /// `remaining() == 0`, `sign` is `None`. The file is this key's own record at leaf 1, so
    /// "missing" would show as leaf 0 and "read" as leaf 1. As documented for an unreadable
    /// file, no copy can be kept (the report says so), and the path is still rewritten with the
    /// used-up record (the rename needs only the directory), so a restart reads an honest
    /// used-up record. Skipped with a printed note where a mode-000 file can be read anyway
    /// (running as root).
    /// KILL: answer a read error as "missing" and the file attaches a fresh tree at leaf 0
    /// (`remaining()` is the capacity); answer it with `Err` and `attach_persistence(..).unwrap()`
    /// panics; skip the rewrite when no copy was kept and the mode-000 file stays in place.
    #[cfg(unix)]
    #[test]
    fn hr7_an_unreadable_regular_state_file_is_retired_as_used_up() {
        on_big_stack(|| {
            use std::os::unix::fs::PermissionsExt;
            let base = std::env::temp_dir().join(format!("hk_hr7_mode000_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            let path = base.join("consensus_state.bin");
            let (pristine, _) = generate(&[27u8; 32]);
            // This key's own record at leaf 1.
            let mut writer = twin(&pristine);
            writer.attach_persistence(path.clone()).unwrap();
            writer.sign(b"h=1 vote").expect("sign");
            drop(writer);
            let record = std::fs::read(&path).unwrap();
            assert_eq!(u64::from_le_bytes(record[..8].try_into().unwrap()), 1, "this key's record at leaf 1");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&path).is_ok() {
                println!(
                    "hr7_an_unreadable_regular_state_file_is_retired_as_used_up: SKIPPED, this process can read a \
                     mode-000 file (running as root), so no unreadable file can be made here"
                );
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
            let mut s = twin(&pristine);
            s.attach_persistence(path.clone()).unwrap();
            assert_eq!((s.used(), s.remaining()), (s.capacity, 0), "attached used up, neither leaf 0 nor leaf 1");
            assert!(s.sign(b"h=2 vote").is_none(), "a retired tree signs nothing");
            let report = s.take_damage_report().expect("a report");
            for needle in [
                "it cannot be read",
                "no copy of the damaged bytes could be kept (the file could not be read)",
                "the file now records the tree as used up",
            ] {
                assert!(report.contains(needle), "`{needle}` missing from: {report}");
            }
            assert!(damaged_copies(&path).is_empty(), "no copy can be kept of bytes that cannot be read");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                encode_blob(s.capacity, &exhausted_state(pristine.state.len())),
                "the unreadable file is replaced by the used-up record"
            );
            let mut again = twin(&pristine);
            again.attach_persistence(path.clone()).unwrap();
            assert_eq!(again.remaining(), 0, "still used up after a restart");
            assert!(again.take_damage_report().is_none(), "the rewritten file is an honest used-up record");
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// R16: `write_atomic` fsyncs the parent directory on Unix, so the file is visible and
    /// durable under its final name and no `.tmp` is left behind.
    #[test]
    fn r16_write_atomic_leaves_only_the_final_file() {
        let dir = std::env::temp_dir().join(format!("hk_r16_wa_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.bin");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(!path.with_extension("tmp").exists(), "no temp file may survive a completed write");
        // A bare file name (no parent component) syncs the current directory instead of failing.
        let cwd_file = std::path::PathBuf::from(format!("hk_r16_cwd_{}.bin", std::process::id()));
        write_atomic(&cwd_file, b"x").unwrap();
        let _ = std::fs::remove_file(&cwd_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key from `generate_consensus` has `CONSENSUS_PK_LEN` bytes, starts with
    /// `CONSENSUS_PK_PREFIX` and has the shape, whatever its seed; the 48 bytes behind the
    /// prefix differ from key to key. A key from the one-level `generate` has the same length
    /// and another prefix, so it does not have the shape.
    /// Caught mutant: change a byte of the prefix or the length constant, or answer by the
    /// length alone.
    #[test]
    fn the_shape_constant_is_the_prefix_of_a_generated_consensus_key() {
        on_big_stack(|| {
            let (_, a) = generate_consensus(&[25u8; 32]);
            let (_, b) = generate_consensus(&[26u8; 32]);
            for pk in [&a, &b] {
                assert_eq!(pk.0.len(), CONSENSUS_PK_LEN);
                assert_eq!(pk.0[..CONSENSUS_PK_PREFIX.len()], CONSENSUS_PK_PREFIX);
                assert!(is_consensus_public_key(&pk.0));
            }
            assert_ne!(a.0[CONSENSUS_PK_PREFIX.len()..], b.0[CONSENSUS_PK_PREFIX.len()..]);
            assert_eq!(CONSENSUS_PK_LEN, 60);
            assert_eq!(CONSENSUS_PK_PREFIX, [0, 0, 0, 2, 0, 0, 0, 6, 0, 0, 0, 2]);

            let (_, one_level) = generate(&[25u8; 32]);
            assert_eq!(one_level.0.len(), CONSENSUS_PK_LEN, "a one-level key is as long");
            assert_ne!(one_level.0[..CONSENSUS_PK_PREFIX.len()], CONSENSUS_PK_PREFIX);
            assert!(!is_consensus_public_key(&one_level.0));
        });
    }

    /// The shape is both things at once: exactly `CONSENSUS_PK_LEN` bytes, and the prefix.
    /// Bytes that are shorter, longer, empty, or as long with any one prefix byte changed do
    /// not have it; the 48 bytes behind the prefix are free.
    /// Caught mutant: ask for the prefix alone (the 61-byte key passes), for the length alone
    /// (the changed prefixes pass), or compare fewer than 12 prefix bytes.
    #[test]
    fn only_bytes_of_the_consensus_length_and_prefix_have_the_shape() {
        let shaped = |tail: u8| {
            let mut key = CONSENSUS_PK_PREFIX.to_vec();
            key.resize(CONSENSUS_PK_LEN, tail);
            key
        };
        for tail in [0u8, 1, 0xff] {
            assert!(is_consensus_public_key(&shaped(tail)), "tail {tail}");
        }
        assert!(!is_consensus_public_key(&[]));
        assert!(!is_consensus_public_key(&[0]));
        assert!(!is_consensus_public_key(&CONSENSUS_PK_PREFIX));
        assert!(!is_consensus_public_key(&shaped(7)[..CONSENSUS_PK_LEN - 1]));
        let mut longer = shaped(7);
        longer.push(7);
        assert!(!is_consensus_public_key(&longer));
        assert!(!is_consensus_public_key(&[7u8; CONSENSUS_PK_LEN]));
        assert!(!is_consensus_public_key(&[0u8; CONSENSUS_PK_LEN]));
        for at in 0..CONSENSUS_PK_PREFIX.len() {
            let mut key = shaped(7);
            key[at] ^= 1;
            assert!(!is_consensus_public_key(&key), "prefix byte {at} changed");
        }
    }

    /// A twin of `pristine` placed at `position`, as a state file at that position resumes it:
    /// the same key state with its counter moved there.
    fn placed(pristine: &HashSigner, position: u64) -> HashSigner {
        let mut s = twin(pristine);
        s.load_state(state_at(&pristine.state, position));
        s.used = position;
        s
    }

    /// One signature from `s`, which must stand at `position` by its own count and by the
    /// counter inside its key state. The signature verifies under `pk`, and the signer has
    /// moved one leaf up.
    fn sign_from(s: &mut HashSigner, position: u64, pk: &HashSigPublic) -> Vec<u8> {
        assert_eq!(s.used(), position, "the signer's own count before the signature");
        assert_eq!(state_count(s.state_bytes()), Some(position), "the counter inside the key state");
        let msg = format!("hk vote from position {position}");
        let sig = s.sign(msg.as_bytes()).unwrap_or_else(|| panic!("position {position} signs"));
        assert!(verify(msg.as_bytes(), &sig, pk), "the signature from position {position} verifies");
        assert_eq!(s.used(), position + 1, "position {position}: one leaf used");
        sig
    }

    /// The leaf number of a consensus signature is the signer's position before that signature:
    /// at the first and the last leaf of the key (0 and 32,767), on both sides of the first
    /// change of the bottom tree (31, 32), of the 16th (511, 512) and of the 32nd (1,023, 1,024),
    /// for 70 signatures in a row from one signer (two changes of the bottom tree), and for a
    /// signer that resumes from a state file, whose record after each signature is that
    /// signature's leaf number + 1. The position is read from the signer's own count and from
    /// the counter inside its key state before every signature.
    /// Caught mutant: `TOP_LEAF_AT` 0 or 8 (the level word and the LM-OTS type are the same in
    /// every signature, so position 0 or 32 gets another number); `BOTTOM_LEAF_AT` 4,676 (bytes
    /// of the bottom tree's root hash) or 4,684 (the bottom LM-OTS type, the same in every
    /// signature); the two offsets swapped (position 31 gives 992); top × 31 (position 32 gives
    /// 31); top + bottom (position 32 gives 1); the leaf words read little-endian (position 31
    /// reads as a bottom leaf of 31 × 2^24: `None`); a top bound of 1,023 or a bottom bound of
    /// 31 (`None` at 32,767 and at 31).
    #[test]
    fn the_leaf_number_of_a_consensus_signature_is_the_signers_position() {
        on_big_stack(|| {
            let (pristine, pk) = generate_consensus(&[31u8; 32]);
            assert_eq!(CONSENSUS_CAPACITY - 1, 32_767);
            for position in [0u64, 31, 32, 511, 512, 1_023, 1_024, CONSENSUS_CAPACITY - 1] {
                let mut s = placed(&pristine, position);
                let sig = sign_from(&mut s, position, &pk);
                assert_eq!(leaf_index(&sig), Some(position), "a signer placed at {position}");
            }

            // 70 signatures in a row from one signer: leaves 0 to 69, across 32 and 64.
            let mut s = twin(&pristine);
            for position in 0..70u64 {
                let sig = sign_from(&mut s, position, &pk);
                assert_eq!(leaf_index(&sig), Some(position), "signature {position} of the run");
            }

            // A signer that resumes from a state file at 1,024: the header it finds is the leaf
            // number of its next signature, and the record that signature leaves is one above.
            let dir = std::env::temp_dir().join(format!("hk_leaf_number_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("state.bin");
            std::fs::write(&path, encode_blob(1_024, &state_at(&pristine.state, 1_024))).unwrap();
            let mut resumed = twin(&pristine);
            resumed.attach_persistence(path.clone()).unwrap();
            assert!(resumed.take_damage_report().is_none(), "this key's own file resumes");
            for position in 1_024..1_027u64 {
                let sig = sign_from(&mut resumed, position, &pk);
                assert_eq!(leaf_index(&sig), Some(position), "a signer resumed from a file, at {position}");
                let record = std::fs::read(&path).unwrap();
                assert_eq!(
                    u64::from_le_bytes(record[..8].try_into().unwrap()),
                    position + 1,
                    "the record behind the signature is its leaf number + 1"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Two signatures of one key from different positions never give one leaf number, and the
    /// leaf number rises with the position: over neighbours inside one bottom tree, across
    /// changes of the bottom tree, at both ends of the key and on both sides of leaf 1,024 (a
    /// signature from one of the first 32 bottom trees has a number below 1,024, every other
    /// signature has not).
    /// Caught mutant: top + bottom (positions 1 and 32 both give 1); top × 31 (31 and 32 both
    /// give 31); a bottom offset that reads a word every signature shares (0 and 1 give one
    /// number) and a top offset that does (0 and 32 give one number); the other byte order
    /// (no leaf number at all from position 1 on).
    #[test]
    fn signatures_from_different_positions_never_give_one_leaf_number() {
        on_big_stack(|| {
            let (pristine, pk) = generate_consensus(&[32u8; 32]);
            let positions = [
                0u64, 1, 2, 30, 31, 32, 33, 63, 64, 511, 512, 992, 1_022, 1_023, 1_024, 1_025, 1_055, 1_056, 2_047, 2_048,
                32_736, 32_766, 32_767,
            ];
            let mut seen = std::collections::BTreeSet::new();
            let mut last: Option<u64> = None;
            for position in positions {
                let mut s = placed(&pristine, position);
                let sig = sign_from(&mut s, position, &pk);
                let leaf = leaf_index(&sig).unwrap_or_else(|| panic!("position {position} has a leaf number"));
                assert!(
                    last.map_or(true, |below| below < leaf),
                    "position {position}: leaf number {leaf} is not above {last:?}, the one of a lower position"
                );
                assert!(seen.insert(leaf), "position {position}: leaf number {leaf} was given before");
                assert_eq!(leaf < 1_024, position < 1_024, "position {position}: which side of leaf 1,024");
                last = Some(leaf);
            }
            assert_eq!(seen.len(), positions.len());
        });
    }

    /// Only bytes of exactly the consensus length, with the level word of a two-level key, a top
    /// leaf inside the top tree and a bottom leaf inside a bottom tree have a leaf number; every
    /// other input is `None`, never a panic. Each case is a real signature with one thing
    /// changed: one byte short, one byte long, cut in front of, inside or right behind a word,
    /// another level word, a top leaf of 1,024 or more, a bottom leaf of 32 or more. The last
    /// leaf of each tree (1,023 and 31) still has a number, and the number follows the changed
    /// word.
    /// Caught mutant: no length check, or one that asks for at least or at most the length (a
    /// byte short or long answers `Some`); no level check, or the level word read little-endian;
    /// `top <= 1,024` or `bottom <= 32`; a bound checked on the low byte or the low 16 bits of
    /// a word (a top leaf of 2^24 or a bottom leaf of 256 answers `Some`); the other byte order
    /// (a word written little-endian answers `Some`).
    #[test]
    fn only_a_whole_two_level_signature_with_both_leaves_inside_their_trees_has_a_leaf_number() {
        on_big_stack(|| {
            let (pristine, pk) = generate_consensus(&[33u8; 32]);
            // Position 70: top leaf 2, bottom leaf 6.
            let mut s = placed(&pristine, 70);
            let good = sign_from(&mut s, 70, &pk);
            assert_eq!(good.len(), CONSENSUS_SIG_LEN);
            assert_eq!(leaf_index(&good), Some(70));

            // The length: exactly `CONSENSUS_SIG_LEN`.
            assert_eq!(leaf_index(&good[..CONSENSUS_SIG_LEN - 1]), None, "one byte short");
            let mut longer = good.clone();
            longer.push(0);
            assert_eq!(leaf_index(&longer), None, "one byte long");
            for len in [0, 1, 3, 4, 7, 8, BOTTOM_LEAF_AT - 1, BOTTOM_LEAF_AT, BOTTOM_LEAF_AT + 3, BOTTOM_LEAF_AT + 4] {
                assert_eq!(leaf_index(&good[..len]), None, "the first {len} bytes");
            }
            assert_eq!(leaf_index(&[good.as_slice(), good.as_slice()].concat()), None, "twice the length");
            assert_eq!(leaf_index(&vec![0u8; CONSENSUS_SIG_LEN]), None, "zero bytes: the level word of a one-level key");
            assert_eq!(leaf_index(&vec![0xffu8; CONSENSUS_SIG_LEN]), None);

            let patched = |at: usize, word: [u8; 4]| -> Option<u64> {
                let mut sig = good.clone();
                sig[at..at + 4].copy_from_slice(&word);
                leaf_index(&sig)
            };

            // The level word: 1, big-endian.
            for level in [0u32, 2, 7, u32::MAX] {
                assert_eq!(patched(0, level.to_be_bytes()), None, "level word {level}");
            }
            assert_eq!(patched(0, 1u32.to_le_bytes()), None, "the level word written little-endian");
            assert_eq!(patched(0, 1u32.to_be_bytes()), Some(70), "the level word of a two-level key");

            // The top leaf: below 1,024.
            assert_eq!(patched(TOP_LEAF_AT, 0u32.to_be_bytes()), Some(6));
            assert_eq!(patched(TOP_LEAF_AT, 1_023u32.to_be_bytes()), Some(1_023 * 32 + 6), "the top tree's last leaf");
            for top in [1_024u32, 1_025, 1 << 16, 1 << 24, u32::MAX] {
                assert_eq!(patched(TOP_LEAF_AT, top.to_be_bytes()), None, "top leaf {top}");
            }
            assert_eq!(patched(TOP_LEAF_AT, 2u32.to_le_bytes()), None, "the top leaf written little-endian");

            // The bottom leaf: below 32.
            assert_eq!(patched(BOTTOM_LEAF_AT, 0u32.to_be_bytes()), Some(2 * 32));
            assert_eq!(patched(BOTTOM_LEAF_AT, 31u32.to_be_bytes()), Some(2 * 32 + 31), "a bottom tree's last leaf");
            for bottom in [32u32, 33, 256, 1 << 16, 1 << 24, u32::MAX] {
                assert_eq!(patched(BOTTOM_LEAF_AT, bottom.to_be_bytes()), None, "bottom leaf {bottom}");
            }
            assert_eq!(patched(BOTTOM_LEAF_AT, 6u32.to_le_bytes()), None, "the bottom leaf written little-endian");

            assert_eq!(leaf_index(&good), Some(70), "the real signature keeps its number");
        });
    }

    /// The two leaf words stand where the signature's layout puts them. By arithmetic: the top
    /// leaf right behind the level word; the bottom leaf behind the top tree's signature and the
    /// bottom tree's public key; the bottom signature ends the `CONSENSUS_SIG_LEN` bytes; the
    /// leaves of the two trees multiply to the key's capacity. In a signature the vendored
    /// signer makes: each leaf word is followed by the LM-OTS type of its signature (W2), the
    /// LMS type of each tree (H10, H5) stands behind its LM-OTS signature, and the bottom tree's
    /// public key (its LMS type H5, its LM-OTS type W2) starts 56 bytes in front of the bottom
    /// leaf word.
    /// Caught mutant: either offset moved by a word; a tree height or a leaf count changed; a
    /// change of the vendored layout that moves a leaf word.
    #[test]
    fn the_leaf_words_stand_where_the_signature_layout_puts_them() {
        on_big_stack(|| {
            assert_eq!((TOP_LEAF_AT, BOTTOM_LEAF_AT), (4, 4680));
            assert_eq!((TOP_TREE_LEAVES, BOTTOM_TREE_LEAVES), (1_024, 32));
            assert_eq!(TOP_TREE_LEAVES * BOTTOM_TREE_LEAVES, CONSENSUS_CAPACITY);
            let lmots = 4 + 32 + 32 * 133; // the type, the randomizer, 133 chains
            let top_signature = 4 + lmots + 4 + 32 * CONSENSUS_TOP_TREE_HEIGHT as usize;
            let bottom_public_key = 4 + 4 + 16 + 32;
            let bottom_signature = 4 + lmots + 4 + 32 * CONSENSUS_BOTTOM_TREE_HEIGHT as usize;
            assert_eq!(BOTTOM_LEAF_AT, TOP_LEAF_AT + top_signature + bottom_public_key);
            assert_eq!(CONSENSUS_SIG_LEN, BOTTOM_LEAF_AT + bottom_signature);

            let (pristine, pk) = generate_consensus(&[34u8; 32]);
            // Position 1,000: top leaf 31, bottom leaf 8, two different words.
            let mut s = placed(&pristine, 1_000);
            let sig = sign_from(&mut s, 1_000, &pk);
            assert_eq!(sig.len(), CONSENSUS_SIG_LEN);
            let word = |at: usize| u32::from_be_bytes(sig[at..at + 4].try_into().unwrap());
            assert_eq!(word(0), 1, "the level word");
            assert_eq!(word(TOP_LEAF_AT), 31, "the top leaf");
            assert_eq!(word(TOP_LEAF_AT + 4), 2, "the LM-OTS type of the top tree's signature (W2)");
            assert_eq!(word(TOP_LEAF_AT + 4 + lmots), 6, "the top tree's LMS type (H10)");
            assert_eq!(word(BOTTOM_LEAF_AT - bottom_public_key), 5, "the bottom public key's LMS type (H5)");
            assert_eq!(word(BOTTOM_LEAF_AT - bottom_public_key + 4), 2, "the bottom public key's LM-OTS type (W2)");
            assert_eq!(word(BOTTOM_LEAF_AT), 8, "the bottom leaf");
            assert_eq!(word(BOTTOM_LEAF_AT + 4), 2, "the LM-OTS type of the bottom signature (W2)");
            assert_eq!(word(BOTTOM_LEAF_AT + 4 + lmots), 5, "the bottom tree's LMS type (H5)");
            assert_eq!(leaf_index(&sig), Some(1_000));
        });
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

    /// The bytes a state file of `pristine`'s key holds at `position`: what the signature from
    /// the leaf before it writes.
    fn record_at(pristine: &HashSigner, position: u64) -> Vec<u8> {
        encode_blob(position, &state_at(&pristine.state, position))
    }

    /// The position in the header of the state file at `path`.
    fn header_of(path: &std::path::Path) -> u64 {
        let record = std::fs::read(path).unwrap();
        u64::from_le_bytes(record[..8].try_into().unwrap())
    }

    /// Make a pipe at `path` with the system's `mkfifo`; `false` where that cannot be done.
    #[cfg(unix)]
    fn make_pipe(path: &std::path::Path) -> bool {
        std::process::Command::new("mkfifo").arg(path).status().map(|status| status.success()).unwrap_or(false)
    }

    /// A signer the classed attach left alone: not attached to any path, at its own position,
    /// with nothing retired.
    fn assert_left_unattached(s: &mut HashSigner, case: &str) {
        assert!(s.persist.is_none(), "{case}: the signer is not attached");
        assert_eq!(s.used(), 0, "{case}: the signer stands where it stood");
        assert!(s.take_damage_report().is_none(), "{case}: nothing was retired");
    }

    /// An entry at the state path whose bytes cannot be read is answered as not readable by the
    /// classed attach, whatever it is: a regular file of mode 000 that holds this key's record
    /// at leaf 1, a link that leads nowhere, a directory, a pipe. Nothing is written: the entry
    /// is what it was, no copy and no temp file stand beside it, and the signer is not
    /// attached. Once the bytes can be read, the same signer attaches to them at leaf 1 and
    /// signs from there. The pipe is answered without being opened, so the call returns.
    /// The mode-000 case is skipped with a printed note where such a file can be read anyway
    /// (running as root), the pipe where the system has no `mkfifo`.
    /// Caught mutant: class a failed open as damaged and the mode-000 file is replaced by the
    /// used-up record; class a link that cannot be followed as absent and the outcome is
    /// `Absent`; drop the regular-file look and the pipe blocks the open.
    #[cfg(unix)]
    #[test]
    fn a_state_entry_that_cannot_be_read_is_left_as_it_is_and_the_signer_stays_unattached() {
        on_big_stack(|| {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let base = std::env::temp_dir().join(format!("hk_classed_unreadable_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let (pristine, pk) = generate(&[41u8; 32]);
            let record = record_at(&pristine, 1);

            // A regular file this process cannot read.
            let dir = base.join("mode000");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            std::fs::write(&path, &record).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&path).is_ok() {
                println!(
                    "a_state_entry_that_cannot_be_read_is_left_as_it_is_and_the_signer_stays_unattached: the mode-000 \
                     case is SKIPPED, this process can read a mode-000 file (running as root)"
                );
            } else {
                let mut s = twin(&pristine);
                match s.attach_state(path.clone(), 0) {
                    AttachOutcome::NotReadable(why) => assert!(why.contains("it cannot be opened"), "{why}"),
                    other => panic!("a mode-000 file: {other:?}"),
                }
                assert_left_unattached(&mut s, "mode 000");
                assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o000);
                // Readable again: the bytes are the ones that could not be read, and the same
                // signer attaches to them at leaf 1.
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                assert_eq!(std::fs::read(&path).unwrap(), record, "the file was never written");
                assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1 });
                let sig = s.sign(b"h=1 vote").expect("the resumed signer signs");
                assert!(verify(b"h=1 vote", &sig, &pk));
                assert_eq!(header_of(&path), 2, "the signature used leaf 1");
            }

            // A link that leads nowhere.
            let dir = base.join("dangling");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let target = dir.join("elsewhere").join("consensus_state.bin");
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let mut s = twin(&pristine);
            match s.attach_state(path.clone(), 0) {
                AttachOutcome::NotReadable(why) => assert!(why.contains("a link that cannot be followed"), "{why}"),
                other => panic!("a link that leads nowhere: {other:?}"),
            }
            assert_left_unattached(&mut s, "dangling link");
            assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "the link is left in place");
            assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "nothing is made at or behind the link");
            // The file the link leads to is there again: the same signer attaches at leaf 1.
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, &record).unwrap();
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1 });
            assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());

            // A directory.
            let dir = base.join("directory");
            let path = dir.join("consensus_state.bin");
            std::fs::create_dir_all(&path).unwrap();
            let mut s = twin(&pristine);
            match s.attach_state(path.clone(), 0) {
                AttachOutcome::NotReadable(why) => assert!(why.contains("it is not a regular file"), "{why}"),
                other => panic!("a directory: {other:?}"),
            }
            assert_left_unattached(&mut s, "directory");
            assert!(path.is_dir(), "the directory is left in place");
            assert!(names_in(&path).is_empty());
            assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");

            // A pipe: never opened, so the attach returns.
            let dir = base.join("pipe");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            if make_pipe(&path) {
                let mut s = twin(&pristine);
                match s.attach_state(path.clone(), 0) {
                    AttachOutcome::NotReadable(why) => assert!(why.contains("it is not a regular file"), "{why}"),
                    other => panic!("a pipe: {other:?}"),
                }
                assert_left_unattached(&mut s, "pipe");
                assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_fifo(), "the pipe is left in place");
                assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");
            } else {
                println!(
                    "a_state_entry_that_cannot_be_read_is_left_as_it_is_and_the_signer_stays_unattached: the pipe case \
                     is SKIPPED, no pipe could be made with mkfifo here"
                );
            }
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// The reader answers bytes only for a file it read whole and unchanged. A read that gives
    /// fewer bytes than the open file reported, a read that answers an error, a file that grows
    /// while it is read and a file that is replaced under its name while it is read are each
    /// not readable; the attach then leaves the signer unattached and writes nothing, and the
    /// bytes on disk stay (so nothing of a half-read file is ever judged as damaged).
    /// Caught mutant: judge whatever the read gave and the short read is retired as damaged
    /// (the file becomes the used-up record and a copy appears); drop the second look at the
    /// open file and the grown file is answered as bytes; drop the look at the name and the
    /// replaced file is answered as bytes.
    #[test]
    fn a_read_that_is_short_or_changes_under_the_reader_is_not_readable_and_the_bytes_stay() {
        on_big_stack(|| {
            use std::io::{Read, Write};
            let dir = std::env::temp_dir().join(format!("hk_classed_short_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, _) = generate(&[42u8; 32]);
            let record = record_at(&pristine, 1);
            std::fs::write(&path, &record).unwrap();
            let why_not = |entry: &StateEntry, case: &str| -> String {
                match entry {
                    StateEntry::NotReadable(why) => why.clone(),
                    other => panic!("{case}: {other:?}"),
                }
            };

            // Read whole: the bytes, and the path they were read at.
            assert_eq!(read_state_entry(&path), StateEntry::Bytes { real: path.clone(), bytes: record.clone() });

            // Three bytes fewer than the open file reported.
            let short = read_state_entry_with(&path, |file, bytes| {
                file.read_to_end(bytes)?;
                let keep = bytes.len() - 3;
                bytes.truncate(keep);
                Ok(())
            });
            assert!(why_not(&short, "a short read").contains("the read gave"), "{short:?}");
            let mut s = twin(&pristine);
            assert!(matches!(s.attach_entry(short, 0), AttachOutcome::NotReadable(_)));
            assert_left_unattached(&mut s, "short read");
            assert_eq!(std::fs::read(&path).unwrap(), record, "the bytes on disk stay");
            assert_eq!(names_in(&dir), vec!["consensus_state.bin"], "no copy and no temp file");

            // The read answers an error.
            let failed = read_state_entry_with(&path, |_, _| {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "the device answered an error"))
            });
            assert!(why_not(&failed, "a failed read").contains("it cannot be read"), "{failed:?}");
            assert_eq!(std::fs::read(&path).unwrap(), record);

            // The file grows while it is read.
            let grown_path = path.clone();
            let grown = read_state_entry_with(&path, move |file, bytes| {
                file.read_to_end(bytes)?;
                std::fs::OpenOptions::new().append(true).open(&grown_path)?.write_all(b"x")
            });
            assert!(why_not(&grown, "a grown file").contains("changed while it was read"), "{grown:?}");
            std::fs::write(&path, &record).unwrap();

            // Another file is renamed over the name while the first is read.
            #[cfg(unix)]
            {
                let replaced_path = path.clone();
                let replacement = record.clone();
                let replaced = read_state_entry_with(&path, move |file, bytes| {
                    file.read_to_end(bytes)?;
                    write_atomic_private(&replaced_path, &replacement)
                });
                assert!(why_not(&replaced, "a replaced file").contains("another file took its name"), "{replaced:?}");
                assert_eq!(std::fs::read(&path).unwrap(), record);
            }

            // Left alone, the same file is bytes again, and this key's signer resumes from it.
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1 });
            assert!(damaged_copies(&path).is_empty());
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A link at the state path that leads to this key's state file: the signer resumes from
    /// the file the link leads to and is attached to THAT file. After a signature the link
    /// still stands and leads where it led, the real file holds the new position and is its
    /// owner's alone, and no second copy and no temp file stand beside the link or beside the
    /// file.
    /// Caught mutant: attach the signer to the path it was given and the first signature
    /// replaces the link with a regular file while the real file stays at leaf 1.
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_good_state_file_is_resumed_and_the_real_file_is_the_one_written() {
        on_big_stack(|| {
            use std::os::unix::fs::PermissionsExt;
            let base = std::env::temp_dir().join(format!("hk_classed_link_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let (home, disk) = (base.join("home"), base.join("disk"));
            std::fs::create_dir_all(&home).unwrap();
            std::fs::create_dir_all(&disk).unwrap();
            let (pristine, pk) = generate(&[43u8; 32]);
            let real = disk.join("consensus_state.bin");
            std::fs::write(&real, record_at(&pristine, 1)).unwrap();
            let link = home.join("consensus_state.bin");
            std::os::unix::fs::symlink(&real, &link).unwrap();

            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(link.clone(), 0), AttachOutcome::Resumed { position: 1 });
            assert_eq!(s.persist, Some(std::fs::canonicalize(&real).unwrap()), "attached to the file the link leads to");
            let sig = s.sign(b"h=1 vote").expect("the resumed signer signs");
            assert!(verify(b"h=1 vote", &sig, &pk));

            assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link still stands");
            assert_eq!(std::fs::read_link(&link).unwrap(), real, "and leads where it led");
            assert!(std::fs::symlink_metadata(&real).unwrap().file_type().is_file());
            assert_eq!(header_of(&real), 2, "the real file holds the new position");
            assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(names_in(&home), vec!["consensus_state.bin"], "nothing beside the link");
            assert_eq!(names_in(&disk), vec!["consensus_state.bin"], "nothing beside the file");

            // A later attach through the link finds the position the signature left.
            let mut again = twin(&pristine);
            assert_eq!(again.attach_state(link.clone(), 0), AttachOutcome::Resumed { position: 2 });
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// An empty state file is bytes, and so damaged: the classed attach retires the tree as the
    /// attach before it does. The signer is used up and signs nothing, the path holds the
    /// record of a used-up tree in a file that is its owner's alone, the (empty) bytes are kept
    /// in one copy, one report is handed out, and a second attach reads an honest used-up
    /// record and writes nothing.
    /// Caught mutant: class an empty file as absent and the outcome is `Absent` with the empty
    /// file left in place.
    #[test]
    fn an_empty_state_file_is_damaged_and_retired() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_classed_empty_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            std::fs::write(&path, b"").unwrap();
            let (pristine, _) = generate(&[44u8; 32]);
            let used_up = encode_blob(pristine.capacity, &exhausted_state(pristine.state.len()));

            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Damaged);
            assert_eq!((s.used(), s.remaining()), (s.capacity, 0), "retired as used up");
            assert!(s.sign(b"h=1 vote").is_none(), "a retired tree signs nothing");
            assert_eq!(s.sign_or_cause(b"h=1 vote"), Err(SignRefusal::UsedUp));
            assert_eq!(std::fs::read(&path).unwrap(), used_up, "the path holds the used-up record");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            }
            let copies = damaged_copies(&path);
            assert_eq!(copies.len(), 1, "exactly one copy");
            assert!(std::fs::read(&copies[0]).unwrap().is_empty(), "the copy holds the empty file's bytes");
            let report = s.take_damage_report().expect("a report");
            for needle in ["0 bytes; the header alone is 8", "retired as used up", "the file now records the tree as used up"] {
                assert!(report.contains(needle), "`{needle}` missing from: {report}");
            }

            let mut again = twin(&pristine);
            assert_eq!(again.attach_state(path.clone(), 0), AttachOutcome::UsedUp);
            assert!(again.take_damage_report().is_none(), "the rewritten file is an honest used-up record");
            assert_eq!(damaged_copies(&path).len(), 1, "no second copy");
            assert_eq!(std::fs::read(&path).unwrap(), used_up, "nothing rewritten again");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The classed attach never resumes below its floor, and it writes only the record of a
    /// used-up tree. A file at leaf 1 with a floor of 7 resumes at 7 (the file still says 1
    /// until the next signature, which uses leaf 7 and leaves 8); a file above the floor
    /// resumes at its own position; a floor at the end of the tree attaches used up and the
    /// file holds the record of a used-up tree, with nothing reported and no copy kept; the
    /// record of a used-up tree attaches used up with nothing reported, kept or rewritten; a
    /// path that names nothing is answered as absent with nothing created and the signer not
    /// attached; another key's file is retired.
    /// Caught mutant: resume at the file's position whatever the floor and the first case
    /// stands at 1; create the file for an absent path and a name appears in the directory;
    /// retire an absent path and the outcome is `Damaged`.
    #[test]
    fn the_classed_attach_never_resumes_below_its_floor_and_writes_only_what_ends_a_tree() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_classed_floor_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, pk) = generate(&[45u8; 32]);
            let capacity = pristine.capacity;

            // The floor above the file.
            let at_one = record_at(&pristine, 1);
            std::fs::write(&path, &at_one).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 7), AttachOutcome::Resumed { position: 7 });
            assert_eq!(s.used(), 7);
            assert_eq!(std::fs::read(&path).unwrap(), at_one, "the attach itself writes nothing");
            let sig = s.sign(b"h=7 vote").expect("sign from the floor");
            assert!(verify(b"h=7 vote", &sig, &pk));
            assert_eq!(sig, placed(&pristine, 7).sign(b"h=7 vote").unwrap(), "the signature used leaf 7");
            assert_eq!(header_of(&path), 8);

            // The file above the floor.
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 3), AttachOutcome::Resumed { position: 8 });

            // A floor at the end of the tree: used up, and the file says so from then on.
            let honest = encode_blob(capacity, &exhausted_state(pristine.state.len()));
            assert_eq!(header_of(&path), 8);
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), capacity), AttachOutcome::UsedUp);
            assert_eq!(s.remaining(), 0);
            assert_eq!(s.sign_or_cause(b"past the end"), Err(SignRefusal::UsedUp));
            assert!(s.take_damage_report().is_none());
            assert_eq!(std::fs::read(&path).unwrap(), honest, "the floor at the end is in the file");
            assert!(damaged_copies(&path).is_empty());

            // The record of a used-up tree.
            std::fs::write(&path, &honest).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::UsedUp);
            assert!(s.take_damage_report().is_none(), "the honest record is not damage");
            assert_eq!(std::fs::read(&path).unwrap(), honest);
            assert!(damaged_copies(&path).is_empty());

            // Nothing at the path: absent, nothing created, the signer not attached.
            let empty = dir.join("empty-home");
            std::fs::create_dir_all(&empty).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(empty.join("consensus_state.bin"), 5), AttachOutcome::Absent);
            assert_left_unattached(&mut s, "absent");
            assert!(names_in(&empty).is_empty(), "nothing is created for an absent path");
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(dir.join("no-such-home").join("consensus_state.bin"), 0), AttachOutcome::Absent);
            assert!(!dir.join("no-such-home").exists());

            // Another key's file, whole and well-formed: retired.
            let (other, _) = generate(&[46u8; 32]);
            let foreign = record_at(&other, 2);
            std::fs::write(&path, &foreign).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Damaged);
            assert_eq!(s.remaining(), 0);
            assert!(s.take_damage_report().expect("a report").contains("parameter and seed bytes are not this key's"));
            let copies = damaged_copies(&path);
            assert_eq!(copies.len(), 1);
            assert_eq!(std::fs::read(&copies[0]).unwrap(), foreign);
            assert_eq!(std::fs::read(&path).unwrap(), honest, "the path holds the used-up record");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A state write that fails gives its cause and keeps the leaf: with the state file's
    /// directory gone, `sign_or_cause` names the file that could not be written, `sign` answers
    /// `None`, and the position does not move; with the directory back the same leaf signs.
    /// And every state write of the signer leaves a file that is its owner's alone, with no
    /// temp file beside it.
    /// Caught mutant: answer a failed write as a used-up tree and the cause is `UsedUp`; move
    /// the position before the write and the later signature uses leaf 2.
    #[test]
    fn a_failed_state_write_is_named_as_such_and_the_same_leaf_signs_later() {
        on_big_stack(|| {
            let base = std::env::temp_dir().join(format!("hk_classed_unwritten_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let home = base.join("home");
            std::fs::create_dir_all(&home).unwrap();
            let path = home.join("consensus_state.bin");
            let (pristine, pk) = generate(&[47u8; 32]);

            // The first signature creates the file: its owner's alone, nothing beside it.
            let mut first = twin(&pristine);
            first.attach_persistence(path.clone()).unwrap();
            first.sign(b"h=0 vote").expect("sign");
            drop(first);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            }
            assert_eq!(names_in(&home), vec!["consensus_state.bin"]);

            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1 });
            std::fs::remove_dir_all(&home).unwrap();
            match s.sign_or_cause(b"h=1 vote") {
                Err(SignRefusal::StateNotWritten { path: unwritten, error }) => {
                    assert_eq!(unwritten, path, "the cause names the state file");
                    assert!(!error.is_empty());
                }
                other => panic!("a state write into a missing directory: {other:?}"),
            }
            assert!(s.sign(b"h=1 vote").is_none(), "and `sign` releases nothing");
            assert_eq!((s.used(), s.remaining()), (1, pristine.capacity - 1), "the position has not moved");

            std::fs::create_dir_all(&home).unwrap();
            let sig = s.sign_or_cause(b"h=1 vote").expect("the write works again");
            assert!(verify(b"h=1 vote", &sig, &pk));
            assert_eq!(sig, placed(&pristine, 1).sign(b"h=1 vote").unwrap(), "the same leaf, leaf 1");
            assert_eq!(header_of(&path), 2);
            assert_eq!(names_in(&home), vec!["consensus_state.bin"]);
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    // ── The floor that binds at once ─────────────────────────────────────────────────────

    /// A floor raised above the position binds the next signature. The raise itself only sets
    /// the floor in memory: the state file and the written position are what they were, and
    /// the leaves that remain are counted from the floor at once. The next signature uses the
    /// leaf at the floor: on a consensus key at leaf 100 with a floor of 500 its leaf number
    /// is 500, the record behind it says 501, and the signature after it uses leaf 501. And
    /// the position of the floor is in the state file before a signature exists: the settling
    /// step by itself leaves the file byte for byte as the record at 500, with nothing signed.
    /// Caught mutant: sign without settling the floor and the signature's leaf number is 100;
    /// adopt the floor's position without writing it and the file still says 100 when the
    /// position says 500; let the raise move the position and `used` is 500 right after it.
    #[test]
    fn a_floor_above_the_position_is_in_the_state_file_before_the_next_signature_which_uses_the_leaf_at_the_floor() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_floor_binds_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (pristine, pk) = generate_consensus(&[51u8; 32]);
            let capacity = pristine.capacity;
            let at_100 = record_at(&pristine, 100);
            let at_500 = record_at(&pristine, 500);

            // Through `sign` alone.
            let path = dir.join("consensus_state.bin");
            std::fs::write(&path, &at_100).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 100 });
            assert_eq!((s.floor(), s.position()), (0, 100));
            assert_eq!(s.raise_floor(500), 500);
            assert_eq!((s.floor(), s.used(), s.position()), (500, 100, 500), "a raise moves the floor and nothing else");
            assert_eq!(state_count(s.state_bytes()), Some(100), "the key state is not touched by a raise");
            assert_eq!(s.remaining(), capacity - 500, "the leaves below the floor count as spent at once");
            assert_eq!(std::fs::read(&path).unwrap(), at_100, "a raise writes nothing");
            let sig = s.sign(b"h=9 prevote").expect("the signer signs from the floor");
            assert!(verify(b"h=9 prevote", &sig, &pk));
            assert_eq!(leaf_index(&sig), Some(500), "the signature uses the leaf at the floor");
            assert_eq!((s.used(), header_of(&path)), (501, 501));
            let next = s.sign(b"h=9 precommit").expect("the signer goes on");
            assert!(verify(b"h=9 precommit", &next, &pk));
            assert_eq!(leaf_index(&next), Some(501));
            assert_eq!(header_of(&path), 502);

            // The settling step by itself: the file holds the floor's position, and no
            // signature has been made.
            let path = dir.join("second.bin");
            std::fs::write(&path, &at_100).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 100 });
            s.raise_floor(500);
            s.settle_floor().expect("the position of the floor is written");
            assert_eq!(std::fs::read(&path).unwrap(), at_500, "the state file holds the record at the floor");
            assert_eq!((s.used(), s.position()), (500, 500));
            assert_eq!(state_count(s.state_bytes()), Some(500));
            s.settle_floor().expect("nothing is left to settle");
            assert_eq!(std::fs::read(&path).unwrap(), at_500);
            let sig = s.sign(b"h=9 prevote").expect("sign");
            assert_eq!(leaf_index(&sig), Some(500));
            assert_eq!(header_of(&path), 501);

            // A later process reads the file above every leaf that was skipped or used.
            let mut later = twin(&pristine);
            assert_eq!(later.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 501 });
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// While the position of a raised floor cannot be written, nothing is signed and nothing
    /// moves: with the state file's directory gone, every request is answered with the cause
    /// "state not written" and the file's path, `sign` gives `None`, and the written position,
    /// the key state and the floor are what they were. With the directory back the same
    /// signer signs, with the leaf at the floor and not with the leaf it stood at.
    /// Caught mutant: go on to the signature when the floor's write fails and the first
    /// request is answered with a signature (or with the failure of the second write, after
    /// the position has moved to 9); adopt the position before the write and `used` is 9 while
    /// the directory is gone.
    #[test]
    fn while_the_floor_cannot_be_written_nothing_is_signed_and_the_position_does_not_move() {
        on_big_stack(|| {
            let base = std::env::temp_dir().join(format!("hk_floor_unwritten_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let home = base.join("home");
            std::fs::create_dir_all(&home).unwrap();
            let path = home.join("consensus_state.bin");
            let (pristine, pk) = generate(&[52u8; 32]);
            std::fs::write(&path, record_at(&pristine, 1)).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1 });
            assert_eq!(s.raise_floor(9), 9);

            std::fs::remove_dir_all(&home).unwrap();
            for attempt in 0..3 {
                match s.sign_or_cause(b"h=1 vote") {
                    Err(SignRefusal::StateNotWritten { path: unwritten, error }) => {
                        assert_eq!(unwritten, path, "attempt {attempt}: the cause names the state file");
                        assert!(!error.is_empty());
                    }
                    other => panic!("attempt {attempt}: a floor that cannot be written: {other:?}"),
                }
                assert!(s.sign(b"h=1 vote").is_none(), "attempt {attempt}: `sign` releases nothing");
                assert_eq!((s.used(), s.floor(), s.position()), (1, 9, 9), "attempt {attempt}: nothing has moved");
                assert_eq!(state_count(s.state_bytes()), Some(1), "attempt {attempt}: the key state has not moved");
            }
            assert!(!home.exists(), "nothing was made meanwhile");

            std::fs::create_dir_all(&home).unwrap();
            let sig = s.sign_or_cause(b"h=1 vote").expect("the write works again");
            assert!(verify(b"h=1 vote", &sig, &pk));
            assert_eq!(sig, placed(&pristine, 9).sign(b"h=1 vote").unwrap(), "the leaf at the floor, leaf 9");
            assert_ne!(sig, placed(&pristine, 1).sign(b"h=1 vote").unwrap(), "not the leaf the signer stood at");
            assert_eq!((s.used(), header_of(&path)), (10, 10));
            assert_eq!(names_in(&home), vec!["consensus_state.bin"]);
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// A raise at or below the position changes nothing, and the floor never falls. A signer
    /// at leaf 7 whose floor is raised to 3 and to 7 writes nothing for it and signs with leaf
    /// 7; a floor of 20 is not lowered by a later raise to 12 or to 0, and the next signature
    /// uses leaf 20. A floor raised before an attach is a bound for that attach, and a signer
    /// that is attached to no file moves up to its floor in memory.
    /// Caught mutant: move the position to the floor whatever the position is and the first
    /// signature uses leaf 3; let a lower raise replace the floor and the later signature uses
    /// leaf 12 (or leaf 8).
    #[test]
    fn a_raise_at_or_below_the_position_changes_nothing_and_the_floor_never_falls() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_floor_below_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, pk) = generate(&[53u8; 32]);
            let at_seven = record_at(&pristine, 7);
            std::fs::write(&path, &at_seven).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 7 });

            // Below the position, and at it.
            assert_eq!(s.raise_floor(3), 3);
            assert_eq!((s.used(), s.position(), s.remaining()), (7, 7, pristine.capacity - 7));
            assert_eq!(s.raise_floor(7), 7);
            assert_eq!((s.used(), s.position(), s.remaining()), (7, 7, pristine.capacity - 7));
            s.settle_floor().expect("nothing to settle");
            assert_eq!(std::fs::read(&path).unwrap(), at_seven, "nothing is written for a floor the position has reached");
            let sig = s.sign(b"h=7 vote").expect("sign");
            assert!(verify(b"h=7 vote", &sig, &pk));
            assert_eq!(sig, placed(&pristine, 7).sign(b"h=7 vote").unwrap(), "the leaf at the position, leaf 7");
            assert_eq!((s.used(), header_of(&path)), (8, 8));

            // The floor never falls.
            assert_eq!(s.raise_floor(20), 20);
            assert_eq!(s.raise_floor(12), 20);
            assert_eq!(s.raise_floor(0), 20);
            assert_eq!((s.floor(), s.used(), s.position()), (20, 8, 20));
            let sig = s.sign(b"h=8 vote").expect("sign");
            assert!(verify(b"h=8 vote", &sig, &pk));
            assert_eq!(sig, placed(&pristine, 20).sign(b"h=8 vote").unwrap(), "the leaf at the floor, leaf 20");
            assert_eq!((s.used(), header_of(&path)), (21, 21));

            // A floor raised before an attach bounds that attach.
            let mut s = twin(&pristine);
            s.raise_floor(25);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 25 });
            assert_eq!(header_of(&path), 21, "the attach itself writes nothing");

            // A signer that is attached to no file moves in memory.
            let mut s = twin(&pristine);
            s.raise_floor(4);
            let sig = s.sign(b"a session message").expect("sign");
            assert_eq!(sig, placed(&pristine, 4).sign(b"a session message").unwrap(), "leaf 4");
            assert_eq!(s.used(), 5);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A floor at or above the capacity makes the tree used up. From the raise on no leaf
    /// remains, and the raise writes nothing; the next request is refused as used up, and the
    /// state file then holds the record of a used-up tree, which a later process attaches as
    /// used up with nothing reported. While that record cannot be written the request is
    /// refused all the same, with the write as its cause. A floor at the last leaf leaves
    /// exactly that leaf.
    /// Caught mutant: bound the floor by the capacity minus one and a signature is made with
    /// the last leaf; settle a floor past the end with the key state moved there and the file
    /// is not the record of a used-up tree.
    #[test]
    fn a_floor_at_or_above_the_capacity_makes_the_tree_used_up() {
        on_big_stack(|| {
            let base = std::env::temp_dir().join(format!("hk_floor_end_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let home = base.join("home");
            std::fs::create_dir_all(&home).unwrap();
            let path = home.join("consensus_state.bin");
            let (pristine, _) = generate(&[54u8; 32]);
            let capacity = pristine.capacity;
            let at_five = record_at(&pristine, 5);
            let honest = encode_blob(capacity, &exhausted_state(pristine.state.len()));

            for floor in [capacity, capacity + 1, u64::MAX] {
                std::fs::write(&path, &at_five).unwrap();
                let mut s = twin(&pristine);
                assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 5 });
                assert_eq!(s.raise_floor(floor), floor);
                assert_eq!((s.remaining(), s.position(), s.used()), (0, capacity, 5), "floor {floor}");
                assert_eq!(std::fs::read(&path).unwrap(), at_five, "floor {floor}: a raise writes nothing");
                assert_eq!(s.sign_or_cause(b"past the end"), Err(SignRefusal::UsedUp), "floor {floor}");
                assert_eq!(std::fs::read(&path).unwrap(), honest, "floor {floor}: the record of a used-up tree");
                assert_eq!((s.used(), s.remaining()), (capacity, 0), "floor {floor}");
                assert!(s.sign(b"again").is_none(), "floor {floor}");
                let mut later = twin(&pristine);
                assert_eq!(later.attach_state(path.clone(), 0), AttachOutcome::UsedUp, "floor {floor}");
                assert!(later.take_damage_report().is_none(), "floor {floor}: an honest record");
            }

            // The record of the used-up tree cannot be written: refused all the same.
            std::fs::write(&path, &at_five).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 5 });
            s.raise_floor(capacity);
            std::fs::remove_dir_all(&home).unwrap();
            assert!(matches!(s.sign_or_cause(b"past the end"), Err(SignRefusal::StateNotWritten { .. })));
            assert_eq!((s.used(), s.remaining()), (5, 0), "nothing is signed, and the written position has not moved");
            std::fs::create_dir_all(&home).unwrap();
            assert_eq!(s.sign_or_cause(b"past the end"), Err(SignRefusal::UsedUp));
            assert_eq!(std::fs::read(&path).unwrap(), honest);

            // A floor at the last leaf leaves exactly that leaf.
            std::fs::write(&path, &at_five).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 5 });
            s.raise_floor(capacity - 1);
            assert_eq!(s.remaining(), 1);
            let sig = s.sign(b"the last leaf").expect("one leaf is left");
            assert_eq!(sig, placed(&pristine, capacity - 1).sign(b"the last leaf").unwrap());
            assert_eq!((s.remaining(), header_of(&path)), (0, capacity));
            assert!(s.sign(b"past the end").is_none());
            let _ = std::fs::remove_dir_all(&base);
        });
    }

    /// A start costs no leaf, and a signer's own signature as evidence costs none either:
    /// sixty times in a row a signer attaches to the state file, signs once, and is told the
    /// leaf after its own signature as a floor. Each attach resumes exactly where the file
    /// stands, each signature uses that leaf, the floor of the signer's own leaf moves
    /// nothing, and after sixty starts the file stands sixty leaves further.
    /// Caught mutant: skip leaves at an attach and the second start does not resume at
    /// 1,025; add a margin to a floor and the position after a signer's own evidence is not
    /// the leaf after its signature.
    #[test]
    fn sixty_attaches_each_followed_by_one_signature_cost_sixty_leaves() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_floor_sixty_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, pk) = generate_consensus(&[55u8; 32]);
            std::fs::write(&path, record_at(&pristine, 1_024)).unwrap();
            for start in 0..60u64 {
                let leaf = 1_024 + start;
                let mut s = twin(&pristine);
                assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: leaf }, "start {start}");
                let sig = s.sign(b"one vote of this start").expect("sign");
                assert_eq!(leaf_index(&sig), Some(leaf), "start {start}");
                if start == 59 {
                    assert!(verify(b"one vote of this start", &sig, &pk));
                }
                // The signature comes back as evidence of its own leaf.
                assert_eq!(s.raise_floor(leaf + 1), leaf + 1);
                assert_eq!((s.used(), s.position(), header_of(&path)), (leaf + 1, leaf + 1, leaf + 1), "start {start}");
                s.settle_floor().expect("nothing to settle");
                assert_eq!(header_of(&path), leaf + 1, "start {start}: nothing is written for it");
            }
            assert_eq!(header_of(&path), 1_084);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// A floor at the end of the tree that arrives at an attach is in the state file before
    /// the attach answers. Over this key's file at leaf 5, a floor at the capacity, past it,
    /// or the signer's own floor at the capacity gives a used-up tree AND the record of a
    /// used-up tree in the file, with no copy, no report and no temp file; an attach with no
    /// floor afterwards finds the tree used up. While that record cannot be written the tree
    /// is not attached: the answer names the write, the file still holds leaf 5, the signer
    /// is as it was, and the same call goes through once the file can be written. A file
    /// that is another key's is not rewritten by the floor; an attach without the floor
    /// retires it.
    /// Caught mutant: attach without the write (the file still holds leaf 5 and the later
    /// attach resumes there); attach although the write failed (the outcome is `UsedUp`
    /// over a file at leaf 5); write over a file that is not this key's.
    #[test]
    fn a_floor_at_the_end_of_the_tree_is_written_at_the_attach_and_a_failed_write_attaches_nothing() {
        on_big_stack(|| {
            let home = std::env::temp_dir().join(format!("hk_floor_attach_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&home);
            std::fs::create_dir_all(&home).unwrap();
            let path = home.join("consensus_state.bin");
            let (pristine, _) = generate(&[56u8; 32]);
            let capacity = pristine.capacity;
            let at_five = record_at(&pristine, 5);
            let honest = encode_blob(capacity, &exhausted_state(pristine.state.len()));

            for floor in [capacity, capacity + 1, u64::MAX] {
                std::fs::write(&path, &at_five).unwrap();
                let mut s = twin(&pristine);
                assert_eq!(s.attach_state(path.clone(), floor), AttachOutcome::UsedUp, "floor {floor}");
                assert_eq!(std::fs::read(&path).unwrap(), honest, "floor {floor}: the record of a used-up tree");
                assert_eq!(names_in(&home), vec!["consensus_state.bin"], "floor {floor}: no copy, no temp file");
                assert!(s.take_damage_report().is_none(), "floor {floor}: nothing was retired");
                assert_eq!((s.used(), s.remaining()), (capacity, 0), "floor {floor}");
                assert!(s.sign(b"past the end").is_none(), "floor {floor}");
                let mut later = twin(&pristine);
                assert_eq!(later.attach_state(path.clone(), 0), AttachOutcome::UsedUp, "floor {floor}: with no floor");
                assert!(later.sign(b"after a restart").is_none(), "floor {floor}");
            }

            // The signer's own floor counts as the attach's.
            std::fs::write(&path, &at_five).unwrap();
            let mut s = twin(&pristine);
            s.raise_floor(capacity);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::UsedUp);
            assert_eq!(std::fs::read(&path).unwrap(), honest);

            // A floor below the end writes nothing at the attach.
            std::fs::write(&path, &at_five).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), capacity - 1), AttachOutcome::Resumed { position: capacity - 1 });
            assert_eq!(std::fs::read(&path).unwrap(), at_five);

            // The record cannot be written (a folder stands at the temp name): not attached.
            let tmp = path.with_extension("tmp");
            std::fs::create_dir_all(tmp.join("kept")).unwrap();
            let mut s = twin(&pristine);
            match s.attach_state(path.clone(), capacity) {
                AttachOutcome::NotReadable(why) => {
                    assert!(why.contains("could not be written"), "{why}");
                    assert!(why.contains(&tmp.display().to_string()), "{why}");
                }
                other => panic!("a floor at the end whose record cannot be written: {other:?}"),
            }
            assert_left_unattached(&mut s, "a floor at the end that cannot be written");
            assert_eq!(s.remaining(), capacity, "the signer is as it was");
            assert_eq!(std::fs::read(&path).unwrap(), at_five, "the file is as it was");
            // The same call once the file can be written.
            std::fs::remove_dir_all(&tmp).unwrap();
            assert_eq!(s.attach_state(path.clone(), capacity), AttachOutcome::UsedUp);
            assert_eq!(std::fs::read(&path).unwrap(), honest);
            assert_eq!(names_in(&home), vec!["consensus_state.bin"]);

            // Another key's file is not rewritten by the floor; without the floor it is retired.
            let (other, _) = generate(&[57u8; 32]);
            let foreign = record_at(&other, 2);
            std::fs::write(&path, &foreign).unwrap();
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), capacity), AttachOutcome::UsedUp);
            assert_eq!(std::fs::read(&path).unwrap(), foreign, "bytes that are not this key's stay for the retire");
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Damaged);
            assert_eq!(std::fs::read(&path).unwrap(), honest);
            assert_eq!(damaged_copies(&path).len(), 1);
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    /// A file that another file is renamed over while it is read is read once more: the
    /// reader answers the bytes of the file that took the name, as a reader that meets one
    /// write of a healthy file must. A name that is taken again during the second read is
    /// not readable, and there is no third read. Every other reason is answered after one
    /// read.
    /// Caught mutant: no second read (the first case is not readable); read until the name
    /// holds (the second case reads a third time).
    #[cfg(unix)]
    #[test]
    fn a_file_that_is_renamed_over_while_it_is_read_is_read_once_more() {
        on_big_stack(|| {
            use std::io::Read;
            let dir = std::env::temp_dir().join(format!("hk_read_twice_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, _) = generate(&[58u8; 32]);
            let at_one = record_at(&pristine, 1);
            let at_two = record_at(&pristine, 2);
            std::fs::write(&path, &at_one).unwrap();

            // One write of the file meets the first read.
            let mut reads = 0u32;
            let entry = read_state_entry_twice(&path, |file, bytes| {
                reads += 1;
                file.read_to_end(bytes)?;
                if reads == 1 {
                    write_atomic_private(&path, &at_two)?;
                }
                Ok(())
            });
            assert_eq!(reads, 2, "read once more");
            assert_eq!(entry, StateEntry::Bytes { real: path.clone(), bytes: at_two.clone() });

            // A write meets each of the two reads.
            let mut reads = 0u32;
            let entry = read_state_entry_twice(&path, |file, bytes| {
                reads += 1;
                file.read_to_end(bytes)?;
                write_atomic_private(&path, &at_one)
            });
            assert_eq!(reads, 2, "no third read");
            assert_eq!(entry, StateEntry::NotReadable(NAME_TAKEN_WHILE_READ.to_string()));

            // Any other reason is answered after one read.
            let mut reads = 0u32;
            let entry = read_state_entry_twice(&path, |_, _| {
                reads += 1;
                Err(std::io::Error::new(std::io::ErrorKind::Other, "the device answered an error"))
            });
            assert_eq!(reads, 1);
            assert!(matches!(entry, StateEntry::NotReadable(why) if why.contains("it cannot be read")));

            // The reader that ships reads the file as it stands.
            assert_eq!(read_state_entry(&path), StateEntry::Bytes { real: path.clone(), bytes: at_one.clone() });
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// At most three copies of damaged bytes are kept beside one state file. A state file
    /// that is damaged five times in a row is retired five times; the first three retires
    /// each keep a copy, the fourth and the fifth keep none and say so, the three copies
    /// that stand are untouched, and the file holds the record of a used-up tree every time.
    /// Copies beside another file do not count.
    /// Caught mutant: no bound (five copies); a bound of two or four; count every copy in
    /// the directory (the other file's copies stop this file's).
    #[test]
    fn at_most_three_copies_of_damaged_bytes_are_kept_beside_one_state_file() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_damaged_bound_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state.bin");
            let (pristine, _) = generate(&[59u8; 32]);
            let used_up = encode_blob(pristine.capacity, &exhausted_state(pristine.state.len()));
            // Copies beside another file of the home.
            for n in 0..4u32 {
                std::fs::write(dir.join(format!("consensus_state_e1.bin.damaged-{n}")), b"another file's").unwrap();
            }

            for round in 0..5u8 {
                let damaged = vec![round; 3];
                std::fs::write(&path, &damaged).unwrap();
                let mut s = twin(&pristine);
                assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Damaged, "round {round}");
                assert_eq!(std::fs::read(&path).unwrap(), used_up, "round {round}: retired in the file");
                let report = s.take_damage_report().expect("a report");
                let copies = damaged_copies(&path);
                if round < 3 {
                    assert_eq!(copies.len(), usize::from(round) + 1, "round {round}: one more copy");
                    assert!(report.contains("the damaged bytes are kept in"), "round {round}: {report}");
                } else {
                    assert_eq!(copies.len(), 3, "round {round}: no further copy");
                    assert!(report.contains("3 copies of damaged bytes already stand beside the file"), "round {round}: {report}");
                }
            }
            let mut kept: Vec<Vec<u8>> = damaged_copies(&path).iter().map(|copy| std::fs::read(copy).unwrap()).collect();
            kept.sort();
            assert_eq!(kept, vec![vec![0u8; 3], vec![1u8; 3], vec![2u8; 3]], "the first three, as they were");
            assert_eq!(MAX_DAMAGED_COPIES, 3);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    // ── The reserve of a tree and its file ───────────────────────────────────────────────

    /// Bytes of the shape of a consensus public key, told apart by `tag`.
    fn reserve_key(tag: u8) -> Vec<u8> {
        let mut key = CONSENSUS_PK_PREFIX.to_vec();
        key.resize(CONSENSUS_PK_LEN, tag);
        key
    }

    /// `body` with the check value of a reserve file behind it.
    fn sealed(body: &[u8]) -> Vec<u8> {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&reserve_check(body));
        bytes
    }

    /// The bytes of a reserve file with `patch` applied to everything in front of its check
    /// value, and the check value made again over the result: bytes whose check value holds.
    fn resealed(bytes: &[u8], patch: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut body = bytes[..bytes.len() - RESERVE_CHECK_LEN].to_vec();
        patch(&mut body);
        sealed(&body)
    }

    /// Write `value` as eight little-endian bytes at `at`.
    fn put_u64(body: &mut [u8], at: usize, value: u64) {
        body[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// A live record of epoch 5 and key 1 with its counts in use: the cursor at 900, 700
    /// leaves charged to the budget (50 of them repeats), 100 marked leaves, two digests.
    fn busy_live_record() -> ReserveRecord {
        ReserveRecord {
            epoch: 5,
            key_id: reserve_key_id(&reserve_key(1)),
            status: ReserveStatus::Live,
            released: false,
            cursor: 900,
            budget_used: 700,
            marked_spent: 100,
            repeat_spent: 50,
            lock_repeats: 0,
            digests: vec![[0x11; 32], [0x22; 32]],
            certificate: Vec::new(),
        }
    }

    /// A pending record of epoch 5 and key 1 with one digest and its certificate's bytes.
    fn pending_record() -> ReserveRecord {
        ReserveRecord::born_pending(5, &reserve_key(1), [0x11; 32], b"the certificate's bytes").expect("a pending record")
    }

    /// `record` goes through the bytes of its file and comes back equal.
    fn assert_reads_back(record: &ReserveRecord) {
        assert_eq!(ReserveRecord::decode(&record.encode()), Ok(record.clone()));
    }

    /// The numbers of the reserve: 1,024 leaves, which are 32 whole bottom trees of 32 leaves;
    /// a budget of 768 and a kept part of 256 that together are the whole reserve; 64 lock
    /// repeats; a release of 64; four digests; and the main state file of a tree with a
    /// reserve is born at leaf 1,024, the first leaf behind the reserve.
    /// Caught mutant: a reserve of 1,000 leaves (not whole bottom trees), a budget of 769, a
    /// main birth position of 1,023.
    #[test]
    fn the_reserve_is_whole_bottom_trees_and_its_parts_add_up() {
        assert_eq!(RESERVE_LEAVES, 1_024);
        assert_eq!(BOTTOM_TREE_LEAVES, 32);
        assert_eq!(RESERVE_LEAVES % 32, 0, "a multiple of 32");
        assert_eq!(RESERVE_LEAVES % BOTTOM_TREE_LEAVES, 0, "whole bottom trees");
        assert_eq!(RESERVE_LEAVES / BOTTOM_TREE_LEAVES, 32, "the first 32 bottom trees");
        assert!(RESERVE_LEAVES < CONSENSUS_CAPACITY);
        assert_eq!(RESERVE_BUDGET, 768);
        assert_eq!(RESERVE_KEPT, 256);
        assert_eq!(RESERVE_BUDGET + RESERVE_KEPT, RESERVE_LEAVES);
        assert_eq!(RESERVE_LOCK_REPEATS, 64);
        assert_eq!(RESERVE_RELEASE, 64);
        assert_eq!(RESERVE_MAX_DIGESTS, 4);
        assert_eq!(MAIN_BIRTH_POSITION, 1_024);
        assert_eq!(MAIN_BIRTH_POSITION, RESERVE_LEAVES);

        let fresh = ReserveRecord::born_live(0, &reserve_key(1));
        assert_eq!((fresh.cursor(), fresh.left()), (0, 1_024));
        assert_eq!((fresh.budget_limit(), fresh.budget_left()), (768, 768));
    }

    /// A main position below leaf 1,024 is refused while a live reserve file of the tree
    /// exists, and only then: from 1,024 on every position is allowed, and without a live
    /// reserve file every position is allowed.
    /// Caught mutant: a bound of 1,023 or 1,025; the answer without the reserve's part.
    #[test]
    fn a_main_position_below_the_reserve_is_refused_only_while_a_live_reserve_exists() {
        for position in [0u64, 1, 31, 32, 1_023] {
            assert!(!main_position_allowed(position, true), "position {position} beside a live reserve");
            assert!(main_position_allowed(position, false), "position {position} with no live reserve");
        }
        for position in [1_024u64, 1_025, CONSENSUS_CAPACITY - 1, CONSENSUS_CAPACITY, u64::MAX] {
            assert!(main_position_allowed(position, true), "position {position} beside a live reserve");
            assert!(main_position_allowed(position, false), "position {position} with no live reserve");
        }
        assert!(main_position_allowed(MAIN_BIRTH_POSITION, true), "the birth position is behind the reserve");
    }

    /// The bytes of a reserve file, field by field, for a pending record with three digests
    /// and a certificate and for a live record with every count in use and the release made:
    /// the encoder writes exactly the hand-made bytes, the decoder reads them back to the
    /// record, and every getter answers its field. The key id is the SHAKE-256 of the public
    /// key under its own tag, and the check value the SHAKE-256 of everything in front of it
    /// under another.
    /// Caught mutant: two fields written in the other order, a big-endian number, a check
    /// value that leaves the certificate out, one tag for the key id and the check value.
    #[test]
    fn a_reserve_record_is_written_field_by_field_and_reads_back_equal() {
        let pending = ReserveRecord {
            epoch: 0x0102_0304_0506_0708,
            key_id: [0xa5; 32],
            status: ReserveStatus::Pending,
            released: false,
            cursor: 0,
            budget_used: 0,
            marked_spent: 0,
            repeat_spent: 0,
            lock_repeats: 0,
            digests: vec![[0x11; 32], [0x22; 32], [0x33; 32]],
            certificate: b"cert".to_vec(),
        };
        let mut want = Vec::new();
        want.extend_from_slice(b"HKRESERV");
        want.extend_from_slice(&1u32.to_le_bytes());
        want.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        want.extend_from_slice(&[0xa5; 32]);
        want.extend_from_slice(&[1, 0, 3, 0]);
        want.extend_from_slice(&[0u8; 5 * 8]);
        want.extend_from_slice(&[0x11; 32]);
        want.extend_from_slice(&[0x22; 32]);
        want.extend_from_slice(&[0x33; 32]);
        want.extend_from_slice(&[0u8; 32]);
        want.extend_from_slice(&4u32.to_le_bytes());
        want.extend_from_slice(b"cert");
        assert_eq!(want.len(), 228 + 4);
        let check = shake256_32("hk/v1/signer-reserve-check", &[&want[..]]);
        want.extend_from_slice(&check);
        assert_eq!(pending.encode(), want);
        assert_eq!(ReserveRecord::decode(&want), Ok(pending.clone()));
        assert_eq!(pending.certificate(), Some(&b"cert"[..]));
        assert_eq!(pending.digests(), &[[0x11u8; 32], [0x22; 32], [0x33; 32]][..]);

        let live = ReserveRecord {
            epoch: 9,
            key_id: [0x5a; 32],
            status: ReserveStatus::Live,
            released: true,
            cursor: 1_000,
            budget_used: 800,
            marked_spent: 130,
            repeat_spent: 70,
            lock_repeats: 64,
            digests: vec![[0x44; 32]],
            certificate: Vec::new(),
        };
        let mut want = Vec::new();
        want.extend_from_slice(b"HKRESERV");
        want.extend_from_slice(&[1, 0, 0, 0]);
        want.extend_from_slice(&9u64.to_le_bytes());
        want.extend_from_slice(&[0x5a; 32]);
        want.extend_from_slice(&[2, 1, 1, 0]);
        for count in [1_000u64, 800, 130, 70, 64] {
            want.extend_from_slice(&count.to_le_bytes());
        }
        want.extend_from_slice(&[0x44; 32]);
        want.extend_from_slice(&[0u8; 3 * 32]);
        want.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(want.len(), 228);
        let check = shake256_32("hk/v1/signer-reserve-check", &[&want[..]]);
        want.extend_from_slice(&check);
        assert_eq!(want.len(), RESERVE_MIN_LEN);
        assert_eq!(live.encode(), want);
        assert_eq!(ReserveRecord::decode(&want), Ok(live.clone()));
        assert_eq!((live.epoch(), live.key_id(), live.status()), (9, [0x5a; 32], ReserveStatus::Live));
        assert_eq!((live.cursor(), live.left()), (1_000, 24));
        assert_eq!((live.budget_used(), live.budget_limit(), live.budget_left()), (800, 832, 24));
        assert_eq!((live.marked_spent(), live.repeat_spent(), live.lock_repeats()), (130, 70, 64));
        assert!(live.is_released());
        assert_eq!(live.certificate(), None);
        assert!(live.lists(&[0x44; 32]));
        assert!(!live.lists(&[0x11; 32]));

        // A void record carries the third status byte and no certificate.
        let void = pending.voided();
        assert_eq!(void.encode()[RESERVE_AT_STATUS], 3);
        assert_eq!(void.encode().len(), RESERVE_MIN_LEN);

        // The key id and the check value, each under its own tag.
        let key = reserve_key(1);
        assert_eq!(reserve_key_id(&key), shake256_32("hk/v1/signer-reserve-key-id", &[&key[..]]));
        assert_ne!(reserve_key_id(&key), reserve_key_id(&reserve_key(2)));
        assert_ne!(reserve_key_id(&key), reserve_check(&key));
        assert_eq!(ReserveRecord::born_live(4, &key).key_id(), reserve_key_id(&key));
        assert!(ReserveRecord::born_live(4, &key).is_for_key(&key));
        assert!(!ReserveRecord::born_live(4, &key).is_for_key(&reserve_key(2)));

        for record in [pending, live, void, busy_live_record(), pending_record(), ReserveRecord::born_live(0, &key)] {
            assert_reads_back(&record);
        }
    }

    /// The decoder is total and takes nothing but a whole record: every cut of a reserve
    /// file's bytes, one byte more, and every single changed bit are refused, each with the
    /// defect that names it (too short; another length than the one the bytes state; the
    /// magic; the version; the check value), and so are no bytes at all and zeros of the right
    /// length. No changed byte reads back as a record, so no cursor is ever read from bytes
    /// whose check value fails.
    /// Caught mutant: skip the check value and a changed cursor reads back; compare the check
    /// value over the fixed fields only and a changed certificate byte reads back; accept
    /// bytes behind the check value and the longer file reads back.
    #[test]
    fn every_cut_and_every_changed_byte_of_a_reserve_file_is_refused() {
        assert_eq!(ReserveRecord::decode(&[]), Err(ReserveDefect::Short { len: 0 }));
        assert_eq!(ReserveRecord::decode(&[0u8; RESERVE_MIN_LEN]), Err(ReserveDefect::Magic));

        for record in [busy_live_record(), pending_record(), ReserveRecord::born_live(0, &reserve_key(2))] {
            let bytes = record.encode();
            let len = bytes.len();
            assert_eq!(ReserveRecord::decode(&bytes), Ok(record.clone()));

            for cut in 0..len {
                let want = if cut < RESERVE_MIN_LEN {
                    ReserveDefect::Short { len: cut }
                } else {
                    ReserveDefect::Length { len: cut, stated: len }
                };
                assert_eq!(ReserveRecord::decode(&bytes[..cut]), Err(want), "cut at {cut}");
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(
                ReserveRecord::decode(&longer),
                Err(ReserveDefect::Length { len: len + 1, stated: len }),
                "one byte more"
            );

            for at in 0..len {
                for bit in [0x01u8, 0x80] {
                    let mut changed = bytes.clone();
                    changed[at] ^= bit;
                    let want = if at < RESERVE_AT_VERSION {
                        ReserveDefect::Magic
                    } else if at < RESERVE_AT_EPOCH {
                        let found = u32::from_le_bytes(changed[RESERVE_AT_VERSION..RESERVE_AT_EPOCH].try_into().unwrap());
                        ReserveDefect::Version { found }
                    } else if (RESERVE_AT_CERT_LEN..RESERVE_AT_CERT).contains(&at) {
                        let stated =
                            u32::from_le_bytes(changed[RESERVE_AT_CERT_LEN..RESERVE_AT_CERT].try_into().unwrap()) as usize;
                        if stated > RESERVE_MAX_CERT_LEN {
                            ReserveDefect::CertificateLength { stated }
                        } else {
                            ReserveDefect::Length { len, stated: RESERVE_MIN_LEN + stated }
                        }
                    } else {
                        ReserveDefect::Check
                    };
                    assert_eq!(ReserveRecord::decode(&changed), Err(want), "byte {at} changed by {bit:#04x}");
                }
            }
        }
    }

    /// Bytes whose check value holds are still refused when a field is outside what a record
    /// can hold, each field in turn: a status that is none of the three; a release flag that
    /// is neither 0 nor 1; five digests; a spare byte that is not 0; a cursor above 1,024; a
    /// budget above its limit (768, and 832 once the release is made); marked or repeat leaves
    /// above 1,024; more than 64 lock repeats; more leaves counted than the cursor has passed;
    /// repeat leaves that their charges cannot explain; a digest in a slot the count leaves
    /// out; certificate bytes in a record that is not pending; a pending record without
    /// certificate bytes or without a digest; a certificate longer than the longest; another
    /// version; another magic. The same fields at their bounds are records.
    /// Caught mutant: drop any one of these bounds from the decoder and its case reads back
    /// as a record (a cursor of 1,025 would then name a leaf outside the reserve).
    #[test]
    fn a_field_outside_its_bounds_is_refused_under_a_check_value_that_holds() {
        let live = busy_live_record().encode();
        let pending = pending_record().encode();
        let field = ReserveDefect::Field;
        let cases: Vec<(&str, Vec<u8>, ReserveDefect)> = vec![
            ("a status of 0", resealed(&live, |b| b[RESERVE_AT_STATUS] = 0), field("status")),
            ("a status of 4", resealed(&live, |b| b[RESERVE_AT_STATUS] = 4), field("status")),
            ("a status of 255", resealed(&live, |b| b[RESERVE_AT_STATUS] = 255), field("status")),
            ("a release flag of 2", resealed(&live, |b| b[RESERVE_AT_RELEASED] = 2), field("release flag")),
            ("five digests", resealed(&live, |b| b[RESERVE_AT_DIGEST_COUNT] = 5), field("digest count")),
            ("a spare byte of 1", resealed(&live, |b| b[RESERVE_AT_SPARE] = 1), field("spare byte")),
            ("a cursor of 1,025", resealed(&live, |b| put_u64(b, RESERVE_AT_CURSOR, 1_025)), field("cursor")),
            ("the largest cursor", resealed(&live, |b| put_u64(b, RESERVE_AT_CURSOR, u64::MAX)), field("cursor")),
            ("a budget of 769", resealed(&live, |b| put_u64(b, RESERVE_AT_BUDGET_USED, 769)), field("budget used")),
            (
                "a budget of 833 with the release made",
                resealed(&live, |b| {
                    b[RESERVE_AT_RELEASED] = 1;
                    put_u64(b, RESERVE_AT_BUDGET_USED, 833);
                    put_u64(b, RESERVE_AT_MARKED_SPENT, 0);
                }),
                field("budget used"),
            ),
            ("1,025 marked leaves", resealed(&live, |b| put_u64(b, RESERVE_AT_MARKED_SPENT, 1_025)), field("marked leaves")),
            ("1,025 repeat leaves", resealed(&live, |b| put_u64(b, RESERVE_AT_REPEAT_SPENT, 1_025)), field("repeat leaves")),
            ("65 lock repeats", resealed(&live, |b| put_u64(b, RESERVE_AT_LOCK_REPEATS, 65)), field("lock repeats")),
            (
                "a cursor below the leaves that are counted",
                resealed(&live, |b| put_u64(b, RESERVE_AT_CURSOR, 799)),
                field("counts against the cursor"),
            ),
            (
                "more repeat leaves than were charged",
                resealed(&live, |b| put_u64(b, RESERVE_AT_REPEAT_SPENT, 701)),
                field("repeat leaves against their charges"),
            ),
            (
                "a lock repeat that is no repeat leaf",
                resealed(&live, |b| {
                    put_u64(b, RESERVE_AT_REPEAT_SPENT, 0);
                    put_u64(b, RESERVE_AT_LOCK_REPEATS, 1);
                }),
                field("repeat leaves against their charges"),
            ),
            (
                "a digest in a slot the count leaves out",
                resealed(&live, |b| b[RESERVE_AT_DIGEST_COUNT] = 1),
                field("unused digest slots"),
            ),
            (
                "certificate bytes in a live record",
                resealed(&live, |b| {
                    b[RESERVE_AT_CERT_LEN..RESERVE_AT_CERT].copy_from_slice(&3u32.to_le_bytes());
                    b.extend_from_slice(b"abc");
                }),
                field("certificate of a record that is not pending"),
            ),
            (
                "certificate bytes in a void record",
                resealed(&pending, |b| b[RESERVE_AT_STATUS] = 3),
                field("certificate of a record that is not pending"),
            ),
            (
                "a pending record without certificate bytes",
                resealed(&pending, |b| {
                    b.truncate(RESERVE_AT_CERT);
                    b[RESERVE_AT_CERT_LEN..RESERVE_AT_CERT].copy_from_slice(&0u32.to_le_bytes());
                }),
                field("certificate of a pending record"),
            ),
            (
                "a live record's bytes under the status pending",
                resealed(&live, |b| b[RESERVE_AT_STATUS] = 1),
                field("certificate of a pending record"),
            ),
            (
                "a pending record without a digest",
                resealed(&pending, |b| {
                    b[RESERVE_AT_DIGEST_COUNT] = 0;
                    b[RESERVE_AT_DIGESTS..RESERVE_AT_DIGESTS + RESERVE_DIGEST_LEN].fill(0);
                }),
                field("digests of a pending record"),
            ),
            (
                "a certificate longer than the longest",
                resealed(&pending, |b| {
                    b.truncate(RESERVE_AT_CERT);
                    b[RESERVE_AT_CERT_LEN..RESERVE_AT_CERT]
                        .copy_from_slice(&((RESERVE_MAX_CERT_LEN + 1) as u32).to_le_bytes());
                    b.resize(RESERVE_AT_CERT + RESERVE_MAX_CERT_LEN + 1, 7);
                }),
                ReserveDefect::CertificateLength { stated: RESERVE_MAX_CERT_LEN + 1 },
            ),
            ("another version", resealed(&live, |b| b[RESERVE_AT_VERSION] = 2), ReserveDefect::Version { found: 2 }),
            ("another magic", resealed(&live, |b| b[0] = b'h'), ReserveDefect::Magic),
        ];
        for (what, bytes, defect) in cases {
            assert_eq!(ReserveRecord::decode(&bytes), Err(defect), "{what}");
        }

        // The same fields at their bounds are records.
        let at_bounds: Vec<(&str, Vec<u8>)> = vec![
            ("the cursor at the end of the reserve", resealed(&live, |b| put_u64(b, RESERVE_AT_CURSOR, 1_024))),
            ("the cursor at the leaves that are counted", resealed(&live, |b| put_u64(b, RESERVE_AT_CURSOR, 800))),
            ("the whole budget", resealed(&live, |b| put_u64(b, RESERVE_AT_BUDGET_USED, 768))),
            (
                "the whole budget with the release made",
                resealed(&live, |b| {
                    b[RESERVE_AT_RELEASED] = 1;
                    put_u64(b, RESERVE_AT_BUDGET_USED, 832);
                    put_u64(b, RESERVE_AT_MARKED_SPENT, 68);
                }),
            ),
            (
                "64 lock repeats",
                resealed(&live, |b| {
                    put_u64(b, RESERVE_AT_REPEAT_SPENT, 64);
                    put_u64(b, RESERVE_AT_LOCK_REPEATS, 64);
                }),
            ),
            ("as many repeat leaves as were charged", resealed(&live, |b| put_u64(b, RESERVE_AT_REPEAT_SPENT, 700))),
        ];
        for (what, bytes) in at_bounds {
            let record = ReserveRecord::decode(&bytes).unwrap_or_else(|defect| panic!("{what}: {defect}"));
            assert_eq!(record.encode(), bytes, "{what}: read back and written again");
        }

        // The longest certificate is a record; one byte more is refused where the record is made.
        let key = reserve_key(1);
        let longest = ReserveRecord::born_pending(5, &key, [0x11; 32], &vec![7u8; RESERVE_MAX_CERT_LEN])
            .expect("the longest certificate");
        assert_reads_back(&longest);
        assert_eq!(
            ReserveRecord::born_pending(5, &key, [0x11; 32], &vec![7u8; RESERVE_MAX_CERT_LEN + 1]),
            Err(ReserveRefusal::CertificateTooLong { len: RESERVE_MAX_CERT_LEN + 1 })
        );
        assert_eq!(ReserveRecord::born_pending(5, &key, [0x11; 32], b""), Err(ReserveRefusal::CertificateEmpty));
    }

    /// Pending to live: the certificate's bytes go, the digests stay, and nothing else moves;
    /// only a pending record goes live. Any record can be made void: the certificate's bytes
    /// go, the digests, the cursor and the counts stay, and a void record takes no other
    /// transition. Every transition answers a new record and leaves the one it was asked of
    /// as it was.
    /// Caught mutant: keep the certificate's bytes in a live record (the file is longer than
    /// the shortest); drop the digests at the promotion; let a live or a void record go live.
    #[test]
    fn a_pending_record_goes_live_without_its_certificate_and_any_record_can_be_made_void() {
        let key = reserve_key(1);
        let pending = ReserveRecord::born_pending(5, &key, [0x11; 32], b"cert one").expect("born pending");
        assert_eq!(pending.status(), ReserveStatus::Pending);
        assert_eq!((pending.epoch(), pending.key_id()), (5, reserve_key_id(&key)));
        assert_eq!(pending.certificate(), Some(&b"cert one"[..]));
        assert_eq!(pending.digests(), &[[0x11u8; 32]][..]);
        assert_eq!((pending.cursor(), pending.left(), pending.budget_used()), (0, 1_024, 0));
        assert_eq!((pending.marked_spent(), pending.repeat_spent(), pending.lock_repeats()), (0, 0, 0));
        assert!(!pending.is_released());
        assert_reads_back(&pending);

        let two = pending.with_digest([0x22; 32], b"cert two").expect("a second digest");
        let live = two.made_live().expect("pending to live");
        assert_eq!(live.status(), ReserveStatus::Live);
        assert_eq!(live.certificate(), None);
        assert_eq!(live.digests(), &[[0x11u8; 32], [0x22; 32]][..], "the digests stay");
        assert!(live.lists(&[0x11; 32]) && live.lists(&[0x22; 32]) && !live.lists(&[0x33; 32]));
        assert_eq!((live.epoch(), live.key_id(), live.cursor()), (5, reserve_key_id(&key), 0));
        assert_eq!(two.encode().len(), RESERVE_MIN_LEN + b"cert two".len());
        assert_eq!(live.encode().len(), RESERVE_MIN_LEN, "no certificate byte is left in the file");
        assert_reads_back(&live);
        assert_eq!(two.status(), ReserveStatus::Pending, "the record that was asked is as it was");
        assert_eq!(two.certificate(), Some(&b"cert two"[..]));

        // Only a pending record goes live.
        assert_eq!(live.made_live(), Err(ReserveRefusal::NotPending(ReserveStatus::Live)));
        assert_eq!(live.voided().made_live(), Err(ReserveRefusal::NotPending(ReserveStatus::Void)));

        // Any record to void.
        for record in [pending.clone(), two.clone(), live.clone(), busy_live_record(), live.voided()] {
            let void = record.voided();
            assert_eq!(void.status(), ReserveStatus::Void);
            assert_eq!(void.certificate(), None);
            assert_eq!(void.encode().len(), RESERVE_MIN_LEN);
            assert_eq!(void.digests(), record.digests());
            assert_eq!(
                (void.epoch(), void.key_id(), void.cursor(), void.budget_used(), void.is_released()),
                (record.epoch(), record.key_id(), record.cursor(), record.budget_used(), record.is_released())
            );
            assert_eq!(
                (void.marked_spent(), void.repeat_spent(), void.lock_repeats()),
                (record.marked_spent(), record.repeat_spent(), record.lock_repeats())
            );
            assert_eq!(void.voided(), void, "void stays void");
            assert_reads_back(&void);

            let not_pending = Err(ReserveRefusal::NotPending(ReserveStatus::Void));
            let not_live = ReserveRefusal::NotLive(ReserveStatus::Void);
            assert_eq!(void.made_live(), not_pending);
            assert_eq!(void.with_digest([0x77; 32], b"cert"), not_pending);
            assert_eq!(void.taken(ReserveCharge::Marked), Err(not_live.clone()));
            assert_eq!(void.with_release(), Err(not_live));
        }
    }

    /// A pending record takes the digest of each further certificate issued for its tree,
    /// with that certificate's bytes in place of the older ones, up to four digests in the
    /// order they came; the fifth is refused, and so are a digest the record already lists,
    /// certificate bytes that are empty or too long, and any record that is not pending.
    /// Caught mutant: a bound of five digests; the older bytes kept; a listed digest added
    /// a second time.
    #[test]
    fn a_pending_record_lists_four_digests_and_refuses_the_fifth() {
        let key = reserve_key(1);
        let mut record = ReserveRecord::born_pending(7, &key, [1; 32], b"cert 1").expect("born pending");
        for n in 2u8..=4 {
            let cert = format!("cert {n}");
            assert_eq!(record.with_digest([n - 1; 32], cert.as_bytes()), Err(ReserveRefusal::DigestListed));
            let next = record.with_digest([n; 32], cert.as_bytes()).expect("one digest more");
            assert_eq!(next.digests().len(), usize::from(n));
            assert_eq!(next.digests().last(), Some(&[n; 32]));
            assert_eq!(&next.digests()[..record.digests().len()], record.digests(), "the older digests stay, in order");
            assert_eq!(next.certificate(), Some(cert.as_bytes()), "the newest certificate's bytes");
            assert_eq!(next.status(), ReserveStatus::Pending);
            assert_reads_back(&next);
            record = next;
        }
        assert_eq!(record.digests(), &[[1u8; 32], [2; 32], [3; 32], [4; 32]][..]);

        assert_eq!(record.with_digest([5; 32], b"cert 5"), Err(ReserveRefusal::DigestsFull), "the fifth digest");
        assert_eq!(record.with_digest([4; 32], b"cert 4"), Err(ReserveRefusal::DigestListed));
        assert_eq!(record.digests().len(), 4);
        assert_eq!(record.certificate(), Some(&b"cert 4"[..]));

        let fresh = ReserveRecord::born_pending(7, &key, [1; 32], b"cert 1").expect("born pending");
        assert_eq!(fresh.with_digest([9; 32], b""), Err(ReserveRefusal::CertificateEmpty));
        assert_eq!(
            fresh.with_digest([9; 32], &vec![0u8; RESERVE_MAX_CERT_LEN + 1]),
            Err(ReserveRefusal::CertificateTooLong { len: RESERVE_MAX_CERT_LEN + 1 })
        );

        let live = record.made_live().expect("pending to live");
        assert_eq!(live.digests().len(), 4, "all four digests stay through the promotion");
        assert_eq!(live.with_digest([5; 32], b"cert 5"), Err(ReserveRefusal::NotPending(ReserveStatus::Live)));
        assert_eq!(
            ReserveRecord::born_live(7, &key).with_digest([5; 32], b"cert 5"),
            Err(ReserveRefusal::NotPending(ReserveStatus::Live))
        );
    }

    /// The leaves of a live reserve are taken one by one from leaf 0 to leaf 1,023, each
    /// once and in order, and every leaf is charged where its charge says: a standing-chain
    /// signature and a repeat to the budget, until 768 leaves are charged; then a standing
    /// signature and a repeat that is no lock are refused, a lock repeat is taken 64 times
    /// and then refused, and a marked value is taken to the last leaf. Past the last leaf
    /// every charge is refused. A refusal changes nothing, a record that is not live gives no
    /// leaf, and every record on the way goes through its file bytes unchanged.
    /// Caught mutant: charge a marked value to the budget; a budget bound of 769; no bound on
    /// the lock repeats; a lock repeat that is not counted as a repeat; a leaf answered at or
    /// above 1,024; a cursor that moves by two.
    #[test]
    fn reserve_leaves_are_taken_in_order_and_no_count_passes_its_bound() {
        let key = reserve_key(1);
        assert_eq!(
            pending_record().taken(ReserveCharge::Marked),
            Err(ReserveRefusal::NotLive(ReserveStatus::Pending))
        );

        // A marked value is never charged to the budget.
        let mut record = ReserveRecord::born_live(3, &key);
        for n in 0..3u64 {
            let (leaf, next) = record.taken(ReserveCharge::Marked).expect("a marked value");
            assert_eq!(leaf, n);
            assert_eq!((next.cursor(), next.marked_spent(), next.budget_used(), next.repeat_spent()), (n + 1, n + 1, 0, 0));
            record = next;
        }

        // The whole budget, by standing-chain signatures and by repeats in turn.
        let mut record = ReserveRecord::born_live(3, &key);
        let mut leaves: Vec<u64> = Vec::new();
        for n in 0..RESERVE_BUDGET {
            let charge = match n % 3 {
                0 => ReserveCharge::Standing,
                1 => ReserveCharge::Repeat { lock: false },
                _ => ReserveCharge::Repeat { lock: true },
            };
            let (leaf, next) = record.taken(charge).expect("budget is left");
            assert_eq!(leaf, n);
            assert_eq!(record.cursor(), n, "the record that was asked is as it was");
            assert_eq!((next.cursor(), next.budget_used()), (n + 1, n + 1));
            assert_eq!((next.lock_repeats(), next.marked_spent()), (0, 0));
            assert_reads_back(&next);
            leaves.push(leaf);
            record = next;
        }
        assert_eq!((record.budget_used(), record.budget_left(), record.left()), (768, 0, 256));
        assert_eq!(record.repeat_spent(), 512, "two of every three were repeats");

        // The budget is spent: what it has to carry is refused, and nothing changes.
        let spent = record.clone();
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::BudgetSpent));
        assert_eq!(record.taken(ReserveCharge::Repeat { lock: false }), Err(ReserveRefusal::BudgetSpent));
        assert_eq!(record, spent);

        // Lock repeats, 64 of them.
        for n in 0..RESERVE_LOCK_REPEATS {
            let (leaf, next) = record.taken(ReserveCharge::Repeat { lock: true }).expect("a lock repeat");
            assert_eq!(leaf, RESERVE_BUDGET + n);
            assert_eq!((next.budget_used(), next.lock_repeats(), next.repeat_spent()), (768, n + 1, 512 + n + 1));
            assert_reads_back(&next);
            leaves.push(leaf);
            record = next;
        }
        assert_eq!(record.taken(ReserveCharge::Repeat { lock: true }), Err(ReserveRefusal::LockRepeatsSpent));
        assert_eq!(record.taken(ReserveCharge::Repeat { lock: false }), Err(ReserveRefusal::BudgetSpent));
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::BudgetSpent));

        // A marked value, to the last leaf.
        let mut marked = 0u64;
        while record.cursor() < RESERVE_LEAVES {
            let (leaf, next) = record.taken(ReserveCharge::Marked).expect("a marked value, to the last leaf");
            assert_eq!(leaf, record.cursor());
            assert!(leaf < RESERVE_LEAVES, "a reserve leaf");
            marked += 1;
            assert_eq!((next.marked_spent(), next.budget_used(), next.lock_repeats()), (marked, 768, 64));
            leaves.push(leaf);
            record = next;
        }
        assert_eq!(marked, RESERVE_LEAVES - RESERVE_BUDGET - RESERVE_LOCK_REPEATS);
        assert_eq!((record.cursor(), record.left(), record.budget_left()), (1_024, 0, 0));
        assert_reads_back(&record);
        for charge in [
            ReserveCharge::Marked,
            ReserveCharge::Standing,
            ReserveCharge::Repeat { lock: false },
            ReserveCharge::Repeat { lock: true },
        ] {
            assert_eq!(record.taken(charge), Err(ReserveRefusal::Spent), "{charge:?} past the last leaf");
        }
        assert_eq!(leaves, (0..RESERVE_LEAVES).collect::<Vec<u64>>(), "every reserve leaf once, in order");
    }

    /// The cursor of a reserve only rises: a raise to a leaf at or below the cursor answers
    /// nothing to write, a raise above it moves the cursor alone and charges nothing, and a
    /// raise past the end of the reserve stops at 1,024, where every leaf is spent and none
    /// is taken, whatever budget is left.
    /// Caught mutant: let the cursor fall; raise past 1,024 (the record no longer reads
    /// back); charge a raise to the budget.
    #[test]
    fn the_cursor_of_a_reserve_only_rises_and_stops_at_the_end_of_the_reserve() {
        let record = busy_live_record();
        assert_eq!(record.cursor(), 900);
        for target in [0u64, 1, 899, 900] {
            assert_eq!(record.raised_to(target), None, "a raise to {target}");
        }

        let raised = record.raised_to(917).expect("a higher cursor");
        assert_eq!(raised.cursor(), 917);
        assert_eq!(ReserveRecord { cursor: 900, ..raised.clone() }, record, "nothing but the cursor moved");
        assert_reads_back(&raised);
        let (leaf, _) = raised.taken(ReserveCharge::Marked).expect("a leaf behind the raise");
        assert_eq!(leaf, 917);

        for target in [1_024u64, 1_025, u64::MAX] {
            let ended = record.raised_to(target).expect("a raise to the end");
            assert_eq!((ended.cursor(), ended.left(), ended.budget_left()), (1_024, 0, 0), "a raise to {target}");
            assert_eq!(ended.budget_used(), 700, "budget is left, and no leaf to charge it to");
            assert_eq!(ended.taken(ReserveCharge::Standing), Err(ReserveRefusal::Spent));
            assert_eq!(ended.taken(ReserveCharge::Marked), Err(ReserveRefusal::Spent));
            assert_eq!(ended.raised_to(u64::MAX), None);
            assert_reads_back(&ended);
        }
    }

    /// The release moves 64 kept leaves to the budget, once per tree: a live record whose
    /// budget of 768 is spent takes 64 more charged leaves after it and is then refused
    /// again; nothing but the flag changes at the release; a second release is refused, and
    /// so is the release of a record that is not live. The flag stays through a void.
    /// Caught mutant: a release that can be made twice; a release of 65; a release that
    /// sets the budget used back.
    #[test]
    fn the_release_moves_sixty_four_kept_leaves_to_the_budget_once() {
        let key = reserve_key(1);
        let fresh = ReserveRecord::born_live(3, &key);
        let mut record = fresh.clone();
        for _ in 0..RESERVE_BUDGET {
            record = record.taken(ReserveCharge::Standing).expect("budget is left").1;
        }
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::BudgetSpent));
        assert_eq!((record.budget_limit(), record.budget_left()), (768, 0));

        let released = record.with_release().expect("the one release");
        assert!(released.is_released());
        assert_eq!((released.budget_limit(), released.budget_left()), (832, 64));
        assert_eq!((released.budget_used(), released.cursor()), (768, 768));
        assert_eq!(ReserveRecord { released: false, ..released.clone() }, record, "nothing but the flag changed");
        assert_reads_back(&released);
        assert_eq!(released.with_release(), Err(ReserveRefusal::Released), "once per tree");

        let mut record = released;
        for n in 0..RESERVE_RELEASE {
            let (leaf, next) = record.taken(ReserveCharge::Standing).expect("a released leaf");
            assert_eq!(leaf, RESERVE_BUDGET + n);
            record = next;
        }
        assert_eq!((record.budget_used(), record.budget_left(), record.left()), (832, 0, 192));
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::BudgetSpent));
        assert_eq!(record.with_release(), Err(ReserveRefusal::Released));
        assert_reads_back(&record);

        // Made before the budget is spent it is the same one release.
        let early = fresh.with_release().expect("the one release");
        assert_eq!((early.budget_limit(), early.budget_left()), (832, 832));
        assert_eq!(early.with_release(), Err(ReserveRefusal::Released));
        assert!(early.voided().is_released());

        assert_eq!(pending_record().with_release(), Err(ReserveRefusal::NotLive(ReserveStatus::Pending)));
        assert_eq!(fresh.voided().with_release(), Err(ReserveRefusal::NotLive(ReserveStatus::Void)));
    }

    /// The one reader of a reserve file and its classes, on hand-made files. USABLE only for
    /// a file read whole whose record is live and of the epoch and the key asked for. NO
    /// RESERVE for a path that names nothing, for the file cut at any length, for a changed
    /// byte, for a cursor set back under the old check value, for a check value of zeros, for
    /// zeros of the right length, for another key's record, for another epoch's, for a void
    /// record and for a pending one (which is answered with its digests). NOT READABLE for an
    /// entry that cannot be read, and usable again once it can. In every class the file is
    /// what it was and nothing stands beside it.
    /// Caught mutant: class a record without the key compare and another key's file is
    /// usable; class a pending or a void record as usable; answer a fresh record for bytes
    /// that fail (a cursor of 0 from a damaged file); class an entry that cannot be read as
    /// absent; rewrite or remove a file that is no reserve.
    #[test]
    fn a_reserve_file_is_usable_only_when_it_is_whole_live_and_this_keys() {
        let dir = std::env::temp_dir().join(format!("hk_reserve_classes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = reserve_key(1);
        let path = dir.join(reserve_file_name(5));
        let live = busy_live_record();
        let live_bytes = live.encode();
        let pending = pending_record();
        let pending_bytes = pending.encode();

        // Nothing at the path.
        assert_eq!(read_reserve(&path, 5, &key), ReserveClass::NoReserve(NoReserve::Absent));
        assert_eq!(read_reserve_entry(&path, 5), ReserveEntry::Absent);
        assert!(names_in(&dir).is_empty(), "nothing is created for an absent reserve file");

        // `bytes` become the file; the answer is its class for (`epoch`, `public_key`), and
        // the file and the directory are what they were.
        let class_of = |bytes: &[u8], epoch: u64, public_key: &[u8]| -> ReserveClass {
            std::fs::write(&path, bytes).unwrap();
            let class = read_reserve(&path, epoch, public_key);
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the reader leaves the file as it is");
            assert_eq!(names_in(&dir), vec![reserve_file_name(5)], "and makes no file beside it");
            class
        };
        let unusable =
            |defect: ReserveDefect| ReserveClass::NoReserve(NoReserve::Unusable { real: path.clone(), defect });

        // Whole, live and this key's.
        let class = class_of(&live_bytes, 5, &key);
        assert_eq!(class, ReserveClass::Usable { real: path.clone(), record: live.clone() });
        assert_eq!(class.usable(), Some(&live));
        assert!(!class.is_pending_with(&[0x11; 32]), "a live record is no pending birth record");

        // Cut at every length.
        for cut in 0..live_bytes.len() {
            let class = class_of(&live_bytes[..cut], 5, &key);
            assert_eq!(class, unusable(ReserveDefect::Short { len: cut }), "cut at {cut}");
            assert_eq!(class.usable(), None, "cut at {cut}");
        }
        for cut in [RESERVE_MIN_LEN, pending_bytes.len() - 1] {
            assert_eq!(
                class_of(&pending_bytes[..cut], 5, &key),
                unusable(ReserveDefect::Length { len: cut, stated: pending_bytes.len() }),
                "cut at {cut}"
            );
        }

        // Damaged.
        let mut flipped = live_bytes.clone();
        flipped[RESERVE_AT_KEY_ID] ^= 1;
        assert_eq!(class_of(&flipped, 5, &key), unusable(ReserveDefect::Check));
        let mut set_back = live_bytes.clone();
        put_u64(&mut set_back, RESERVE_AT_CURSOR, 0);
        assert_eq!(
            class_of(&set_back, 5, &key),
            unusable(ReserveDefect::Check),
            "no cursor is read from bytes whose check value fails"
        );
        let mut unchecked = live_bytes.clone();
        let check_at = unchecked.len() - RESERVE_CHECK_LEN;
        unchecked[check_at..].fill(0);
        assert_eq!(class_of(&unchecked, 5, &key), unusable(ReserveDefect::Check));
        assert_eq!(class_of(&vec![0u8; RESERVE_MIN_LEN], 5, &key), unusable(ReserveDefect::Magic));
        let out_of_bounds = resealed(&live_bytes, |b| put_u64(b, RESERVE_AT_CURSOR, 1_025));
        assert_eq!(class_of(&out_of_bounds, 5, &key), unusable(ReserveDefect::Field("cursor")));

        // Another key's, and another epoch's.
        assert_eq!(
            class_of(&live_bytes, 5, &reserve_key(2)),
            ReserveClass::NoReserve(NoReserve::AnotherKey { real: path.clone(), record: live.clone() })
        );
        assert_eq!(class_of(&live_bytes, 6, &key), unusable(ReserveDefect::Epoch { found: 5, asked: 6 }));

        // Void.
        let void = live.voided();
        let class = class_of(&void.encode(), 5, &key);
        assert_eq!(class, ReserveClass::NoReserve(NoReserve::Void { real: path.clone(), record: void.clone() }));
        assert_eq!(class.usable(), None);

        // Pending: the birth record, with its digests.
        let class = class_of(&pending_bytes, 5, &key);
        assert_eq!(class, ReserveClass::NoReserve(NoReserve::Pending { real: path.clone(), record: pending.clone() }));
        assert_eq!(class.usable(), None);
        assert!(class.is_pending_with(&[0x11; 32]));
        assert!(!class.is_pending_with(&[0x22; 32]));
        let class = class_of(&pending_bytes, 5, &reserve_key(2));
        assert_eq!(
            class,
            ReserveClass::NoReserve(NoReserve::AnotherKey { real: path.clone(), record: pending.clone() })
        );
        assert!(!class.is_pending_with(&[0x11; 32]), "a pending record of another key");

        // The reader before any key is looked at.
        assert_eq!(read_reserve_entry(&path, 5), ReserveEntry::Record { real: path.clone(), record: pending.clone() });
        assert_eq!(
            read_reserve_entry(&path, 4),
            ReserveEntry::Unusable { real: path.clone(), defect: ReserveDefect::Epoch { found: 5, asked: 4 } }
        );

        // An entry that cannot be read: a directory at the path.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(read_reserve(&path, 5, &key), ReserveClass::NotReadable(_)));
        assert!(matches!(read_reserve_entry(&path, 5), ReserveEntry::NotReadable(_)));
        assert!(path.is_dir(), "the entry is left as it is");
        std::fs::remove_dir(&path).unwrap();

        // A file its owner cannot read: not readable, the same bytes afterwards, and usable
        // at the next read once it can be read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, &live_bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&path).is_ok() {
                println!("skipped: a file of mode 000 can be read here (running as root)");
            } else {
                assert!(matches!(read_reserve(&path, 5, &key), ReserveClass::NotReadable(_)));
                assert_eq!(names_in(&dir), vec![reserve_file_name(5)]);
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                assert_eq!(std::fs::read(&path).unwrap(), live_bytes);
                assert_eq!(
                    read_reserve(&path, 5, &key),
                    ReserveClass::Usable { real: path.clone(), record: live.clone() }
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reserve file is born only where none was, and every write of it leaves one private
    /// file with nothing beside it: the birth makes the file with the pending record; a
    /// second birth makes nothing and leaves the first record; the write of the live record
    /// and the write behind a taken leaf each replace the file whole, and the reader answers
    /// the record that was written last. A missing directory is an error for both, and
    /// nothing is made.
    /// Caught mutant: a birth through the replacing write (the second birth replaces the
    /// first record); a write that leaves its temp file; a file wider than its owner.
    #[test]
    fn a_reserve_file_is_born_only_where_none_was_and_every_write_leaves_one_private_file() {
        let dir = std::env::temp_dir().join(format!("hk_reserve_writes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = reserve_key(3);
        let path = dir.join(reserve_file_name(7));
        let private = |case: &str| {
            assert_eq!(names_in(&dir), vec![reserve_file_name(7)], "{case}: one file, nothing beside it");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{case}");
            }
        };

        let born = ReserveRecord::born_pending(7, &key, [0x11; 32], b"cert one").expect("born pending");
        assert!(create_reserve(&path, &born).unwrap(), "the birth makes the file");
        assert_eq!(std::fs::read(&path).unwrap(), born.encode());
        private("the birth");

        // A second birth makes nothing.
        assert!(!create_reserve(&path, &ReserveRecord::born_live(7, &key)).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), born.encode(), "the first record stays");
        private("a second birth");
        assert_eq!(
            read_reserve(&path, 7, &key),
            ReserveClass::NoReserve(NoReserve::Pending { real: path.clone(), record: born.clone() })
        );

        // The write of the live record.
        let live = born.made_live().expect("pending to live");
        write_reserve(&path, &live).unwrap();
        private("the live record");
        assert_eq!(read_reserve(&path, 7, &key), ReserveClass::Usable { real: path.clone(), record: live.clone() });

        // The write behind a taken leaf.
        let (leaf, next) = live.taken(ReserveCharge::Marked).expect("the first reserve leaf");
        assert_eq!(leaf, 0);
        write_reserve(&path, &next).unwrap();
        private("a taken leaf");
        let class = read_reserve(&path, 7, &key);
        assert_eq!(class.usable().map(|record| record.cursor()), Some(1));
        assert_eq!(class, ReserveClass::Usable { real: path.clone(), record: next });

        // A missing directory.
        let nowhere = dir.join("no-such-home").join(reserve_file_name(7));
        assert!(write_reserve(&nowhere, &live).is_err());
        assert!(create_reserve(&nowhere, &live).is_err());
        assert!(!dir.join("no-such-home").exists());
        private("after the refused writes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The name of a reserve file carries its epoch, for epoch 0 too, and only exactly that
    /// name reads back to an epoch: no sign, no leading zero, no other ending, no name of a
    /// main state file. Its temp name is its own, not the main state file's.
    /// Caught mutant: read the digits with a sign or leading zeros allowed and two names
    /// lead to one epoch.
    #[test]
    fn the_name_of_a_reserve_file_carries_its_epoch_and_only_that_name_reads_back() {
        assert_eq!(reserve_file_name(0), "signer_reserve_e0.bin");
        assert_eq!(reserve_file_name(17), "signer_reserve_e17.bin");
        for epoch in [0u64, 1, 9, 10, 17, 1_000_000, u64::MAX] {
            assert_eq!(reserve_file_epoch(&reserve_file_name(epoch)), Some(epoch));
        }
        for name in [
            "",
            "signer_reserve_e.bin",
            "signer_reserve_e01.bin",
            "signer_reserve_e+1.bin",
            "signer_reserve_e-1.bin",
            "signer_reserve_e1x.bin",
            "signer_reserve_e 1.bin",
            "signer_reserve_e18446744073709551616.bin",
            "signer_reserve_e1.tmp",
            "signer_reserve_e1.bin.link-src",
            "signer_reserve_e1.bin.damaged-1",
            "signer_reserve_e1",
            " signer_reserve_e1.bin",
            "signer_reserve_e1.bin ",
            "Signer_reserve_e1.bin",
            "consensus_state.bin",
            "consensus_state_e1.bin",
        ] {
            assert_eq!(reserve_file_epoch(name), None, "{name:?}");
        }
        assert!(!reserve_file_name(3).starts_with("consensus_state"));

        let home = Path::new("home");
        let reserve_tmp = crate::fsutil::private_tmp_path(&home.join(reserve_file_name(3))).unwrap();
        let main_tmp = crate::fsutil::private_tmp_path(&home.join("consensus_state_e3.bin")).unwrap();
        assert_eq!(reserve_tmp, home.join("signer_reserve_e3.tmp"));
        assert_ne!(reserve_tmp, main_tmp);
    }

    /// A tree is born with its main state file at leaf 1,024, the first leaf behind the
    /// reserve: the file is made only where none was, private, with this key's own state at
    /// that position; an attach resumes it at 1,024, and the first signature of the tree uses
    /// leaf 1,024 and leaves 1,025 in the file. A second birth makes nothing and leaves the
    /// position. A signer that has a position of its own (it has signed, it stands elsewhere,
    /// it is attached to a file) and a tree with no room behind a reserve have no birth
    /// record, and nothing is made for them.
    /// Caught mutant: a birth at leaf 0 or 1,023 (the first signature's leaf number is below
    /// 1,024, inside the reserve); a birth through a replacing write (the second birth sets
    /// the file back to 1,024).
    #[test]
    fn a_tree_is_born_with_its_main_state_file_at_the_first_leaf_behind_the_reserve() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!("hk_main_birth_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("consensus_state_e3.bin");
            let (pristine, pk) = generate_consensus(&[51u8; 32]);

            let born = pristine.main_birth_record().expect("a tree as its key generation left it");
            assert_eq!(born, record_at(&pristine, 1_024));
            assert_eq!(u64::from_le_bytes(born[..8].try_into().unwrap()), MAIN_BIRTH_POSITION);
            assert!(main_position_allowed(MAIN_BIRTH_POSITION, true));

            assert!(pristine.create_main_at_birth(&path).unwrap(), "the birth makes the file");
            assert_eq!(std::fs::read(&path).unwrap(), born);
            assert_eq!(header_of(&path), 1_024);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            }
            assert_eq!(names_in(&dir), vec!["consensus_state_e3.bin"]);
            assert_eq!(pristine.used(), 0, "the signer itself has not moved");
            assert!(pristine.persist.is_none(), "and is not attached");

            // The attach resumes at 1,024, and the tree's first signature uses that leaf.
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(path.clone(), 0), AttachOutcome::Resumed { position: 1_024 });
            let sig = s.sign(b"the first signature of the tree").expect("sign");
            assert!(verify(b"the first signature of the tree", &sig, &pk));
            assert_eq!(leaf_index(&sig), Some(1_024), "no reserve leaf is reached through the main file");
            assert_eq!(header_of(&path), 1_025);

            // A second birth makes nothing.
            assert!(!pristine.create_main_at_birth(&path).unwrap());
            assert_eq!(header_of(&path), 1_025);

            // A signer with a position of its own has no birth record.
            assert!(s.main_birth_record().is_none(), "a signer that has signed");
            let moved = placed(&pristine, 1);
            assert!(moved.main_birth_record().is_none(), "a signer that stands elsewhere");
            let other = dir.join("consensus_state_e4.bin");
            assert_eq!(
                moved.create_main_at_birth(&other).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(!other.exists(), "nothing is made for it");
            let mut attached = twin(&pristine);
            attached.attach_persistence(dir.join("consensus_state_e5.bin")).unwrap();
            assert!(attached.main_birth_record().is_none(), "a signer attached to a file");

            // A tree with no room behind a reserve.
            let (small, _) = generate(&[52u8; 32]);
            assert!(small.main_birth_record().is_none());
            assert_eq!(names_in(&dir), vec!["consensus_state_e3.bin"]);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    // ── The second cursor: signing with the leaves of a reserve ──────────────────────────

    /// A directory of its own under the system temp folder, emptied first.
    fn reserve_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_reserve_cursor_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The signer of the reserve of the tree `pristine` (public key `pk`), over what the one
    /// reader finds at `path` for `epoch`, as a process builds it at an attach.
    fn reserve_signer_at(pristine: &HashSigner, pk: &HashSigPublic, path: &Path, epoch: u64) -> ReserveSigner {
        let key = pristine.reserve_key(&pk.0).expect("a tree as its key generation left it");
        match read_reserve(path, epoch, &pk.0) {
            ReserveClass::Usable { real, record } => key.signer(real, record).expect("a live record of this tree"),
            other => panic!("the reserve file is not usable: {other:?}"),
        }
    }

    /// The record the reserve file at `path` holds.
    fn record_in(path: &Path) -> ReserveRecord {
        ReserveRecord::decode(&std::fs::read(path).unwrap()).expect("a whole reserve record")
    }

    /// The order of a reserve signature: the record with the cursor behind the leaf, and with
    /// the leaf charged, is in the reserve file before the signature exists. While the file
    /// cannot be written no signature is made at all (the signing step is not reached), the
    /// record in the signer is the one of before, and neither a raise nor a release changes
    /// it. When the file can be written again the leaf of the refused request is used, once.
    /// A process that ends between the write and the signature leaves a file one leaf
    /// higher, with that leaf charged: the next process goes on above it.
    /// Caught mutant: make the signature before the write and `signatures_made` reads 2 after
    /// the refused request; adopt the record before the write and the record in the signer
    /// has moved; write the record without the charge and the budget in the file reads 0.
    #[test]
    fn the_reserve_file_holds_the_cursor_behind_a_leaf_before_that_leaf_signs_and_nothing_is_signed_while_it_cannot_be_written(
    ) {
        on_big_stack(|| {
            let dir = reserve_dir("order");
            let folder = dir.join("home");
            std::fs::create_dir_all(&folder).unwrap();
            let path = folder.join(reserve_file_name(2));
            let (pristine, pk) = generate_consensus(&[61u8; 32]);
            assert!(create_reserve(&path, &ReserveRecord::born_live(2, &pk.0)).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 2);
            assert_eq!((reserve.record().cursor(), reserve.signatures_made()), (0, 0));
            assert_eq!(reserve.path(), path.as_path());

            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=9 prevote").expect("the reserve signs");
            assert!(verify(b"h=9 prevote", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig), reserve_leaf_of(&sig)), (0, Some(0), Some(0)));
            assert_eq!(record_in(&path), *reserve.record(), "the file holds what the signer holds");
            assert_eq!((record_in(&path).cursor(), record_in(&path).budget_used()), (1, 1));
            assert_eq!(reserve.signatures_made(), 1);
            assert!(reserve.took(0) && !reserve.took(1));

            // The file cannot be written: nothing is signed, and nothing has moved.
            std::fs::remove_dir_all(&folder).unwrap();
            let before = reserve.record().clone();
            match reserve.sign(ReserveCharge::Standing, b"h=9 precommit") {
                Err(ReserveSignRefusal::NotWritten { path: named, .. }) => assert_eq!(named, path),
                other => panic!("a reserve write into a missing folder: {other:?}"),
            }
            assert_eq!(reserve.signatures_made(), 1, "no signature is made while the file cannot be written");
            assert_eq!(*reserve.record(), before, "the record in the signer has not moved");
            assert!(!reserve.took(1));
            assert!(reserve.raise_to(40).is_err(), "a raise is in the file first too");
            assert!(matches!(reserve.release(), Err(ReserveSignRefusal::NotWritten { .. })));
            assert_eq!(*reserve.record(), before);

            // The file can be written again: the same leaf, once.
            std::fs::create_dir_all(&folder).unwrap();
            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=9 precommit").expect("the file is written again");
            assert!(verify(b"h=9 precommit", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig)), (1, Some(1)), "the leaf of the refused request, used once");
            assert_eq!((record_in(&path).cursor(), record_in(&path).budget_used()), (2, 2));
            assert_eq!(reserve.signatures_made(), 2);

            // A process that ends between the write and the signature: the file is one leaf
            // higher with the leaf charged, and the next process signs above it.
            let (given_up, next) = reserve.record().taken(ReserveCharge::Standing).expect("a leaf");
            assert_eq!(given_up, 2);
            write_reserve(&path, &next).unwrap();
            drop(reserve);
            let mut later = reserve_signer_at(&pristine, &pk, &path, 2);
            assert_eq!((later.record().cursor(), later.record().budget_used()), (3, 3));
            let (sig, leaf) = later.sign(ReserveCharge::Marked, b"h=10 prevote").expect("the later process signs");
            assert_eq!((leaf, leaf_index(&sig)), (3, Some(3)), "leaf 2 is given up, never used");
            assert!(!later.took(2) && later.took(3));
            assert_eq!((later.record().budget_used(), later.record().marked_spent()), (3, 1));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The two cursors of one tree never meet. The reserve gives each of its leaves once, in
    /// order, across a change of the bottom tree, up to leaf 1,023, and then nothing for any
    /// charge, with its file left as it is. Every reserve signature verifies under the tree's
    /// key and carries the leaf the record gave. The main signer of the same tree, attached
    /// to the main state file of the tree's birth, signs from leaf 1,024 on, and none of its
    /// signatures passes the reserve's read-back. No leaf number appears twice.
    /// Caught mutant: a reserve bound of 1,025 (a 13th reserve signature, from leaf 1,024,
    /// the main signer's first leaf); a main state file born at leaf 1,023 (the main signer's
    /// first signature passes the reserve's read-back and its leaf is there twice).
    #[test]
    fn the_two_cursors_of_a_tree_never_meet() {
        on_big_stack(|| {
            let dir = reserve_dir("two_cursors");
            let (pristine, pk) = generate_consensus(&[62u8; 32]);
            let main = dir.join("consensus_state.bin");
            let path = dir.join(reserve_file_name(0));
            assert!(pristine.create_main_at_birth(&main).unwrap());
            let mut record = ReserveRecord::born_live(0, &pk.0);
            for _ in 0..28 {
                record = record.taken(ReserveCharge::Marked).expect("a leaf").1;
            }
            assert!(create_reserve(&path, &record).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 0);
            let mut leaves = std::collections::BTreeSet::new();

            let mut sign_next = |reserve: &mut ReserveSigner, expected: u64| {
                let msg = format!("a reserve signature from leaf {expected}");
                let (sig, leaf) = reserve.sign(ReserveCharge::Marked, msg.as_bytes()).expect("the reserve signs");
                assert!(verify(msg.as_bytes(), &sig, &pk), "leaf {expected} verifies");
                assert_eq!((leaf, leaf_index(&sig), reserve_leaf_of(&sig)), (expected, Some(expected), Some(expected)));
                assert_eq!(record_in(&path).cursor(), expected + 1, "the file stands behind leaf {expected}");
                assert!(leaves.insert(leaf), "leaf {leaf} twice");
            };
            // Across the first change of the bottom tree.
            for expected in 28..36u64 {
                sign_next(&mut reserve, expected);
            }
            // Up to the last leaf of the reserve.
            assert!(reserve.raise_to(1_020).unwrap());
            for expected in 1_020..1_024u64 {
                sign_next(&mut reserve, expected);
            }
            assert_eq!((reserve.record().cursor(), reserve.record().left()), (RESERVE_LEAVES, 0));

            // The reserve is spent: nothing for any charge, and the file is left as it is.
            let bytes = std::fs::read(&path).unwrap();
            for charge in [
                ReserveCharge::Marked,
                ReserveCharge::Standing,
                ReserveCharge::Repeat { lock: true },
                ReserveCharge::Repeat { lock: false },
            ] {
                assert_eq!(
                    reserve.sign(charge, b"one more"),
                    Err(ReserveSignRefusal::Record(ReserveRefusal::Spent)),
                    "{charge:?}"
                );
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(reserve.signatures_made(), 12);

            // The main signer of the same tree signs from the first leaf behind the reserve.
            let mut s = twin(&pristine);
            assert_eq!(s.attach_state(main.clone(), 0), AttachOutcome::Resumed { position: 1_024 });
            for position in 1_024..1_028u64 {
                let sig = s.sign(b"a main signature").expect("the main position signs");
                assert_eq!(leaf_index(&sig), Some(position));
                assert_eq!(reserve_leaf_of(&sig), None, "a main signature does not pass the reserve's read-back");
                assert!(leaves.insert(position), "leaf {position} twice");
            }
            assert_eq!(leaves.len(), 16);
            assert!(leaves.iter().take(12).all(|leaf| *leaf < RESERVE_LEAVES));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The key of a reserve is cut only from a tree as its key generation left it: a signer
    /// that has signed, that stands elsewhere or that is attached to a file, and a tree with
    /// no room for a reserve, give none. The cut key is printed without a byte of it. A
    /// signer of the reserve is built only over a LIVE record that carries this tree's key
    /// id: a pending record, a void one and another key's hand the key back. Building a
    /// signer writes nothing.
    /// Caught mutant: cut a key from a signer that has signed (the first assertion on a
    /// signer with a position fails); drop the status compare and the pending record gives a
    /// signer; drop the key-id compare and another key's record gives one.
    #[test]
    fn the_key_of_a_reserve_is_cut_from_a_newborn_tree_only_and_signs_only_over_a_live_record_of_that_tree() {
        on_big_stack(|| {
            let dir = reserve_dir("key");
            let (pristine, pk) = generate_consensus(&[63u8; 32]);
            let key = pristine.reserve_key(&pk.0).expect("a tree as its key generation left it");
            assert_eq!(key.key_id(), reserve_key_id(&pk.0));
            assert_eq!(format!("{key:?}"), "ReserveKey(..)");
            assert_eq!(pristine.used(), 0, "the signer itself is not changed");

            let mut signed = twin(&pristine);
            signed.sign(b"a signature").expect("sign");
            assert!(signed.reserve_key(&pk.0).is_none(), "a signer that has signed");
            assert!(placed(&pristine, 1).reserve_key(&pk.0).is_none(), "a signer that stands elsewhere");
            let mut attached = twin(&pristine);
            attached.attach_persistence(dir.join("consensus_state.bin")).unwrap();
            assert!(attached.reserve_key(&pk.0).is_none(), "a signer attached to a file");
            let (small, small_pk) = generate(&[64u8; 32]);
            assert!(small.reserve_key(&small_pk.0).is_none(), "a tree with no room for a reserve");

            let real = dir.join(reserve_file_name(0));
            let live = ReserveRecord::born_live(0, &pk.0);
            let pending = ReserveRecord::born_pending(0, &pk.0, [1u8; 32], b"certificate bytes").expect("pending");
            let others = [
                ("a pending record", pending),
                ("a void record", live.voided()),
                ("another key's record", ReserveRecord::born_live(0, &reserve_key(9))),
            ];
            for (case, record) in others {
                let key = pristine.reserve_key(&pk.0).expect("a key");
                assert!(key.signer(real.clone(), record).is_err(), "{case} gives no signer");
            }
            let reserve = key.signer(real.clone(), live.clone()).expect("a live record of this tree");
            assert_eq!((reserve.record(), reserve.path(), reserve.signatures_made()), (&live, real.as_path(), 0));
            assert!(names_in(&dir).is_empty(), "nothing was written");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The cursor of a reserve rises for leaves that are known to be spent, in its file
    /// first, and never falls: a raise to 14 puts 14 into the file and charges nothing; a
    /// raise to 14 again, to 3 and to 0 writes nothing; the next signature uses leaf 14. A
    /// leaf the cursor was raised over is not one this signer took. A raise past the end
    /// stops at the end of the reserve, where nothing is signed, and a signer built again
    /// from the file stands there too.
    /// Caught mutant: let the cursor fall to a lower target (the signature after the raise
    /// to 3 uses leaf 3); raise in memory only (the file reads 0 and a signer built again
    /// signs from leaf 0).
    #[test]
    fn the_cursor_of_a_reserve_rises_in_its_file_first_and_never_falls() {
        on_big_stack(|| {
            let dir = reserve_dir("raise");
            let path = dir.join(reserve_file_name(1));
            let (pristine, pk) = generate_consensus(&[65u8; 32]);
            assert!(create_reserve(&path, &ReserveRecord::born_live(1, &pk.0)).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 1);

            assert!(reserve.raise_to(14).unwrap());
            let in_file = record_in(&path);
            assert_eq!(in_file, *reserve.record());
            assert_eq!(
                (in_file.cursor(), in_file.budget_used(), in_file.marked_spent(), in_file.repeat_spent()),
                (14, 0, 0, 0),
                "a raise charges nothing"
            );
            let bytes = std::fs::read(&path).unwrap();
            for lower in [14u64, 3, 0] {
                assert!(!reserve.raise_to(lower).unwrap(), "a raise to {lower}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "a raise that is none writes nothing");

            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=4 prevote").expect("the reserve signs");
            assert!(verify(b"h=4 prevote", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig)), (14, Some(14)));
            assert!(reserve.took(14) && !reserve.took(5) && !reserve.took(13) && !reserve.took(15));
            assert!(!reserve.took(RESERVE_LEAVES) && !reserve.took(u64::MAX));

            assert!(reserve.raise_to(5_000).unwrap());
            assert_eq!(record_in(&path).cursor(), RESERVE_LEAVES);
            assert_eq!(
                reserve.sign(ReserveCharge::Marked, b"h=5 prevote"),
                Err(ReserveSignRefusal::Record(ReserveRefusal::Spent))
            );
            let again = reserve_signer_at(&pristine, &pk, &path, 1);
            assert_eq!((again.record().cursor(), again.record().left()), (RESERVE_LEAVES, 0));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The budget at its end, and the one release. With 768 leaves charged a signature for a
    /// standing chain is refused before anything is written or signed, and a marked value
    /// is still signed. The release moves 64 kept leaves to the budget, in the file first:
    /// the next signature for a standing chain is made. A second release is refused and
    /// writes nothing, also by a signer built again from the file, which goes on at the
    /// file's cursor.
    /// Caught mutant: release in memory only (the signer built again releases a second
    /// time); charge a marked value to the budget (it is refused at 768).
    #[test]
    fn the_release_of_a_reserve_is_made_once_and_holds_for_a_signer_built_again_from_its_file() {
        on_big_stack(|| {
            let dir = reserve_dir("release");
            let path = dir.join(reserve_file_name(0));
            let (pristine, pk) = generate_consensus(&[66u8; 32]);
            let mut record = ReserveRecord::born_live(0, &pk.0);
            for _ in 0..RESERVE_BUDGET {
                record = record.taken(ReserveCharge::Standing).expect("a budget leaf").1;
            }
            assert!(create_reserve(&path, &record).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 0);
            let bytes = std::fs::read(&path).unwrap();

            assert_eq!(
                reserve.sign(ReserveCharge::Standing, b"h=7 prevote"),
                Err(ReserveSignRefusal::Record(ReserveRefusal::BudgetSpent))
            );
            assert_eq!(
                reserve.sign(ReserveCharge::Repeat { lock: false }, b"h=7 prevote"),
                Err(ReserveSignRefusal::Record(ReserveRefusal::BudgetSpent))
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "a refusal of the record writes nothing");
            assert_eq!(reserve.signatures_made(), 0);
            let (sig, leaf) = reserve.sign(ReserveCharge::Marked, b"h=7 marked prevote").expect("a marked value signs");
            assert_eq!((leaf, leaf_index(&sig)), (768, Some(768)));

            reserve.release().expect("the one release");
            assert!(record_in(&path).is_released());
            assert_eq!((reserve.record().budget_limit(), reserve.record().budget_used()), (832, 768));
            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=7 prevote").expect("the budget is open again");
            assert!(verify(b"h=7 prevote", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig)), (769, Some(769)));

            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(reserve.release(), Err(ReserveSignRefusal::Record(ReserveRefusal::Released)));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            drop(reserve);
            let mut again = reserve_signer_at(&pristine, &pk, &path, 0);
            assert!(again.record().is_released());
            assert_eq!(again.release(), Err(ReserveSignRefusal::Record(ReserveRefusal::Released)));
            let (sig, leaf) = again.sign(ReserveCharge::Standing, b"h=8 prevote").expect("the later signer signs");
            assert_eq!((leaf, leaf_index(&sig)), (770, Some(770)), "above every leaf the signer before it used");
            assert_eq!(again.record().budget_used(), 770);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The kept leaves have a floor. A cursor that was raised over 30 leaves leaves the
    /// budget 738: the charge that would leave fewer leaves than are kept is refused, with
    /// the leaves that are left and the leaves that are kept, although the budget is not
    /// spent, and `budget_left` reads 0 from then on. A lock is still repeated, from the
    /// kept leaves and counted as a lock repeat, and a marked value is still signed; each
    /// lowers the kept floor with the leaves that are left, so the budget stays closed. The
    /// kept leaves then serve all 64 lock repeats and marked values to the last leaf. The
    /// release lowers the floor by 64 and opens the budget for exactly that many leaves. A
    /// raise after the budget has ended lowers nothing below 0.
    /// Caught mutant: no floor (768 leaves are charged and 226 are left for the kept
    /// part); a floor that ignores the marked leaves and the lock repeats (the kept leaves
    /// do not reach the last leaf's count); a lock repeat charged to a closed budget.
    #[test]
    fn the_kept_leaves_have_a_floor_and_the_budget_ends_where_only_they_are_left() {
        let key = reserve_key(1);
        let fresh = ReserveRecord::born_live(3, &key);
        assert_eq!((fresh.kept(), fresh.budget_left()), (256, 768));
        let mut record = fresh.raised_to(30).expect("a raise over 30 leaves");
        assert_eq!((record.kept(), record.left(), record.budget_left()), (256, 994, 738));

        let mut charged = 0u64;
        let refusal = loop {
            match record.taken(ReserveCharge::Standing) {
                Ok((leaf, next)) => {
                    assert_eq!(leaf, 30 + charged);
                    charged += 1;
                    assert_eq!(next.budget_left(), 738 - charged, "after {charged} charges");
                    record = next;
                }
                Err(why) => break why,
            }
        };
        assert_eq!(charged, 738, "the raise came out of the budget's side");
        assert_eq!(refusal, ReserveRefusal::KeptLeaves { left: 256, kept: 256 });
        assert!(refusal.to_string().contains("256 leaves left"), "{refusal}");
        assert_eq!(
            (record.cursor(), record.left(), record.kept(), record.budget_used(), record.budget_left()),
            (768, 256, 256, 738, 0)
        );
        let closed = record.clone();
        assert_eq!(
            record.taken(ReserveCharge::Repeat { lock: false }),
            Err(ReserveRefusal::KeptLeaves { left: 256, kept: 256 })
        );
        assert_eq!(record, closed, "a refusal changes nothing");

        // A lock repeat and a marked value are taken from the kept leaves.
        let (leaf, locked) = record.taken(ReserveCharge::Repeat { lock: true }).expect("a lock repeat");
        assert_eq!(
            (leaf, locked.budget_used(), locked.lock_repeats(), locked.repeat_spent(), locked.kept(), locked.left()),
            (768, 738, 1, 1, 255, 255)
        );
        assert_reads_back(&locked);
        let (leaf, marked) = locked.taken(ReserveCharge::Marked).expect("a marked value");
        assert_eq!((leaf, marked.marked_spent(), marked.kept(), marked.left(), marked.budget_left()), (769, 1, 254, 254, 0));
        assert_eq!(marked.taken(ReserveCharge::Standing), Err(ReserveRefusal::KeptLeaves { left: 254, kept: 254 }));
        assert_reads_back(&marked);

        // The kept leaves serve every lock repeat and marked values to the last leaf.
        let mut record = marked;
        for _ in 1..RESERVE_LOCK_REPEATS {
            record = record.taken(ReserveCharge::Repeat { lock: true }).expect("a lock repeat").1;
        }
        assert_eq!(record.taken(ReserveCharge::Repeat { lock: true }), Err(ReserveRefusal::LockRepeatsSpent));
        let mut marked_leaves = 1u64;
        while record.cursor() < RESERVE_LEAVES {
            record = record.taken(ReserveCharge::Marked).expect("a marked value, to the last leaf").1;
            marked_leaves += 1;
        }
        assert_eq!((record.lock_repeats(), marked_leaves), (64, 192), "all 256 kept leaves went to what they are kept for");
        assert_eq!((record.kept(), record.budget_used(), record.budget_left()), (0, 738, 0));
        assert_reads_back(&record);

        // The release lowers the floor by 64: the budget opens for exactly 64 leaves.
        let released = closed.with_release().expect("256 leaves are left");
        assert_eq!((released.kept(), released.budget_limit(), released.budget_left()), (192, 832, 64));
        let mut record = released;
        for n in 0..RESERVE_RELEASE {
            let (leaf, next) = record.taken(ReserveCharge::Standing).expect("a released leaf");
            assert_eq!(leaf, 768 + n);
            record = next;
        }
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::KeptLeaves { left: 192, kept: 192 }));
        assert_eq!((record.budget_used(), record.budget_left(), record.left()), (802, 0, 192));
        assert_reads_back(&record);

        // A raise after the budget has ended: nothing is left for the budget, never less.
        let raised = closed.raised_to(800).expect("a raise");
        assert_eq!((raised.left(), raised.kept(), raised.budget_left()), (224, 256, 0));
        assert_eq!(raised.taken(ReserveCharge::Standing), Err(ReserveRefusal::KeptLeaves { left: 224, kept: 256 }));
        // A spent budget is still answered as spent.
        let mut record = fresh.clone();
        for _ in 0..RESERVE_BUDGET {
            record = record.taken(ReserveCharge::Standing).expect("budget is left").1;
        }
        assert_eq!(record.taken(ReserveCharge::Standing), Err(ReserveRefusal::BudgetSpent));
    }

    /// The release is refused, and stays to be made, while fewer than 64 leaves are left:
    /// with 63, 24 and no leaf left the record answers the leaves that are left and is not
    /// released; with exactly 64 left the release is made. A release that was made is
    /// answered as made, whatever is left. Through the signer the refusal writes nothing:
    /// the reserve file is byte for byte what it was and holds no release.
    /// Caught mutant: release whatever is left (the flag is set with 24 leaves left); a
    /// bound of 63 or 65.
    #[test]
    fn the_release_is_refused_and_stays_to_be_made_while_fewer_than_sixty_four_leaves_are_left() {
        on_big_stack(|| {
            let key = reserve_key(1);
            let fresh = ReserveRecord::born_live(3, &key);
            for (cursor, left) in [(961u64, 63u64), (1_000, 24), (1_024, 0)] {
                let record = fresh.raised_to(cursor).expect("a raise");
                assert_eq!(record.with_release(), Err(ReserveRefusal::TooFewLeft { left }), "{left} leaves left");
                assert!(!record.is_released());
            }
            let text = ReserveRefusal::TooFewLeft { left: 24 }.to_string();
            assert!(text.contains("24 leaves left") && text.contains("stays to be made"), "{text}");
            let released = fresh.raised_to(960).expect("a raise").with_release().expect("64 leaves are left");
            assert!(released.is_released());
            assert_eq!(released.raised_to(1_000).expect("a raise").with_release(), Err(ReserveRefusal::Released));

            // Through the signer: nothing is written, and the release is not made.
            let dir = reserve_dir("release_refused");
            let path = dir.join(reserve_file_name(0));
            let (pristine, pk) = generate_consensus(&[69u8; 32]);
            let record = ReserveRecord::born_live(0, &pk.0).raised_to(1_000).expect("a raise");
            assert!(create_reserve(&path, &record).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 0);
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(
                reserve.release(),
                Err(ReserveSignRefusal::Record(ReserveRefusal::TooFewLeft { left: 24 }))
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "the refusal writes nothing");
            assert!(!reserve.record().is_released() && !record_in(&path).is_released());
            assert_eq!(names_in(&dir), vec![reserve_file_name(0)]);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The key state of a reserve is opened at the leaf before the reserve file says that
    /// the leaf is taken. While it does not open, a request ends with nothing written, the
    /// cursor where it was and the leaf not taken, and the failure is counted. When it opens
    /// again the leaf of the refused requests signs, once, and the count starts anew. After
    /// three failures in a row the signer takes no further leaf, for any charge, also when
    /// the key state would open again: one line is handed out once, the reserve file is byte
    /// for byte what it was, and a raise of the cursor still goes through. Once the row is
    /// cleared the next request signs with the next leaf, and a signer built again from the
    /// file starts with no failure.
    /// Caught mutant: open the key state after the write (the file moves at a failed open);
    /// a row of four (the fourth request is still tried); no end of the row at a signature
    /// (two failures, a signature and one failure stop the signer).
    #[test]
    fn a_key_state_that_does_not_open_spends_no_reserve_leaf_and_three_failures_in_a_row_stop_the_taking_of_leaves() {
        on_big_stack(|| {
            let dir = reserve_dir("key_state");
            let path = dir.join(reserve_file_name(0));
            let (pristine, pk) = generate_consensus(&[68u8; 32]);
            assert!(create_reserve(&path, &ReserveRecord::born_live(0, &pk.0)).unwrap());
            let mut reserve = reserve_signer_at(&pristine, &pk, &path, 0);
            let (_, leaf) = reserve.sign(ReserveCharge::Standing, b"h=1 prevote").expect("the reserve signs");
            assert_eq!((leaf, reserve.key_failures(), reserve.is_key_held()), (0, 0, false));
            // A raise drops the kept session, so the next signature opens the key state anew.
            assert!(reserve.raise_to(5).unwrap());

            // The key state does not open: it is one byte short.
            let bytes = std::fs::read(&path).unwrap();
            let last = reserve.key.state.pop().expect("a key state");
            for failure in 1..=2u32 {
                assert_eq!(
                    reserve.sign(ReserveCharge::Standing, b"h=1 precommit"),
                    Err(ReserveSignRefusal::Record(ReserveRefusal::KeyNotOpened { leaf: 5 })),
                    "failure {failure}"
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes, "failure {failure}: nothing is written");
                assert_eq!((reserve.record().cursor(), reserve.took(5)), (5, false), "failure {failure}");
                assert_eq!((reserve.key_failures(), reserve.is_key_held()), (failure, false));
                assert!(reserve.take_key_report().is_none(), "failure {failure}: no line yet");
            }
            assert_eq!(reserve.signatures_made(), 1);

            // It opens again: the leaf of the refused requests signs, and the row ends.
            reserve.key.state.push(last);
            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=1 precommit").expect("the key state opens");
            assert!(verify(b"h=1 precommit", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig)), (5, Some(5)), "the leaf of the refused requests, used once");
            assert_eq!((reserve.key_failures(), record_in(&path).cursor()), (0, 6));

            // Three failures in a row.
            assert!(reserve.raise_to(10).unwrap());
            let bytes = std::fs::read(&path).unwrap();
            let last = reserve.key.state.pop().expect("a key state");
            for _ in 0..RESERVE_KEY_FAILURES {
                assert!(!reserve.is_key_held());
                assert_eq!(
                    reserve.sign(ReserveCharge::Standing, b"h=2 prevote"),
                    Err(ReserveSignRefusal::Record(ReserveRefusal::KeyNotOpened { leaf: 10 }))
                );
            }
            assert_eq!((reserve.key_failures(), reserve.is_key_held()), (3, true));
            let report = reserve.take_key_report().expect("one line for the caller");
            for needle in ["failed 3 times in a row", "leaf 10", "no further reserve leaf is tried"] {
                assert!(report.contains(needle), "`{needle}` missing from: {report}");
            }
            assert!(report.contains(&path.display().to_string()), "{report}");
            assert!(reserve.take_key_report().is_none(), "handed out once");

            // No further leaf is tried, also when the key state would open again.
            reserve.key.state.push(last);
            for charge in [ReserveCharge::Standing, ReserveCharge::Marked, ReserveCharge::Repeat { lock: true }] {
                assert_eq!(
                    reserve.sign(charge, b"h=2 prevote"),
                    Err(ReserveSignRefusal::Record(ReserveRefusal::KeyHeld { failures: 3 })),
                    "{charge:?}"
                );
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "no leaf was spent by any of them");
            assert_eq!((reserve.signatures_made(), reserve.record().cursor()), (2, 10));
            assert!(reserve.take_key_report().is_none(), "no second line");
            assert!(reserve.raise_to(12).unwrap(), "a raise is not held");

            // The row is cleared: the next leaf signs.
            reserve.clear_key_failures();
            assert_eq!((reserve.key_failures(), reserve.is_key_held()), (0, false));
            let (sig, leaf) = reserve.sign(ReserveCharge::Standing, b"h=2 prevote").expect("the row is cleared");
            assert!(verify(b"h=2 prevote", &sig, &pk));
            assert_eq!((leaf, leaf_index(&sig)), (12, Some(12)));

            // A signer built again from the file starts with no failure.
            drop(reserve);
            let again = reserve_signer_at(&pristine, &pk, &path, 0);
            assert_eq!((again.key_failures(), again.is_key_held(), again.record().cursor()), (0, false, 13));
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The read-back of a reserve signature passes a signature only when its leaf lies inside
    /// the reserve: signatures from positions 0, 31 and 1,023 pass with their leaf, and
    /// signatures from 1,024, 1,025 and the last leaf of the key do not, like bytes that are
    /// no signature.
    /// Caught mutant: a bound of 1,025 (the signature from 1,024 passes); no bound at all.
    #[test]
    fn only_a_signature_from_a_leaf_inside_the_reserve_passes_the_read_back() {
        on_big_stack(|| {
            let (pristine, pk) = generate_consensus(&[67u8; 32]);
            for (position, inside) in [
                (0u64, true),
                (31, true),
                (1_023, true),
                (1_024, false),
                (1_025, false),
                (CONSENSUS_CAPACITY - 1, false),
            ] {
                let mut s = placed(&pristine, position);
                let sig = sign_from(&mut s, position, &pk);
                assert_eq!(leaf_index(&sig), Some(position));
                assert_eq!(reserve_leaf_of(&sig), inside.then_some(position), "a signature from position {position}");
            }
            assert_eq!(reserve_leaf_of(&[]), None);
            assert_eq!(reserve_leaf_of(&vec![0u8; CONSENSUS_SIG_LEN]), None);
        });
    }
}
