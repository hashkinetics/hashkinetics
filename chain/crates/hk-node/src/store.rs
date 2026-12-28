//! NodeStore — P3.0/WS-B persistence: block log + node snapshots + mempool WAL.
//!
//! Design (docs/P3-BUILD-PLAN.md WS-B):
//! - **Block log**: one bincode file per committed height under `<home>/blocks/`
//!   (`b{height:012}.bin`), written atomically AFTER the block fully applied. Each
//!   entry carries the raw batch bytes + the commit certificate (the sync codec's
//!   DTO) + this node's aggregate verdict, so replay reproduces the exact same
//!   receipts WITHOUT needing a prover connection.
//! - **Snapshot**: every [`SNAPSHOT_EVERY`] blocks, the full node image
//!   (`snapshot4.bin` since P6; `snapshot3.bin`/`snapshot2.bin`/`snapshot.bin` are read for in-place upgrades —
//!   the file name is the format version): Σ (via `hk_state::StateSnapshot`), the pool-note index,
//!   receipts, mempool, validator set + rotation epochs, and the app_hash the image
//!   must recompute to. Restore REFUSES to run on a commitment mismatch — the same
//!   posture as the vk pins.
//! - **Mempool WAL** (`mempool.wal`): length-prefixed bincode frames appended on RPC
//!   admission, truncated at every snapshot. A torn tail (crash mid-append) is
//!   tolerated: frames stop at the first undecodable entry.
//!
//! Restart = load snapshot (if any) → replay newer block files through the SAME
//! commit path → identical C(Σ) by construction (proven at the state layer by
//! `snapshot_roundtrip_identical_commitment_and_keeps_running`; proven at the
//! process layer by the crash-kill devnet demo).
//!
//! Durability notes (honest): block/segment/snapshot/index writes go through
//! `hk_crypto::fsutil::write_atomic` (tmp + fsync + rename + directory fsync — the same
//! routine as the signer state since R17, reported 2026-10-06; until then this file's own
//! copy stopped at the rename, so a power loss right after a write could bring the previous
//! file back — R16 had fixed the signer only); WAL appends are fsynced per admission
//! since H6 (v0.13.2, `HK_WAL_FSYNC=0` to trade that for throughput on benches).
//!
//! **C2.8 (v0.16.0) — segmented block log + retention.** One file per height forever
//! meant ~30k new files a day on testnet-1 (75k after three days). The hot tail keeps
//! the per-height atomic write (crash-safe, simple); once a run of [`SEGMENT_SPAN`]
//! heights lies entirely at-or-below the latest snapshot it is **compacted** into one
//! segment file `blocks/seg{id:09}.hkb`:
//!
//! ```text
//! "HKS1" | frame* | index[SPAN] u64 LE offsets (0 = absent) | u64 LE index_offset | "HKS1"
//! frame  = u32 LE len | bincode(StoredBlock)
//! ```
//!
//! A lookup is three small reads (trailer → index slot → frame); a listing is one
//! 8 KB index per segment instead of one directory entry per height. Compaction is
//! crash-safe: the segment is written tmp+fsync+rename FIRST, the per-height files
//! are deleted AFTER, and a reader always prefers the per-height file while both
//! exist (identical bytes). A crash between the two steps leaves duplicates that the
//! next compaction pass simply finishes deleting. Existing nodes migrate in the
//! background at startup (the `hk-compact` thread), oldest segment first.
//!
//! **How a span is packed.** The segment is written as a stream, one frame in memory at a
//! time, into `seg{id:09}.tmp`, with exactly the bytes of the layout above. Each source is
//! decoded before it is written, and the temp file is read back whole (both magics, every
//! slot's frame header, frames in slot order from the magic to the index, the heights that
//! were to be written) BEFORE it is renamed; after the rename only per-height files are
//! deleted, and only those the segment holds. The temp file is removed on every way out
//! that is not the rename. A span without a block writes no file.
//!
//! A per-height file that arrives for a span that already is a segment is merged: the
//! segment is rebuilt from its own frames plus the file, through the same steps. While a
//! per-height file and a segment slot both hold a height, the file is the copy that is
//! served, and a rebuild keeps that copy.
//!
//! **The packing guard.** A packing writes its whole temp file before it frees a byte, so
//! it starts only if the free space of the block directory, less the temp file's size,
//! stays at or above the floor the node sets plus a margin for the blocks decided
//! meanwhile, and never while the node says that the block disk reads low
//! ([`packing_guard`]). A span the guard sets aside keeps its per-height files (a block
//! file stays beside its segment); it says so in one line and counts in
//! [`NodeStore::packings_skipped`], and a low spell says and counts once however many
//! passes it lasts. A span set aside for room is tried again when the block disk shows
//! the room or stops reading low, and at the next start. Free space has ONE reader,
//! [`NodeStore::free_space`]. Each packing pass also counts the block files that stand
//! beside a segment of their span ([`NodeStore::late_files`]).
//!
//! **Retention** (`HK_RETAIN_BLOCKS=N`, default 0 = keep everything): whole segments
//! whose every height is older than `tip - N` are deleted at snapshot time. A pruned
//! node serves value-sync only from its first kept height (`hk_chainInfo.history.disk_from`
//! moves up) — voters and the public gateway keep everything; the knob exists for
//! disk-constrained observers, and the honest cost is documented where it is set.
//!
//! **Held blocks.** A decided block that the block directory does not take is held in
//! `<home>/blocks-held/` (made at the first hold, its entry in the home synced), as the
//! same record under the same name, written atomically ([`NodeStore::hold_block`]). The
//! held bytes stay at or under a cap and every hold leaves the home its free floor
//! ([`hold_guard`]). A read asks the per-height file, then the segment, then the held
//! copy, and a read error of the first two does not keep the held copy from being
//! served. A held file that is not the block of its height is renamed aside and counts
//! as absent: it is never an error. The drain ([`NodeStore::drain_held`]) moves held
//! blocks into the block log, lowest first; it writes no height the log holds and
//! removes a held copy only after its block file is durable. It writes through a temp
//! name of its own (`b{height:012}.drain.tmp`), and at the end of every pass the held
//! blocks are counted from a listing of the directory ([`NodeStore::held_listing`]).
//!
//! **State images at a start.** The candidates (`snapshot4.bin`, `snapshot4.prev.bin`,
//! the three older formats) are read one at a time ([`NodeStore::snapshot_candidates`],
//! [`NodeStore::read_snapshot_candidate`]). A candidate is renamed aside only by a call
//! that names the image the node has installed
//! ([`NodeStore::set_failed_snapshots_aside`]), and `snapshot4.bin` is never renamed.
//! The kept previous image is a whole, synced copy made before the next image takes the
//! name ([`NodeStore::keep_previous_snapshot`]). After a start that did not run on the file
//! under the newest image's name ([`NodeStore::set_newest_image_not_used`]) no such copy is
//! made until this process has written an image, and the first image write copies that
//! file to `snapshot4.bin.failed` before it takes the name. A block of the replay is read from one
//! source after the other, and a per-height file the node does not take is passed over
//! without a rename ([`NodeStore::read_block_behind_its_file`]).
//!
//! **The pool log's lock.** An append and a reset of `mempool.wal` take one small lock of
//! the store. A reset writes the bytes its caller built, followed by every frame that was
//! appended since the reset was begun, under that lock alone
//! ([`NodeStore::wal_reset_begin`]).

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use eyre::{Result, WrapErr as _};
use serde::{Deserialize, Serialize};

use hk_consensus::{HkAddress, HkPub};
// R17 (reported 2026-10-06): the durable atomic write (tmp + fsync + rename + fsync(dir))
// is the one shared helper; this file's own copy had never received R16's directory fsync.
use hk_crypto::fsutil::{sync_parent_dir, write_atomic, write_atomic_with};
use hk_primitives::H256;
use hk_state::tx::SignedTx;
use hk_state::StateSnapshot;

use crate::codec::RawCommitCertificate;

/// Snapshot cadence in blocks. Replay-after-crash is bounded by this many blocks
/// (plus the WAL); small enough that restart is instant on devnet, big enough that
/// the per-block cost is the cheap block-log append, not the full image.
pub const SNAPSHOT_EVERY: u64 = 16;

/// C2.8: heights per block-log segment. 1,024 × ~2–50 KB ≈ a few MB per file;
/// segment id = height / SPAN.
pub const SEGMENT_SPAN: u64 = 1024;
const SEGMENT_MAGIC: &[u8; 4] = b"HKS1";
const SEGMENT_TRAILER: usize = 8 + 4;
const SEGMENT_INDEX_BYTES: usize = (SEGMENT_SPAN as usize) * 8;

/// One committed block, exactly as this node accepted it.
#[derive(Serialize, Deserialize)]
pub struct StoredBlock {
    pub height: u64,
    /// Raw batch bytes (the decided `HkValue`'s `txs`; the value id is their hash).
    pub value_bytes: Vec<u8>,
    /// Commit certificate — same DTO the sync codec uses on the wire.
    pub certificate: RawCommitCertificate,
    /// This node's live verdict on the batch's aggregate STARK (true = verified,
    /// coverage installed). Replay reuses the verdict instead of re-proving: the
    /// certificate pins the batch, the parent-hash chain pins the outcome, and an
    /// invalid-aggregate block must reject its proof-less txs on replay too.
    pub agg_valid: bool,
}

/// S2 (v0.16.0): the node-local search index on disk — a restart resumes indexing
/// above `through_height` instead of re-reading the whole block log. Never part of
/// C(Σ); derivable by anyone from the blocks.
#[derive(Serialize, Deserialize, Default)]
pub struct PersistedIndex {
    pub through_height: u64,
    /// txid → (height, index-in-block)
    pub tx: Vec<([u8; 32], u64, u32)>,
    /// account → its transactions (as sender or counterparty), commit order; the kind
    /// is the same name `hk_getTx` reports.
    pub acct: Vec<(hk_primitives::AccountId, Vec<([u8; 32], u64, String)>)>,
}

/// Validator entry, address preserved verbatim (it is derived from the GENESIS
/// operational key and never recomputed across rotations — recomputing it from a
/// rotated key would corrupt the set).
#[derive(Serialize, Deserialize)]
pub struct ValidatorDto {
    pub address: HkAddress,
    pub root_pk: Vec<u8>,
    pub public_key: HkPub,
    pub epoch: u64,
    pub voting_power: u64,
}

/// The full persistent node image at a height.
#[derive(Serialize, Deserialize)]
pub struct NodeSnapshot {
    /// C(Σ) at `height`. Restore recomputes and MUST match — refuse-on-mismatch.
    pub app_hash: [u8; 32],
    pub height: u64,
    pub state: StateSnapshot,
    /// Node-level indexes (derivable by replaying from genesis; snapshotted so a
    /// restart doesn't break wallets mid-scan).
    pub pool_notes: Vec<(H256, Vec<u8>)>,
    pub receipts: Vec<([u8; 32], String)>,
    pub mempool: Vec<SignedTx>,
    pub validators: Vec<ValidatorDto>,
    pub current_epoch: u64,
    pub highest_issued_epoch: u64,
    /// P6 (snapshot format v4 — `snapshot4.bin`): the leaf feed of every ADDITIONAL
    /// per-asset pool (the legacy pool's stays in `pool_notes`). bincode is positional:
    /// this MUST stay the last field; `snapshot3.bin` is read through a v3 mirror.
    pub pool_notes_by_asset: std::collections::BTreeMap<hk_primitives::AssetId, Vec<(H256, Vec<u8>)>>,
}

/// P6/v0.19: pre-multi-pool `StateSnapshot` layout (v3: has `assets`, no `pools`) —
/// read-only mirror for `snapshot3.bin`. Pools restore EMPTY from a v3 file; on a chain
/// that already had a second-asset pool the recomputed commitment then differs from
/// the recorded one and restore refuses (resync from genesis) — never a silent
/// divergence. New snapshots are written as `snapshot4.bin`.
#[cfg_attr(test, derive(Serialize))]
#[derive(Deserialize)]
struct V3StateSnapshot {
    pub height: u64,
    pub time: hk_primitives::Timestamp,
    pub accounts: std::collections::BTreeMap<hk_primitives::AccountId, hk_state::Account>,
    pub balances:
        std::collections::BTreeMap<(hk_primitives::AccountId, hk_primitives::AssetId), hk_primitives::Amount>,
    pub mandates: hk_mandate::MandateTree,
    pub root_funding: std::collections::BTreeMap<hk_primitives::MandateId, hk_primitives::AccountId>,
    pub channels: std::collections::BTreeMap<hk_primitives::ChannelId, hk_state::Channel>,
    pub pool: hk_state::pool::PoolState,
    pub fees_burned: hk_primitives::Amount,
    pub assets: std::collections::BTreeMap<hk_primitives::AssetId, hk_state::assets::AssetInfo>,
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Deserialize)]
struct V3NodeSnapshot {
    pub app_hash: [u8; 32],
    pub height: u64,
    pub state: V3StateSnapshot,
    pub pool_notes: Vec<(H256, Vec<u8>)>,
    pub receipts: Vec<([u8; 32], String)>,
    pub mempool: Vec<SignedTx>,
    pub validators: Vec<ValidatorDto>,
    pub current_epoch: u64,
    pub highest_issued_epoch: u64,
}

impl From<V3NodeSnapshot> for NodeSnapshot {
    fn from(l: V3NodeSnapshot) -> Self {
        NodeSnapshot {
            app_hash: l.app_hash,
            height: l.height,
            state: StateSnapshot {
                height: l.state.height,
                time: l.state.time,
                accounts: l.state.accounts,
                balances: l.state.balances,
                mandates: l.state.mandates,
                root_funding: l.state.root_funding,
                channels: l.state.channels,
                pool: l.state.pool,
                fees_burned: l.state.fees_burned,
                assets: l.state.assets,
                pools: std::collections::BTreeMap::new(), // pre-P6 history by definition
            },
            pool_notes: l.pool_notes,
            receipts: l.receipts,
            mempool: l.mempool,
            validators: l.validators,
            current_epoch: l.current_epoch,
            highest_issued_epoch: l.highest_issued_epoch,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        }
    }
}

/// U4/v0.12: pre-fee `StateSnapshot` layout (no `fees_burned`) — read-only mirror
/// so a node upgrading in place restores its existing `snapshot.bin` instead of
/// replaying from genesis. New snapshots are written as `snapshot2.bin` (bincode is
/// positional — appending a field silently breaks old bytes, so the FILENAME is the
/// version tag).
#[derive(Deserialize)]
struct LegacyStateSnapshot {
    pub height: u64,
    pub time: hk_primitives::Timestamp,
    pub accounts: std::collections::BTreeMap<hk_primitives::AccountId, hk_state::Account>,
    pub balances:
        std::collections::BTreeMap<(hk_primitives::AccountId, hk_primitives::AssetId), hk_primitives::Amount>,
    pub mandates: hk_mandate::MandateTree,
    pub root_funding: std::collections::BTreeMap<hk_primitives::MandateId, hk_primitives::AccountId>,
    pub channels: std::collections::BTreeMap<hk_primitives::ChannelId, hk_state::Channel>,
    pub pool: hk_state::pool::PoolState,
}

/// X1/v0.15: pre-registry `StateSnapshot` layout (v2: has `fees_burned`, no `assets`) —
/// read-only mirror for `snapshot2.bin`. The registry restores EMPTY from a v2 file;
/// on a network whose genesis registers assets the recomputed commitment then
/// differs from the recorded one and restore refuses (resync from genesis) — never
/// a silent divergence. New snapshots are written as `snapshot3.bin`.
#[derive(Deserialize)]
struct V2StateSnapshot {
    pub height: u64,
    pub time: hk_primitives::Timestamp,
    pub accounts: std::collections::BTreeMap<hk_primitives::AccountId, hk_state::Account>,
    pub balances:
        std::collections::BTreeMap<(hk_primitives::AccountId, hk_primitives::AssetId), hk_primitives::Amount>,
    pub mandates: hk_mandate::MandateTree,
    pub root_funding: std::collections::BTreeMap<hk_primitives::MandateId, hk_primitives::AccountId>,
    pub channels: std::collections::BTreeMap<hk_primitives::ChannelId, hk_state::Channel>,
    pub pool: hk_state::pool::PoolState,
    pub fees_burned: hk_primitives::Amount,
}

#[derive(Deserialize)]
struct V2NodeSnapshot {
    pub app_hash: [u8; 32],
    pub height: u64,
    pub state: V2StateSnapshot,
    pub pool_notes: Vec<(H256, Vec<u8>)>,
    pub receipts: Vec<([u8; 32], String)>,
    pub mempool: Vec<SignedTx>,
    pub validators: Vec<ValidatorDto>,
    pub current_epoch: u64,
    pub highest_issued_epoch: u64,
}

impl From<V2NodeSnapshot> for NodeSnapshot {
    fn from(l: V2NodeSnapshot) -> Self {
        NodeSnapshot {
            app_hash: l.app_hash,
            height: l.height,
            state: StateSnapshot {
                height: l.state.height,
                time: l.state.time,
                accounts: l.state.accounts,
                balances: l.state.balances,
                mandates: l.state.mandates,
                root_funding: l.state.root_funding,
                channels: l.state.channels,
                pool: l.state.pool,
                fees_burned: l.state.fees_burned,
                assets: std::collections::BTreeMap::new(), // pre-registry history by definition
                pools: std::collections::BTreeMap::new(),
            },
            pool_notes: l.pool_notes,
            receipts: l.receipts,
            mempool: l.mempool,
            validators: l.validators,
            current_epoch: l.current_epoch,
            highest_issued_epoch: l.highest_issued_epoch,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Deserialize)]
struct LegacyNodeSnapshot {
    pub app_hash: [u8; 32],
    pub height: u64,
    pub state: LegacyStateSnapshot,
    pub pool_notes: Vec<(H256, Vec<u8>)>,
    pub receipts: Vec<([u8; 32], String)>,
    pub mempool: Vec<SignedTx>,
    pub validators: Vec<ValidatorDto>,
    pub current_epoch: u64,
    pub highest_issued_epoch: u64,
}

impl From<LegacyNodeSnapshot> for NodeSnapshot {
    fn from(l: LegacyNodeSnapshot) -> Self {
        NodeSnapshot {
            app_hash: l.app_hash,
            height: l.height,
            state: StateSnapshot {
                height: l.state.height,
                time: l.state.time,
                accounts: l.state.accounts,
                balances: l.state.balances,
                mandates: l.state.mandates,
                root_funding: l.state.root_funding,
                channels: l.state.channels,
                pool: l.state.pool,
                fees_burned: 0, // pre-fee history by definition
                assets: std::collections::BTreeMap::new(),
                pools: std::collections::BTreeMap::new(),
            },
            pool_notes: l.pool_notes,
            receipts: l.receipts,
            mempool: l.mempool,
            validators: l.validators,
            current_epoch: l.current_epoch,
            highest_issued_epoch: l.highest_issued_epoch,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        }
    }
}

/// The least margin the packing guard keeps free for the blocks that are decided while
/// a span is packed ([`packing_margin`]).
pub const PACK_MARGIN_MIN_BYTES: u64 = 64 << 20;

/// The write buffer of a packing. A frame larger than this goes to the file directly, so
/// a packing never holds more than one block and this buffer.
const PACK_BUFFER_BYTES: usize = 256 << 10;

/// Free room on one file system. `None` = unknown, and an unknown number never counts
/// as low: it refuses no packing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSpace {
    /// Bytes an unprivileged writer may still use.
    pub bytes: Option<u64>,
    /// File entries (inodes) an unprivileged writer may still make. Unknown on a file
    /// system that counts none.
    pub file_entries: Option<u64>,
}

impl FreeSpace {
    /// Nothing is known: the answer off Unix, and wherever the file system does not say.
    pub const UNKNOWN: FreeSpace = FreeSpace { bytes: None, file_entries: None };

    /// The same read with `bytes` more free bytes. An unknown count stays unknown.
    fn adding_back(self, bytes: u64) -> FreeSpace {
        FreeSpace { bytes: self.bytes.map(|free| free.saturating_add(bytes)), ..self }
    }
}

/// What [`NodeStore::free_space`] asks for the block directory. The node uses
/// [`system_free_space`]; a test injects its own numbers
/// ([`NodeStore::set_free_space_reader`]).
pub type FreeSpaceReader = dyn Fn(&Path) -> FreeSpace + Send + Sync;

/// Free room on the file system that holds `dir`, as an unprivileged writer sees it
/// (`f_bavail × f_frsize` bytes, `f_favail` file entries). [`FreeSpace::UNKNOWN`] off
/// Unix and when the file system does not answer; the file entries are unknown on a file
/// system that reports no entry count at all.
pub fn system_free_space(dir: &Path) -> FreeSpace {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
            return FreeSpace::UNKNOWN;
        };
        // SAFETY: statvfs fills the zeroed struct we hand it and reads only the C string.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
        if rc != 0 {
            return FreeSpace::UNKNOWN;
        }
        FreeSpace {
            bytes: Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64)),
            file_entries: ((st.f_files as u64) != 0).then(|| st.f_favail as u64),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        FreeSpace::UNKNOWN
    }
}

/// Why the packing guard set a span aside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackRefusal {
    /// The node says that the block disk reads low: nothing is packed.
    SeatLow,
    /// The temp file of the packing would take the free space under the floor plus the
    /// margin.
    NoRoom,
}

/// THE PACKING GUARD, the one rule for a first packing and for the rebuild that merges a
/// late block file. A packing writes `temp_bytes` (its whole temp file) before it frees
/// anything, so it may start only if
///
/// - `seat_low` is false (the node does not say that the block disk reads low), and
/// - `free.bytes − temp_bytes ≥ floor_bytes + margin_bytes`: what stays free while the
///   temp file stands is at or above the floor the caller passes in plus the margin for
///   the blocks decided meanwhile. Exactly at the sum the packing starts; one byte below
///   it does not. A temp file larger than the free space never starts.
///
/// Unknown free space refuses nothing (it never counts as low); the low flag refuses
/// with any number.
pub fn packing_guard(
    free: FreeSpace,
    temp_bytes: u64,
    floor_bytes: u64,
    margin_bytes: u64,
    seat_low: bool,
) -> std::result::Result<(), PackRefusal> {
    if seat_low {
        return Err(PackRefusal::SeatLow);
    }
    let Some(free_bytes) = free.bytes else {
        return Ok(());
    };
    let keep = floor_bytes.saturating_add(margin_bytes);
    match free_bytes.checked_sub(temp_bytes) {
        Some(left) if left >= keep => Ok(()),
        _ => Err(PackRefusal::NoRoom),
    }
}

/// The margin the store passes to [`packing_guard`] for a packing that writes
/// `temp_bytes`: the larger of [`PACK_MARGIN_MIN_BYTES`] and a quarter of the temp file.
/// The blocks decided while a span is packed grow with the time the packing takes, and
/// that time grows with the bytes it writes.
pub fn packing_margin(temp_bytes: u64) -> u64 {
    PACK_MARGIN_MIN_BYTES.max(temp_bytes / 4)
}

/// What one call of [`NodeStore::pack_segment`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackOutcome {
    /// The span has no per-height file: nothing was read, written or removed.
    Nothing,
    /// A new segment was written from `files` per-height files, which are removed.
    Packed { files: usize },
    /// The span already was a segment. `files` per-height files are removed; `merged` of
    /// them were written into the rebuilt segment, the others were copies of frames the
    /// segment holds byte for byte (`merged == 0`: no segment was written).
    Merged { files: usize, merged: usize },
    /// The packing guard set the span aside: nothing was written or removed.
    Skipped(PackRefusal),
}

/// The steps of a packing, in their order. A test stops a packing at one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackStep {
    /// The temp file is about to be created.
    Create,
    /// One frame is about to be written to the temp file.
    Frame,
    /// The index and the trailer are about to be written.
    Index,
    /// The temp file is about to be flushed and synced.
    Sync,
    /// The synced temp file is about to be read back.
    Verify,
    /// The temp file is about to get the segment's name.
    Rename,
    /// The block directory is about to be synced after the rename.
    SyncDir,
    /// One per-height file that the segment holds is about to be removed.
    Remove,
}

#[cfg(test)]
type PackHook = Box<dyn Fn(PackStep, &Path) -> std::io::Result<()> + Send + Sync>;

/// The directory in the node's home that holds the blocks the block directory did not
/// take.
const HELD_DIR: &str = "blocks-held";

/// What the name of a file gains when the file is set aside. No release reads a name of
/// this ending as a block file, a segment, a state image or a temp file.
const SET_ASIDE_ENDING: &str = ".unreadable";

/// The name, in the home, of the copy of a state image a start did not run on, made before
/// the first image of that process takes the image's name ([`NodeStore::save_snapshot`]).
/// One is kept. No release reads a file of this name.
const UNUSED_IMAGE_NAME: &str = "snapshot4.bin.failed";

/// What stands before `.tmp` in the temp name the drain writes a block file through
/// (`b{height:012}.drain.tmp`): a name of its own, so that the drain and another writer
/// of the same height never share a temp file.
const DRAIN_TEMP_MARK: &str = ".drain";

/// A fault of the held directory or of the block directory that every pass of the drain
/// meets again is said at most once in this time.
const HELD_FAULT_LINE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The most bytes the held blocks take ([`held_cap`]).
#[allow(dead_code)] // read by `held_cap`, for the node's commit through `NodeStore::hold_block`
pub const HELD_CAP_MAX_BYTES: u64 = 1 << 30;

/// The least free room a hold leaves the home ([`held_free_floor`]).
#[allow(dead_code)] // read by `held_free_floor`, for the node's commit through `NodeStore::hold_block`
pub const HELD_FREE_FLOOR_MIN_BYTES: u64 = 1 << 30;

/// The most bytes of appended frames an open reset of the pool log keeps in memory. A
/// reset that would keep more is given up, and the log stays as it is.
const WAL_KEEP_MAX_BYTES: usize = 32 << 20;

/// Why a block was not held ([`NodeStore::hold_block`]).
#[allow(dead_code)] // answered to the node's commit, which says the reason in its line
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoldRefusal {
    /// The hold would leave the home less free room than its floor.
    UnderFloor { free_bytes: u64, block_bytes: u64, floor_bytes: u64 },
    /// The held blocks would take more bytes than the cap.
    OverCap { held_bytes: u64, block_bytes: u64, cap_bytes: u64 },
    /// The record could not be encoded, or the home did not take the file.
    Io(String),
}

impl std::fmt::Display for HoldRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HoldRefusal::UnderFloor { free_bytes, block_bytes, floor_bytes } => write!(
                f,
                "the home has {free_bytes} bytes free, and {block_bytes} bytes more would leave it under its free floor of {floor_bytes} bytes"
            ),
            HoldRefusal::OverCap { held_bytes, block_bytes, cap_bytes } => write!(
                f,
                "{held_bytes} bytes are held, and {block_bytes} bytes more would pass the cap of {cap_bytes} bytes"
            ),
            HoldRefusal::Io(why) => write!(f, "the home did not take the held copy: {why}"),
        }
    }
}

/// The cap of the held bytes for a home that has `home_free` room when the first block is
/// held: the smaller of [`HELD_CAP_MAX_BYTES`] and a quarter of its free bytes. Unknown
/// free space gives [`HELD_CAP_MAX_BYTES`].
#[allow(dead_code)] // called by `NodeStore::hold_block`, which the node's commit calls
pub fn held_cap(home_free: FreeSpace) -> u64 {
    match home_free.bytes {
        Some(free_bytes) => HELD_CAP_MAX_BYTES.min(free_bytes / 4),
        None => HELD_CAP_MAX_BYTES,
    }
}

/// The free room a hold leaves the home: the larger of [`HELD_FREE_FLOOR_MIN_BYTES`] and
/// four times `image_bytes`, the size of the state image plus the search index as the
/// caller passes it (each of the two is rewritten whole through a temp copy on the home).
#[allow(dead_code)] // called by `NodeStore::hold_block`, which the node's commit calls
pub fn held_free_floor(image_bytes: u64) -> u64 {
    HELD_FREE_FLOOR_MIN_BYTES.max(image_bytes.saturating_mul(4))
}

/// THE RULE OF A HOLD. A block of `block_bytes` is held only if
///
/// - `free.bytes − block_bytes ≥ floor_bytes`: the home keeps its free floor after the
///   hold. Exactly at the floor the block is held; one byte below it is not. Unknown free
///   space refuses nothing here.
/// - `held_bytes + block_bytes ≤ cap_bytes`: the held blocks stay at or under the cap.
///   Exactly at the cap the block is held; one byte above it is not.
///
/// The floor is asked first, so a home without room answers [`HoldRefusal::UnderFloor`].
#[allow(dead_code)] // called by `NodeStore::hold_block`, which the node's commit calls
pub fn hold_guard(
    free: FreeSpace,
    held_bytes: u64,
    block_bytes: u64,
    cap_bytes: u64,
    floor_bytes: u64,
) -> std::result::Result<(), HoldRefusal> {
    if let Some(free_bytes) = free.bytes {
        match free_bytes.checked_sub(block_bytes) {
            Some(left) if left >= floor_bytes => {}
            _ => return Err(HoldRefusal::UnderFloor { free_bytes, block_bytes, floor_bytes }),
        }
    }
    match held_bytes.checked_add(block_bytes) {
        Some(total) if total <= cap_bytes => Ok(()),
        _ => Err(HoldRefusal::OverCap { held_bytes, block_bytes, cap_bytes }),
    }
}

/// What one pass of [`NodeStore::drain_held`] did.
#[allow(dead_code)] // read by the node's drain thread
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldDrain {
    /// Held blocks this pass wrote to the block log; their held copies are removed.
    pub moved: usize,
    /// Held copies this pass removed because the block log held their block already.
    pub already_in_log: usize,
    /// Held files this pass set aside.
    pub set_aside: usize,
    /// Held blocks this pass left where they are: another writer has the height, or a
    /// file that is not the block of the height stands at its name in the block
    /// directory and could not be renamed aside.
    pub not_moved: usize,
    /// Blocks held when the pass ended, as a listing of the held directory at that
    /// moment counts them (the counters of the store are set to that listing). When the
    /// directory could not be listed, it is the count the store keeps.
    pub left: u64,
    /// The highest height this pass wrote.
    pub last_moved: Option<u64>,
    /// The height at which the pass ended because the block log did not take the block:
    /// the write was tried and ended in the error of the file system given here. The
    /// held copy of that height stays.
    pub failed: Option<(u64, String)>,
    /// The height at which the pass ended because the block directory could not be READ
    /// for it, with the error of the file system: whether the block log holds the height
    /// is not known, and no write was tried. The held copy of that height stays. A pass
    /// sets this or `failed`, never both.
    pub failed_read: Option<(u64, String)>,
}

/// What a listing of the held directory found ([`NodeStore::held_listing`]).
#[allow(dead_code)] // read by the node's start, its drain and its status answer
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldListing {
    /// The held blocks, counted by the names of their files.
    pub files: u64,
    /// The bytes of those files.
    pub bytes: u64,
    /// The lowest held height (`None`: nothing is held).
    pub lowest: Option<u64>,
}

/// What the start probe did ([`NodeStore::probe_held`]).
#[allow(dead_code)] // read by the node's start
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldProbe {
    /// No write was tried: none is held, the block log held each already, or the block
    /// directory could not be read for the lowest of them (the store says that in its
    /// own line; the block stays held and the drain looks again).
    Nothing,
    /// The lowest held block is in the block log now, and its held copy is removed.
    Moved { height: u64 },
    /// The block log did not take the lowest held block: the write was tried and ended
    /// in an I/O error of the block directory. The held copy stays.
    WriteFailed { height: u64, error: String },
}

#[allow(dead_code)] // called by the node's start
impl HeldProbe {
    /// Whether the one write of the probe ended in an I/O error.
    pub fn write_failed(&self) -> bool {
        matches!(self, HeldProbe::WriteFailed { .. })
    }
}

/// Where a block was read from.
#[allow(dead_code)] // read by the node's replay at start
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSource {
    /// The per-height file of the block directory.
    File,
    /// The segment of the height's span.
    Segment,
    /// The held copy on the home disk.
    Held,
}

/// What [`NodeStore::read_block_for_replay`] found for one height.
#[allow(dead_code)] // read by the node's replay at start
pub struct BlockRead {
    /// The block of the height and the source that answered. `None`: no source holds the
    /// block of this height, which is a gap of the block log.
    pub block: Option<(StoredBlock, BlockSource)>,
    /// The sources that hold something for the height that is not its block (it does not
    /// decode, or it holds another height), each with the reason. A held file among them
    /// is set aside already; a per-height file is set aside by
    /// [`NodeStore::set_block_file_aside`].
    pub damaged: Vec<(BlockSource, String)>,
}

#[allow(dead_code)] // called by the node's replay at start
impl BlockRead {
    /// No source holds the block of the height.
    pub fn is_gap(&self) -> bool {
        self.block.is_none()
    }
}

/// What one source of the block log holds for a height.
#[allow(dead_code)] // built by `NodeStore::segment_source` for the replay read and the drain
enum SourceRead {
    /// Nothing.
    Absent,
    /// The block of the height.
    Block(StoredBlock),
    /// Something that is not the block of the height, with the reason.
    Damaged(String),
}

/// What the home holds for a height.
#[allow(dead_code)] // the bytes are read by the drain, the reason by the replay read
enum HeldRead {
    /// Nothing that counts.
    Absent,
    /// The block of the height, and the bytes of its file.
    Block { block: StoredBlock, bytes: Vec<u8> },
    /// A file that is not the block of the height; it is set aside, for the reason given.
    SetAside(String),
}

/// What the block log holds for a height, as the drain asks before it writes.
#[allow(dead_code)] // built by `NodeStore::log_holds` for the drain
enum LogHolds {
    /// The block of the height, and the caller's check takes it: nothing is written.
    Block,
    /// A per-height file that is not the block of the height, or whose block the
    /// caller's check refuses, with the reason: the drain renames it aside before it
    /// writes, and writes nothing over it.
    OtherFile(String),
    /// A directory stands at the per-height name: no file is there to be read or to be
    /// renamed aside. The drain tries its write, and the error of the file system is
    /// the answer.
    Folder,
    /// No per-height file, and no block in the segment that the caller's check takes:
    /// the drain writes the block file.
    Nothing,
}

/// The names a state image is read from at a start, in the order of
/// [`SnapshotName::ALL`].
#[allow(dead_code)] // named by the node's restore
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotName {
    /// `snapshot4.bin`, the image the node writes. Never renamed.
    Current,
    /// `snapshot4.prev.bin`, the kept previous image (the same format).
    Previous,
    /// `snapshot3.bin`.
    V3,
    /// `snapshot2.bin`.
    V2,
    /// `snapshot.bin`.
    Legacy,
}

#[allow(dead_code)] // called by the node's restore
impl SnapshotName {
    /// Every name, in the order the candidates are read.
    pub const ALL: [SnapshotName; 5] =
        [SnapshotName::Current, SnapshotName::Previous, SnapshotName::V3, SnapshotName::V2, SnapshotName::Legacy];

    /// The file's name in the node's home.
    pub fn file_name(self) -> &'static str {
        match self {
            SnapshotName::Current => "snapshot4.bin",
            SnapshotName::Previous => "snapshot4.prev.bin",
            SnapshotName::V3 => "snapshot3.bin",
            SnapshotName::V2 => "snapshot2.bin",
            SnapshotName::Legacy => "snapshot.bin",
        }
    }
}

/// One candidate of the state image, read on its own
/// ([`NodeStore::read_snapshot_candidate`]).
#[allow(dead_code)] // read by the node's restore
pub enum SnapshotRead {
    /// No file of that name.
    Absent,
    /// The file decodes. Whether the node runs on it is the caller's check.
    Image(Box<NodeSnapshot>),
    /// The file does not decode, with the reason.
    Undecodable(String),
    /// The file could not be read: an I/O error, with its text.
    Unreadable(String),
}

/// How one candidate of the state image reads in the listing of
/// [`NodeStore::snapshot_candidates`].
#[allow(dead_code)] // read by the node's restore
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateState {
    /// The file decodes as an image of this height.
    Decodes { height: u64 },
    /// The file does not decode, with the reason.
    Undecodable(String),
    /// The file could not be read: an I/O error, with its text.
    Unreadable(String),
}

/// One entry of [`NodeStore::snapshot_candidates`].
#[allow(dead_code)] // read by the node's restore
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCandidate {
    pub name: SnapshotName,
    pub state: CandidateState,
}

/// What a set-aside did with one file.
#[allow(dead_code)] // read by the node's restore
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetAside {
    /// The file has this name now: its own with `.unreadable` appended, in the same
    /// directory. A file that had that name before is replaced, so one is kept.
    Renamed(PathBuf),
    /// No file of that name was there.
    NotThere,
    /// The call renames no such file: `snapshot4.bin`, the installed image, or any file
    /// while the installed image named by the caller does not stand.
    Kept,
    /// The rename ended in an error; the file has its name.
    Failed(String),
}

/// What the small lock of the pool log guards beside the file itself.
#[allow(dead_code)] // the reset number is read by `NodeStore::wal_reset_begin`, for the node's snapshot writer
#[derive(Default)]
struct WalState {
    /// The number of the reset that is open, if one is ([`NodeStore::wal_reset_begin`]).
    open_reset: Option<u64>,
    /// Resets begun since this store was opened: the next number.
    resets_begun: u64,
    /// The frames appended since the open reset was begun, as they stand in the file.
    kept: Vec<u8>,
}

/// One reset of the pool log, from [`NodeStore::wal_reset_begin`] to [`WalReset::write`].
/// Dropping it without a write gives the reset up: the log stays as it is.
#[allow(dead_code)] // held by the node's snapshot writer while it builds the bytes of its pool
#[must_use = "a reset of the pool log that is not written leaves the log as it is"]
pub struct WalReset<'a> {
    store: &'a NodeStore,
    number: u64,
}

#[allow(dead_code)] // called by the node's snapshot writer
impl WalReset<'_> {
    /// Replace the pool log by `bytes` (frames as [`NodeStore::wal_frames`] builds them)
    /// followed by every frame that was appended since this reset was begun, written and
    /// synced under the small lock of the pool log and under no other lock. An error
    /// leaves the log as it was, with every appended frame in it.
    pub fn write(self, bytes: &[u8]) -> Result<()> {
        self.store.wal_reset_finish(self.number, bytes)
    }
}

impl Drop for WalReset<'_> {
    fn drop(&mut self) {
        let mut wal = self.store.wal_state.lock().unwrap_or_else(|e| e.into_inner());
        if wal.open_reset == Some(self.number) {
            wal.open_reset = None;
            wal.kept = Vec::new();
        }
    }
}

pub struct NodeStore {
    blocks_dir: PathBuf,
    snapshot_path: PathBuf,
    /// P6: the pre-multi-pool format (`snapshot3.bin`), read through the v3 mirror.
    v3_snapshot_path: PathBuf,
    v2_snapshot_path: PathBuf,
    legacy_snapshot_path: PathBuf,
    wal_path: PathBuf,
    /// R10 v2: lowest height of the gap-free block-file suffix reaching the tip
    /// (0 = unknown / nothing yet). Set by restore, advanced past any failed write;
    /// the explorer's `hk_getBlocks` reads it instead of listing 100k+ files per call.
    disk_min: std::sync::atomic::AtomicU64,
    /// C2.8: one compaction at a time (the startup migration thread and the
    /// snapshot-time pass may both want the same segment).
    compact_lock: std::sync::Mutex<()>,
    /// S2: the persisted search index (`index3.bin`).
    index_path: PathBuf,
    /// The segment ids this process has set aside: a packing of theirs ended in an error
    /// (`None`) or the guard found no room (`Some`, with the size of the temp file it
    /// refused). The snapshot-time pass takes the oldest candidate that is not among
    /// them, so one such span does not hold back the others. A span set aside for room
    /// leaves the set when the block disk shows room for that size or stops reading low.
    /// In memory only: a start tries every span once more.
    compact_set_aside: std::sync::Mutex<std::collections::BTreeMap<u64, Option<u64>>>,
    /// The size of the temp file of the packing the guard last refused for room, written
    /// and read under the packing lock.
    refused_temp_bytes: AtomicU64,
    /// The line for a packing lock that a panic left poisoned was written.
    compact_poison_said: AtomicBool,
    /// Block files that stood beside a segment of their span when a packing pass last
    /// listed the block directory.
    late_files: AtomicU64,
    /// The injected free-space reader (`None` = [`system_free_space`]).
    free_reader: std::sync::RwLock<Option<std::sync::Arc<FreeSpaceReader>>>,
    /// Bytes that a running packing holds only until its per-height files are removed:
    /// the temp file while it is written, then what is left of the packed files.
    /// [`NodeStore::free_space`] adds them back.
    pack_temp_bytes: AtomicU64,
    /// The floor the node passes to the packing guard (0 until the node sets one).
    packing_floor: AtomicU64,
    /// The node's word that the block disk reads low: nothing is packed while it is set.
    block_disk_low: AtomicBool,
    /// Packings the guard set aside since this store was opened.
    packings_skipped: AtomicU64,
    /// The "reads low" line was written for the present low spell.
    low_skip_said: AtomicBool,
    /// The node's home: the file system whose free room a hold is held to.
    home: PathBuf,
    /// `<home>/blocks-held`: made at the first hold, not before.
    held_dir: PathBuf,
    /// The kept previous image (`snapshot4.prev.bin`), a candidate at a start.
    prev_snapshot_path: PathBuf,
    /// The node said that its start does not run on the file that stands as
    /// `snapshot4.bin` ([`NodeStore::set_newest_image_not_used`]), and this process has
    /// written no image since.
    newest_image_unused: AtomicBool,
    /// The copy of that file to `snapshot4.bin.failed` was made, or tried, by this process:
    /// it is made once.
    unused_image_kept: AtomicBool,
    /// One change of the held directory at a time (a hold, a set-aside, the removal of a
    /// held copy). Never held across a write to the block directory.
    held_lock: std::sync::Mutex<()>,
    /// One pass of the drain at a time. Never taken by a hold or a read.
    drain_lock: std::sync::Mutex<()>,
    /// The cap of the held bytes, set once by the first hold that the free floor allows
    /// ([`held_cap`]).
    held_cap: std::sync::OnceLock<u64>,
    /// The home was synced after the held directory was made or found by this process.
    held_parent_synced: AtomicBool,
    /// Blocks held now, and their bytes: set from a listing of the held directory at the
    /// opening of the store and at the end of every pass of the drain, and moved by each
    /// hold, removal and set-aside in between.
    held_count: AtomicU64,
    held_bytes: AtomicU64,
    /// The heights those counters count, kept the same way, so that the lowest held
    /// height is known without a listing ([`NodeStore::held_lowest`]). Taken for one
    /// small step at a time and never across another lock.
    held_known: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    /// When the line for a held directory that could not be listed was last written.
    held_list_fault_said: std::sync::Mutex<Option<std::time::Instant>>,
    /// When the line for a block directory that the drain could not read was last
    /// written.
    held_log_fault_said: std::sync::Mutex<Option<std::time::Instant>>,
    /// Held copies removed since this store was opened because the block log holds
    /// their block.
    held_drained: AtomicU64,
    /// Held files set aside since this store was opened.
    held_set_aside: AtomicU64,
    /// Moves before each removal of a held copy: a read that found a height neither in
    /// the block log nor held asks the block log once more when this has moved.
    held_removals: AtomicU64,
    /// Heights whose held file is not usable and could not be renamed aside: they count
    /// as absent for this process.
    held_unusable: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    /// The line for a held file that could not be read was written by this process.
    held_read_fault_said: AtomicBool,
    /// The line for a held block that waits behind a file of its name was written.
    held_blocked_said: AtomicBool,
    /// The line for a held copy served while the block directory did not read was
    /// written.
    held_served_said: AtomicBool,
    /// THE SMALL LOCK OF THE POOL LOG: an append and a reset of `mempool.wal` hold it for
    /// their write and sync, and nothing else is done under it.
    wal_state: std::sync::Mutex<WalState>,
    /// A test stops a packing at one of its steps through this.
    #[cfg(test)]
    pack_hook: std::sync::Mutex<Option<PackHook>>,
}

impl NodeStore {
    pub fn open(home: &Path) -> Result<Self> {
        let blocks_dir = home.join("blocks");
        std::fs::create_dir_all(&blocks_dir)
            .wrap_err_with(|| format!("creating block dir {}", blocks_dir.display()))?;
        let store = Self {
            blocks_dir,
            snapshot_path: home.join("snapshot4.bin"),
            v3_snapshot_path: home.join("snapshot3.bin"),
            v2_snapshot_path: home.join("snapshot2.bin"),
            legacy_snapshot_path: home.join("snapshot.bin"),
            wal_path: home.join("mempool.wal"),
            disk_min: std::sync::atomic::AtomicU64::new(0),
            compact_lock: std::sync::Mutex::new(()),
            index_path: home.join("index3.bin"),
            compact_set_aside: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            refused_temp_bytes: AtomicU64::new(0),
            compact_poison_said: AtomicBool::new(false),
            late_files: AtomicU64::new(0),
            free_reader: std::sync::RwLock::new(None),
            pack_temp_bytes: AtomicU64::new(0),
            packing_floor: AtomicU64::new(0),
            block_disk_low: AtomicBool::new(false),
            packings_skipped: AtomicU64::new(0),
            low_skip_said: AtomicBool::new(false),
            home: home.to_path_buf(),
            held_dir: home.join(HELD_DIR),
            prev_snapshot_path: home.join("snapshot4.prev.bin"),
            newest_image_unused: AtomicBool::new(false),
            unused_image_kept: AtomicBool::new(false),
            held_lock: std::sync::Mutex::new(()),
            drain_lock: std::sync::Mutex::new(()),
            held_cap: std::sync::OnceLock::new(),
            held_parent_synced: AtomicBool::new(false),
            held_count: AtomicU64::new(0),
            held_bytes: AtomicU64::new(0),
            held_known: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            held_list_fault_said: std::sync::Mutex::new(None),
            held_log_fault_said: std::sync::Mutex::new(None),
            held_drained: AtomicU64::new(0),
            held_set_aside: AtomicU64::new(0),
            held_removals: AtomicU64::new(0),
            held_unusable: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            held_read_fault_said: AtomicBool::new(false),
            held_blocked_said: AtomicBool::new(false),
            held_served_said: AtomicBool::new(false),
            wal_state: std::sync::Mutex::new(WalState::default()),
            #[cfg(test)]
            pack_hook: std::sync::Mutex::new(None),
        };
        store.start_held_dir();
        Ok(store)
    }

    /// The served floor, set by the node alone, and it only rises: a value below the
    /// one that stands changes nothing, so the floor never falls in a running process,
    /// whichever thread offers a value (the next start measures it again). No packing
    /// and no merge of a late block file touches it.
    pub fn set_disk_min(&self, h: u64) {
        self.disk_min.fetch_max(h, std::sync::atomic::Ordering::Relaxed);
    }

    /// 0 = unknown (persistence just opened, or nothing servable yet).
    /// Where the block log lives — the filesystem whose free space matters (v0.19.4).
    pub fn blocks_dir(&self) -> &Path {
        &self.blocks_dir
    }

    pub fn disk_min(&self) -> u64 {
        self.disk_min.load(std::sync::atomic::Ordering::Relaxed)
    }

    // ---- free space of the block directory ----

    /// THE free-space read of the block directory, for the packing guard and for every
    /// rule of the node that asks how much room the block disk has: the free bytes and
    /// the free file entries of its file system, with the bytes of this node's own
    /// packing added back. A packing writes its temp file and then removes the per-height
    /// files it packed, so those bytes are held only for the length of the packing and
    /// are not room that the block disk has lost. Unknown numbers stay unknown.
    pub fn free_space(&self) -> FreeSpace {
        self.free_space_of(self.blocks_dir.as_path()).adding_back(self.pack_temp_bytes.load(Ordering::Relaxed))
    }

    /// The same reader for the file system of another directory of this node (its
    /// home): the numbers as read, nothing added back.
    pub fn free_space_of(&self, dir: &Path) -> FreeSpace {
        let injected = self.free_reader.read().unwrap_or_else(|e| e.into_inner()).clone();
        match injected {
            Some(reader) => (*reader)(dir),
            None => system_free_space(dir),
        }
    }

    /// Replace the free-space reader: a test injects the numbers [`Self::free_space`]
    /// starts from.
    #[allow(dead_code)] // called by tests; the node itself reads the file system
    pub fn set_free_space_reader(&self, reader: impl Fn(&Path) -> FreeSpace + Send + Sync + 'static) {
        let reader: std::sync::Arc<FreeSpaceReader> = std::sync::Arc::new(reader);
        *self.free_reader.write().unwrap_or_else(|e| e.into_inner()) = Some(reader);
    }

    /// The floor the packing guard keeps free ([`packing_guard`]).
    pub fn packing_floor(&self) -> u64 {
        self.packing_floor.load(Ordering::Relaxed)
    }

    /// Set the floor the packing guard keeps free. The node passes its free-space floor.
    #[allow(dead_code)] // called by the node once it holds a free-space floor
    pub fn set_packing_floor(&self, bytes: u64) {
        self.packing_floor.store(bytes, Ordering::Relaxed);
    }

    /// Whether the node has said that the block disk reads low.
    pub fn block_disk_low(&self) -> bool {
        self.block_disk_low.load(Ordering::Relaxed)
    }

    /// The node's word on the block disk: while `low` is set no span is packed and no
    /// late block file is merged. At the turn from low to not low the low spell ends (the
    /// next one says its line and counts anew), and every span that was set aside for
    /// room is a candidate of the next packing pass again.
    #[allow(dead_code)] // called by the node once it judges the block disk
    pub fn set_block_disk_low(&self, low: bool) {
        let was_low = self.block_disk_low.swap(low, Ordering::Relaxed);
        if was_low && !low {
            self.low_skip_said.store(false, Ordering::Relaxed);
            self.release_spans_set_aside_for_room(true);
        }
    }

    /// Packings the guard set aside since this store was opened. A span without room
    /// counts each time it is tried and refused, and says so in the log each time; a low
    /// spell counts once and says so once, however many passes it lasts.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn packings_skipped(&self) -> u64 {
        self.packings_skipped.load(Ordering::Relaxed)
    }

    /// Block files that stand beside a segment of their own span, as the last packing
    /// pass counted them when it listed the block directory
    /// ([`Self::compactable_segments`]): files that arrived after their span was packed
    /// and are not merged yet, and copies a packing has not removed yet. 0 until a pass
    /// has listed the directory. A block file written after that listing is counted by
    /// the next pass.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn late_files(&self) -> u64 {
        self.late_files.load(Ordering::Relaxed)
    }

    /// The spans the guard set aside for room become candidates again: all of them when
    /// `whatever_the_room` is set (the block disk stopped reading low), otherwise those
    /// for which the block disk now shows the room the guard asks for the temp file it
    /// refused ([`packing_guard`], with the floor and the margin of this moment). A span
    /// whose packing ended in an error stays set aside. Answers how many were released.
    /// The disk is read only while a span is set aside for room.
    fn release_spans_set_aside_for_room(&self, whatever_the_room: bool) -> usize {
        let mut set_aside = self.compact_set_aside.lock().unwrap_or_else(|e| e.into_inner());
        if !set_aside.values().any(|refused| refused.is_some()) {
            return 0;
        }
        let before = set_aside.len();
        if whatever_the_room {
            set_aside.retain(|_, refused| refused.is_none());
        } else {
            let free = self.free_space();
            let floor = self.packing_floor();
            let low = self.block_disk_low();
            set_aside.retain(|_, refused| match *refused {
                None => true,
                Some(temp_bytes) => packing_guard(free, temp_bytes, floor, packing_margin(temp_bytes), low).is_err(),
            });
        }
        before - set_aside.len()
    }

    fn block_path(&self, height: u64) -> PathBuf {
        self.blocks_dir.join(format!("b{height:012}.bin"))
    }

    // ---- block log ----

    /// Write the block file of `block`, atomically. A write that fails leaves no temp
    /// file in the block directory.
    pub fn save_block(&self, block: &StoredBlock) -> Result<()> {
        let bytes = bincode::serialize(block)?;
        let path = self.block_path(block.height);
        let written = write_atomic(&path, &bytes);
        if written.is_err() {
            let _ = std::fs::remove_file(path.with_extension("tmp"));
        }
        written.wrap_err_with(|| format!("writing block {}", block.height))
    }

    /// A block by height: the per-height file if it still exists (the hot tail, a
    /// compaction that has not finished deleting, or a late file beside its segment),
    /// else its segment, else `None`.
    ///
    /// Where a per-height file and a segment slot both hold the height, the FILE is the
    /// copy that is served, whatever the slot holds. A packing keeps what is served: it
    /// removes such a file only when the slot's frame has the same bytes, and otherwise
    /// writes the file's bytes into the rebuilt segment first.
    ///
    /// Where the block log has no block for the height, the held copy on the home disk
    /// answers ([`Self::load_held`]). A read error of the block directory does not keep
    /// the held copy from being served; with no held copy the error is the answer, as it
    /// is for a home that holds nothing.
    pub fn load_block(&self, height: u64) -> Result<Option<StoredBlock>> {
        let removals = self.held_removals.load(Ordering::SeqCst);
        match self.load_block_from_log(height) {
            Ok(Some(block)) => Ok(Some(block)),
            Ok(None) => match self.load_held(height) {
                Some(block) => Ok(Some(block)),
                // The drain removes a held copy only once the block log holds its block:
                // a copy that went between the two reads is in the block log now.
                None if self.held_removals.load(Ordering::SeqCst) != removals => self.load_block_from_log(height),
                None => Ok(None),
            },
            Err(e) => match self.load_held(height) {
                Some(block) => {
                    // Said once per process: every later read of a held height would say
                    // the same of the same block directory.
                    if !self.held_served_said.swap(true, Ordering::Relaxed) {
                        tracing::warn!(
                            %e,
                            height,
                            "block log: the block directory did not read; blocks it lacks are served from their held copies on the home disk"
                        );
                    }
                    Ok(Some(block))
                }
                None => Err(e),
            },
        }
    }

    /// A block by height from the block log alone: the per-height file, else its segment.
    fn load_block_from_log(&self, height: u64) -> Result<Option<StoredBlock>> {
        let path = self.block_path(height);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let block: StoredBlock = bincode::deserialize(&bytes)
                    .wrap_err_with(|| format!("corrupt block file {}", path.display()))?;
                return Ok(Some(block));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).wrap_err_with(|| format!("reading {}", path.display())),
        }
        self.load_from_segment(height)
    }

    /// All stored heights, ascending — per-height files plus every segment's index, plus
    /// the heights held on the home disk ([`Self::held_heights`]): a held block is
    /// stored and served like any other. For a home that holds no block this is the
    /// listing of the block directory.
    pub fn block_heights(&self) -> Result<Vec<u64>> {
        let mut hs = self.block_log_heights()?;
        let held = self.held_heights();
        if !held.is_empty() {
            hs.extend(held);
            hs.sort_unstable();
            hs.dedup();
        }
        Ok(hs)
    }

    // ---- held blocks: the home keeps what the block directory did not take ----

    fn held_path(&self, height: u64) -> PathBuf {
        self.held_dir.join(format!("b{height:012}.bin"))
    }

    /// The start of the held directory, at the opening of the store: the temp files that
    /// an interrupted hold left are removed, and the held blocks are counted. Neither
    /// step can refuse the opening.
    fn start_held_dir(&self) {
        match self.remove_stale_held_temps() {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "held blocks: temp files of an interrupted hold removed"),
            Err(e) => tracing::warn!(
                %e,
                dir = %self.held_dir.display(),
                "held blocks: the directory could not be cleared of temp files"
            ),
        }
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = self.held_listing_locked() {
            if line_due(&self.held_list_fault_said, std::time::Instant::now(), HELD_FAULT_LINE_EVERY) {
                tracing::warn!(
                    %e,
                    dir = %self.held_dir.display(),
                    "held blocks: the directory could not be listed (what it holds counts as absent)"
                );
            }
        }
    }

    /// LIST the held directory and set the store's counters to what stands there: the
    /// number of held blocks, their bytes and the heights (so [`Self::held_blocks`],
    /// [`Self::held_bytes`] and [`Self::held_lowest`] answer for the directory as it is
    /// now, whatever was added to it or taken from it beside this process). Answers the
    /// listing. A directory that cannot be listed is an error, and the counters stay as
    /// they are; a home without the directory holds nothing. The listing waits for a
    /// hold that is being written, so no held block is counted in part.
    pub fn held_listing(&self) -> std::io::Result<HeldListing> {
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.held_listing_locked()
    }

    /// [`Self::held_listing`] for a caller that has the held lock.
    fn held_listing_locked(&self) -> std::io::Result<HeldListing> {
        let files = self.held_files()?;
        let listing = HeldListing {
            files: files.len() as u64,
            bytes: files.iter().fold(0u64, |sum, (_, len)| sum.saturating_add(*len)),
            lowest: files.first().map(|(height, _)| *height),
        };
        self.held_count.store(listing.files, Ordering::Relaxed);
        self.held_bytes.store(listing.bytes, Ordering::Relaxed);
        let mut known = self.held_known.lock().unwrap_or_else(|e| e.into_inner());
        known.clear();
        known.extend(files.iter().map(|(height, _)| *height));
        Ok(listing)
    }

    /// The lowest height held on the home disk, as the store keeps it beside its
    /// counters (`None`: nothing is held). No directory is read for this answer.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn held_lowest(&self) -> Option<u64> {
        self.held_known.lock().unwrap_or_else(|e| e.into_inner()).first().copied()
    }

    /// Remove every temp file a hold left in the held directory (`b{height}.tmp`), and
    /// answer how many were removed. Nothing else is touched: no held block, no file
    /// that was set aside, no file of another name, no directory. A home without the
    /// directory has none. The opening of the store calls it, before the first hold of
    /// the run; never call it beside a hold (it would take that hold's temp file away).
    pub fn remove_stale_held_temps(&self) -> std::io::Result<usize> {
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        let entries = match std::fs::read_dir(&self.held_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let mut removed = 0usize;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if !is_held_temp_name(&name.to_string_lossy()) || entry.file_type()?.is_dir() {
                continue;
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if removed > 0 {
            // Best effort: a temp file that comes back after a power cut is removed by
            // the next start.
            let _ = sync_parent_dir(&self.held_path(0));
        }
        Ok(removed)
    }

    /// The held files by their names, as (height, length), ascending. A name counts only
    /// in the exact form a hold writes. Heights whose file this process could not set
    /// aside are left out.
    fn held_files(&self) -> std::io::Result<Vec<(u64, u64)>> {
        let entries = match std::fs::read_dir(&self.held_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(height) = held_height_of(&name.to_string_lossy()) else { continue };
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if !meta.is_dir() {
                files.push((height, meta.len()));
            }
        }
        {
            let unusable = self.held_unusable.lock().unwrap_or_else(|e| e.into_inner());
            if !unusable.is_empty() {
                files.retain(|(height, _)| !unusable.contains(height));
            }
        }
        files.sort_unstable();
        Ok(files)
    }

    /// The heights held on the home disk, ascending. A held directory that cannot be
    /// listed holds nothing as far as this answer goes, and says so at most once a
    /// minute.
    pub fn held_heights(&self) -> Vec<u64> {
        match self.held_files() {
            Ok(files) => files.into_iter().map(|(height, _)| height).collect(),
            Err(e) => {
                if line_due(&self.held_list_fault_said, std::time::Instant::now(), HELD_FAULT_LINE_EVERY) {
                    tracing::warn!(
                        %e,
                        dir = %self.held_dir.display(),
                        "held blocks: the directory could not be listed (what it holds counts as absent)"
                    );
                }
                Vec::new()
            }
        }
    }

    /// Blocks held on the home disk now.
    #[allow(dead_code)] // shown by the node's status answer; read by the node's start and drain
    pub fn held_blocks(&self) -> u64 {
        self.held_count.load(Ordering::Relaxed)
    }

    /// The bytes of the blocks held on the home disk now.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn held_bytes(&self) -> u64 {
        self.held_bytes.load(Ordering::Relaxed)
    }

    /// Held copies removed since this store was opened because the block log holds their
    /// block: those the drain wrote, and those the block log held already.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn held_drained(&self) -> u64 {
        self.held_drained.load(Ordering::Relaxed)
    }

    /// Held files set aside since this store was opened.
    #[allow(dead_code)] // shown by the node's status answer
    pub fn held_set_aside(&self) -> u64 {
        self.held_set_aside.load(Ordering::Relaxed)
    }

    /// The bytes of the state image plus the search index as they stand in the home (a
    /// file that is not there counts 0): what the caller of [`Self::hold_block`] passes
    /// for the free floor.
    #[allow(dead_code)] // called by the node's commit before a hold
    pub fn image_bytes_on_disk(&self) -> u64 {
        let len = |path: &Path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        len(self.snapshot_path.as_path()).saturating_add(len(self.index_path.as_path()))
    }

    /// HOLD a block that the block directory did not take: write it into
    /// `<home>/blocks-held/` as the record a block file holds, under the block file's
    /// name, atomically. From then on [`Self::load_block`] serves it, [`Self::block_heights`]
    /// lists it, and [`Self::drain_held`] moves it into the block log.
    ///
    /// `image_bytes` is the size of the state image plus the search index, from the
    /// caller ([`Self::image_bytes_on_disk`]). The hold is refused, with the reason as a
    /// value and nothing written, when it would leave the home under its free floor
    /// ([`held_free_floor`]) or take the held bytes over the cap ([`hold_guard`]). The
    /// cap is the smaller of 1 GiB and a quarter of the home's free space as the first
    /// hold reads it that the free floor allows, and it stands for this process
    /// ([`held_cap`]).
    ///
    /// The directory is made at the first hold, and the home is synced before the first
    /// block of a process is written into it, so the directory's own entry is durable
    /// before a block rests on it. A hold that fails leaves no temp file.
    #[allow(dead_code)] // called by the node's commit when the block directory did not take a block
    pub fn hold_block(&self, block: &StoredBlock, image_bytes: u64) -> std::result::Result<(), HoldRefusal> {
        let height = block.height;
        let bytes =
            bincode::serialize(block).map_err(|e| HoldRefusal::Io(format!("encoding block {height}: {e}")))?;
        let block_bytes = bytes.len() as u64;
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.held_path(height);
        // A held copy of this height that the write replaces gives its bytes back.
        let counted = !self.held_unusable.lock().unwrap_or_else(|e| e.into_inner()).contains(&height);
        let replaced = if counted { std::fs::metadata(&path).ok().map(|meta| meta.len()) } else { None };
        let held_bytes = self.held_bytes.load(Ordering::Relaxed).saturating_sub(replaced.unwrap_or(0));
        let free = self.free_space_of(self.home.as_path());
        let cap = self.held_cap.get().copied().unwrap_or_else(|| held_cap(free));
        let allowed = hold_guard(free, held_bytes, block_bytes, cap, held_free_floor(image_bytes));
        if !matches!(allowed, Err(HoldRefusal::UnderFloor { .. })) {
            let _ = self.held_cap.set(cap);
        }
        allowed?;
        self.write_held_locked(&path, &bytes)
            .map_err(|e| HoldRefusal::Io(format!("writing {}: {e}", path.display())))?;
        if let Some(old) = replaced {
            self.held_counts_sub(old);
        }
        self.held_count.fetch_add(1, Ordering::Relaxed);
        self.held_bytes.fetch_add(block_bytes, Ordering::Relaxed);
        self.held_unusable.lock().unwrap_or_else(|e| e.into_inner()).remove(&height);
        self.held_known.lock().unwrap_or_else(|e| e.into_inner()).insert(height);
        Ok(())
    }

    /// The write of one held file, under the held lock: the directory is made if it is
    /// not there, the home is synced once per process, then the file is written
    /// atomically (temp file, sync, rename, sync of the directory).
    fn write_held_locked(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        match std::fs::create_dir(&self.held_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !self.held_parent_synced.load(Ordering::Relaxed) {
            sync_parent_dir(&self.held_dir)?;
            self.held_parent_synced.store(true, Ordering::Relaxed);
        }
        let written = write_atomic(path, bytes);
        if written.is_err() {
            let _ = std::fs::remove_file(path.with_extension("tmp"));
        }
        written
    }

    /// One block fewer is held, and `bytes` fewer bytes.
    fn held_counts_sub(&self, bytes: u64) {
        let _ = self
            .held_count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| Some(count.saturating_sub(1)));
        let _ = self
            .held_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| Some(held.saturating_sub(bytes)));
    }

    /// The held copy of the block of `height`, if the home holds one. A held file that
    /// does not decode, or that holds the block of another height, is renamed aside with
    /// one ERROR and counts as absent, and so does a held file that cannot be read:
    /// nothing in the held directory is ever an error of a read.
    pub fn load_held(&self, height: u64) -> Option<StoredBlock> {
        match self.read_held(height) {
            HeldRead::Block { block, .. } => Some(block),
            HeldRead::Absent | HeldRead::SetAside(_) => None,
        }
    }

    /// What the home holds for `height`. A file that is not the block of that height is
    /// set aside here and answered with the reason.
    fn read_held(&self, height: u64) -> HeldRead {
        if self.held_unusable.lock().unwrap_or_else(|e| e.into_inner()).contains(&height) {
            return HeldRead::Absent;
        }
        let path = self.held_path(height);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HeldRead::Absent,
            Err(e) => {
                // Said once per process: a held directory that does not read answers
                // every height the same way.
                if !self.held_read_fault_said.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        %e,
                        height,
                        file = %path.display(),
                        "held blocks: a held file could not be read (it counts as absent for this read)"
                    );
                }
                return HeldRead::Absent;
            }
        };
        match decode_block(height, &bytes) {
            Ok(block) => HeldRead::Block { block, bytes },
            Err(why) => {
                self.set_damaged_held_aside(height);
                HeldRead::SetAside(why)
            }
        }
    }

    /// Set aside the held file of `height` if it still is not the block of its height:
    /// the file is read once more under the held lock, so a file that a hold has written
    /// meanwhile keeps its name.
    fn set_damaged_held_aside(&self, height: u64) {
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        let why = match std::fs::read(self.held_path(height)) {
            Ok(bytes) => match decode_block(height, &bytes) {
                Ok(_) => return,
                Err(why) => why,
            },
            Err(_) => return,
        };
        self.set_held_aside_locked(height, &why);
    }

    /// Set the held file of `height` aside for the reason `why`: it is renamed (its name
    /// with `.unreadable` appended, in the held directory; never removed), one ERROR
    /// says so, and from then on the height counts as not held. This is the call for a
    /// held block that the CALLER's check refuses (its content does not match its
    /// certificate); a held file that does not decode or holds another height is set
    /// aside by the read that finds it. Answers whether a held file was there.
    #[allow(dead_code)] // called by the node's replay for a held block that does not match its certificate
    pub fn set_held_aside(&self, height: u64, why: &str) -> bool {
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.set_held_aside_locked(height, why)
    }

    fn set_held_aside_locked(&self, height: u64, why: &str) -> bool {
        let mut unusable = self.held_unusable.lock().unwrap_or_else(|e| e.into_inner());
        if unusable.contains(&height) {
            return false;
        }
        let path = self.held_path(height);
        let Ok(meta) = std::fs::metadata(&path) else { return false };
        let aside = set_aside_path(&path);
        match std::fs::rename(&path, &aside) {
            Ok(()) => {
                // Best effort: a name that comes back after a power cut is set aside
                // again by the read that finds it.
                let _ = sync_parent_dir(&path);
                tracing::error!(
                    height,
                    reason = %why,
                    file = %aside.display(),
                    "held blocks: a held file is not the block of its height. It was renamed to the name given here and counts as absent; if the block log lacks this height, sync brings it. Keep the file to look at, or delete it"
                );
            }
            Err(e) => {
                unusable.insert(height);
                tracing::error!(
                    %e,
                    height,
                    reason = %why,
                    file = %path.display(),
                    "held blocks: a held file is not the block of its height and could not be renamed. It counts as absent until the next start; move or delete the file"
                );
            }
        }
        drop(unusable);
        self.held_counts_sub(meta.len());
        self.held_known.lock().unwrap_or_else(|e| e.into_inner()).remove(&height);
        self.held_set_aside.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// What the segment of `height` holds for it, with an error of the file system kept
    /// apart from a segment or a frame that does not read back: `Err` is an I/O error
    /// alone.
    fn segment_source(&self, height: u64) -> std::io::Result<SourceRead> {
        let id = height / SEGMENT_SPAN;
        let mut f = match std::fs::File::open(self.segment_path(id)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(SourceRead::Absent),
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        if len < (SEGMENT_MAGIC.len() + SEGMENT_INDEX_BYTES + SEGMENT_TRAILER) as u64 {
            return Ok(SourceRead::Damaged(format!("segment {id} is truncated ({len} bytes)")));
        }
        let mut head = [0u8; 4];
        f.read_exact(&mut head)?;
        let mut trailer = [0u8; SEGMENT_TRAILER];
        f.seek(SeekFrom::End(-(SEGMENT_TRAILER as i64)))?;
        f.read_exact(&mut trailer)?;
        if &head != SEGMENT_MAGIC || &trailer[8..12] != SEGMENT_MAGIC {
            return Ok(SourceRead::Damaged(format!("segment {id} has a bad magic")));
        }
        let index_offset = u64::from_le_bytes(trailer[..8].try_into().unwrap());
        if index_offset.checked_add((SEGMENT_INDEX_BYTES + SEGMENT_TRAILER) as u64) != Some(len) {
            return Ok(SourceRead::Damaged(format!("segment {id}: its index offset does not match its length")));
        }
        f.seek(SeekFrom::Start(index_offset + (height % SEGMENT_SPAN) * 8))?;
        let mut offset = [0u8; 8];
        f.read_exact(&mut offset)?;
        let offset = u64::from_le_bytes(offset);
        if offset == 0 {
            return Ok(SourceRead::Absent);
        }
        // The frame lies whole between the magic and the index, or it is no frame.
        let header_fits =
            offset >= SEGMENT_MAGIC.len() as u64 && offset.checked_add(4).is_some_and(|end| end <= index_offset);
        if !header_fits {
            return Ok(SourceRead::Damaged(format!("segment {id}: the slot of height {height} points outside the frames")));
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut frame_len = [0u8; 4];
        f.read_exact(&mut frame_len)?;
        let frame_len = u32::from_le_bytes(frame_len) as u64;
        if offset + 4 + frame_len > index_offset {
            return Ok(SourceRead::Damaged(format!("segment {id}: the frame of height {height} runs into the index")));
        }
        let mut bytes = vec![0u8; frame_len as usize];
        f.read_exact(&mut bytes)?;
        Ok(match decode_block(height, &bytes) {
            Ok(block) => SourceRead::Block(block),
            Err(why) => SourceRead::Damaged(format!("segment {id}, the frame of height {height}: {why}")),
        })
    }

    /// THE READ OF THE REPLAY AT A START, for one height above the state image. The
    /// sources are asked in the order of [`Self::load_block`]: the per-height file, the
    /// segment, the held copy.
    ///
    /// - The first source that holds the block of the height answers, with its name.
    /// - A source that holds something else for the height (it does not decode, or it
    ///   holds another height) is named in `damaged`, and the next source is asked. When
    ///   no source holds the block the answer is a GAP (`block: None`), as it is for a
    ///   height that is absent everywhere: the replay ends there and sync brings the
    ///   rest.
    /// - An I/O error of the per-height file or of the segment is no gap. The held copy
    ///   is still asked and answers if it is there; without one the error is the answer.
    ///
    /// Nothing is renamed here except a held file that is not the block of its height.
    #[allow(dead_code)] // called by the node's replay at start
    pub fn read_block_for_replay(&self, height: u64) -> Result<BlockRead> {
        self.read_block_sources(height, true)
    }

    /// [`Self::read_block_for_replay`] for a height whose per-height file the caller has
    /// read and does not take (its content does not match its certificate): the segment
    /// and the held copy are asked, and the per-height file is neither read nor renamed.
    /// The caller thereby learns whether another source holds the block of the height
    /// before any file is set aside.
    pub fn read_block_behind_its_file(&self, height: u64) -> Result<BlockRead> {
        self.read_block_sources(height, false)
    }

    /// The sources of one height in the order of [`Self::load_block`]; `ask_file` says
    /// whether the per-height file is among them.
    fn read_block_sources(&self, height: u64, ask_file: bool) -> Result<BlockRead> {
        let mut damaged: Vec<(BlockSource, String)> = Vec::new();
        let mut fault: Option<eyre::Report> = None;
        if ask_file {
            let path = self.block_path(height);
            match std::fs::read(&path) {
                Ok(bytes) => match decode_block(height, &bytes) {
                    Ok(block) => return Ok(BlockRead { block: Some((block, BlockSource::File)), damaged }),
                    Err(why) => damaged.push((BlockSource::File, why)),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => fault = Some(eyre::eyre!("reading {}: {e}", path.display())),
            }
        }
        if fault.is_none() {
            match self.segment_source(height) {
                Ok(SourceRead::Block(block)) => {
                    return Ok(BlockRead { block: Some((block, BlockSource::Segment)), damaged })
                }
                Ok(SourceRead::Absent) => {}
                Ok(SourceRead::Damaged(why)) => damaged.push((BlockSource::Segment, why)),
                Err(e) => {
                    fault = Some(eyre::eyre!("reading segment {} for height {height}: {e}", height / SEGMENT_SPAN))
                }
            }
        }
        match self.read_held(height) {
            HeldRead::Block { block, .. } => {
                if let Some(e) = &fault {
                    tracing::warn!(
                        %e,
                        height,
                        "block log: the block directory did not read; the block is taken from its held copy on the home disk"
                    );
                }
                return Ok(BlockRead { block: Some((block, BlockSource::Held)), damaged });
            }
            HeldRead::SetAside(why) => damaged.push((BlockSource::Held, why)),
            HeldRead::Absent => {}
        }
        match fault {
            Some(e) => Err(e),
            None => Ok(BlockRead { block: None, damaged }),
        }
    }

    /// Set the per-height file of `height` aside: it is renamed (its name with
    /// `.unreadable` appended, in the block directory; never removed), so that the
    /// segment's copy or a held copy of the height is the one that is served, a packing
    /// of the span is not stopped by the file, and a block that sync brings takes the
    /// name. The node calls it at a start, for a file that
    /// [`Self::read_block_for_replay`] named as damaged or whose content does not match
    /// its certificate. It waits for a packing that runs.
    #[allow(dead_code)] // called by the node's replay at start
    pub fn set_block_file_aside(&self, height: u64) -> SetAside {
        let _guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.block_path(height);
        let outcome = set_file_aside(&path);
        if matches!(outcome, SetAside::Renamed(_)) {
            let _ = sync_parent_dir(&path);
        }
        outcome
    }

    /// What the block log holds for `height`, as the drain asks before it writes. The
    /// block log holds the block only if `accept`, the caller's check of a block against
    /// its certificate, takes what is stored: a per-height file that decodes as the
    /// height and fails the check is a file that is not the block, and a segment frame
    /// that fails it counts as no block. `Err` is an I/O error of a read of the block
    /// directory; a directory at the per-height name is none ([`LogHolds::Folder`]).
    fn log_holds(&self, height: u64, accept: &dyn Fn(&StoredBlock) -> bool) -> std::io::Result<LogHolds> {
        let path = self.block_path(height);
        match std::fs::read(&path) {
            Ok(bytes) => {
                return Ok(match decode_block(height, &bytes) {
                    Ok(block) if accept(&block) => LogHolds::Block,
                    Ok(_) => LogHolds::OtherFile("its content does not match its certificate".to_string()),
                    Err(why) => LogHolds::OtherFile(why),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) if path.is_dir() => return Ok(LogHolds::Folder),
            Err(e) => return Err(e),
        }
        Ok(match self.segment_source(height)? {
            SourceRead::Block(block) if accept(&block) => LogHolds::Block,
            // A per-height file beside a segment is the copy that is served: writing it
            // replaces nothing.
            SourceRead::Block(_) | SourceRead::Absent | SourceRead::Damaged(_) => LogHolds::Nothing,
        })
    }

    /// Set the per-height file of `height` aside for the drain, which holds a copy of
    /// the block that `accept` takes: the file is read once more under the packing lock,
    /// and it is renamed ([`Self::set_block_file_aside`]'s name for it) only if it still
    /// is not a block of its height that `accept` takes. `None`: the name holds such a
    /// block now (another writer wrote it meanwhile), and nothing is renamed. A file that
    /// cannot be read is not renamed. It waits for a packing that runs.
    fn set_other_block_file_aside(&self, height: u64, accept: &dyn Fn(&StoredBlock) -> bool) -> Option<SetAside> {
        let _guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.block_path(height);
        match std::fs::read(&path) {
            Ok(bytes) => {
                if matches!(decode_block(height, &bytes), Ok(block) if accept(&block)) {
                    return None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(SetAside::NotThere),
            Err(e) => return Some(SetAside::Failed(e.to_string())),
        }
        let outcome = set_file_aside(&path);
        if matches!(outcome, SetAside::Renamed(_)) {
            let _ = sync_parent_dir(&path);
        }
        Some(outcome)
    }

    /// The temp name the drain writes the block file of `height` through, in the block
    /// directory. No other writer of a block file uses it.
    fn drain_temp_path(&self, height: u64) -> PathBuf {
        self.blocks_dir.join(format!("b{height:012}{DRAIN_TEMP_MARK}.tmp"))
    }

    /// Remove the held copy of `height`: the block log holds its block durably.
    fn remove_held(&self, height: u64, len: u64) {
        let _guard = self.held_lock.lock().unwrap_or_else(|e| e.into_inner());
        // Moved before the copy goes: a read that then finds neither the block file it
        // looked for earlier nor the held copy asks the block log once more.
        self.held_removals.fetch_add(1, Ordering::SeqCst);
        let path = self.held_path(height);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                self.held_counts_sub(len);
                self.held_known.lock().unwrap_or_else(|e| e.into_inner()).remove(&height);
                self.held_drained.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                %e,
                height,
                file = %path.display(),
                "held blocks: a held copy whose block is in the block log could not be removed (the next pass removes it)"
            ),
        }
    }

    /// THE DRAIN: one pass that moves held blocks into the block log, lowest height
    /// first, and answers what it did. For each held block, in order:
    ///
    /// - A held file that is not the block of its height, or that `accept` refuses (the
    ///   caller's check of the block against its certificate), is set aside and never
    ///   written.
    /// - A height whose block the block log holds already is NOT written: its held copy
    ///   is removed. The block log holds it only if `accept` takes the stored block too.
    /// - A height that is `in_other_hands` (another writer of this node is writing that
    ///   block file) is left to that writer; its held copy goes in a later pass, once
    ///   the block log holds the height.
    /// - A height at whose name the block directory has a file that is not its block (it
    ///   does not decode, it holds another height, or `accept` refuses it) is written
    ///   only after that file was renamed aside (its name with `.unreadable` appended,
    ///   one ERROR): nothing is written over a file. Where the rename fails the block
    ///   stays held.
    /// - Any other block is written to the block log with the bytes of its held file,
    ///   atomically, through a temp name of the drain's own, and its held copy is removed
    ///   only AFTER that write is durable.
    ///
    /// The pass ends at the first height whose write the block log does not take
    /// (`failed`), at the first height for which the block directory cannot be read
    /// (`failed_read`: no write is tried there, and one WARN a minute says so), and after
    /// `max_writes` writes. The removal of a held copy is not synced: a copy that comes
    /// back after a power cut is one the block log holds, and the next pass removes it.
    /// One pass runs at a time; a second caller waits for the first.
    ///
    /// `left` is counted from a listing of the held directory at the end of the pass
    /// ([`Self::held_listing`]), which also sets the store's counters: a pass that finds
    /// the directory empty answers 0, whatever the counters said before.
    #[allow(dead_code)] // called by the node's drain thread and, through `probe_held`, by its start
    pub fn drain_held(
        &self,
        max_writes: usize,
        accept: &dyn Fn(&StoredBlock) -> bool,
        in_other_hands: &dyn Fn(u64) -> bool,
    ) -> HeldDrain {
        let _one_pass = self.drain_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut pass = HeldDrain::default();
        let files = match self.held_files() {
            Ok(files) => files,
            Err(e) => {
                if line_due(&self.held_list_fault_said, std::time::Instant::now(), HELD_FAULT_LINE_EVERY) {
                    tracing::warn!(
                        %e,
                        dir = %self.held_dir.display(),
                        "held blocks: the directory could not be listed (nothing was moved)"
                    );
                }
                pass.left = self.held_blocks();
                return pass;
            }
        };
        let mut writes = 0usize;
        for (height, _) in files {
            if writes >= max_writes {
                break;
            }
            let (block, bytes) = match self.read_held(height) {
                HeldRead::Block { block, bytes } => (block, bytes),
                HeldRead::SetAside(_) => {
                    pass.set_aside += 1;
                    continue;
                }
                HeldRead::Absent => continue,
            };
            if !accept(&block) {
                if self.set_held_aside(height, "its content does not match its certificate") {
                    pass.set_aside += 1;
                }
                continue;
            }
            let path = self.block_path(height);
            let holds = match self.log_holds(height, accept) {
                Ok(holds) => holds,
                Err(e) => {
                    // A read that failed says nothing about a write: none is tried.
                    if line_due(&self.held_log_fault_said, std::time::Instant::now(), HELD_FAULT_LINE_EVERY) {
                        tracing::warn!(
                            %e,
                            height,
                            file = %path.display(),
                            "held blocks: the block directory could not be read for a held block, so no write was tried; the block and the held blocks above it stay on the home disk, served from there, and the read is tried again at the next pass"
                        );
                    }
                    pass.failed_read = Some((height, format!("reading the block directory for height {height}: {e}")));
                    break;
                }
            };
            match holds {
                LogHolds::Block => {
                    self.remove_held(height, bytes.len() as u64);
                    pass.already_in_log += 1;
                    continue;
                }
                // The block file of this height is another writer's to write.
                LogHolds::Nothing | LogHolds::Folder | LogHolds::OtherFile(_) if in_other_hands(height) => {
                    pass.not_moved += 1;
                    continue;
                }
                LogHolds::Nothing | LogHolds::Folder => {}
                LogHolds::OtherFile(why) => match self.set_other_block_file_aside(height, accept) {
                    Some(SetAside::Renamed(aside)) => tracing::error!(
                        height,
                        reason = %why,
                        file = %aside.display(),
                        "block log: a file in the block directory is not the block of its height, and the home disk holds that block. The file was renamed to the name given here and the held block is written in its place. Keep the file to look at, or delete it"
                    ),
                    // The file went meanwhile: its name is free.
                    Some(SetAside::NotThere) => {}
                    // The name holds the block now: the next pass removes the held copy.
                    None | Some(SetAside::Kept) => {
                        pass.not_moved += 1;
                        continue;
                    }
                    Some(SetAside::Failed(error)) => {
                        if !self.held_blocked_said.swap(true, Ordering::Relaxed) {
                            tracing::warn!(
                                height,
                                reason = %why,
                                %error,
                                file = %path.display(),
                                "held blocks: the block directory has a file at this name that is not the block of its height, and it could not be renamed aside; nothing is written over it and the block stays held and served from the home disk"
                            );
                        }
                        pass.not_moved += 1;
                        continue;
                    }
                },
            }
            writes += 1;
            let tmp = self.drain_temp_path(height);
            match write_atomic_with(&path, &tmp, &bytes, None) {
                Ok(()) => {
                    self.remove_held(height, bytes.len() as u64);
                    pass.moved += 1;
                    pass.last_moved = Some(height);
                }
                Err(e) => {
                    // The write's temp file does not stay behind.
                    let _ = std::fs::remove_file(&tmp);
                    pass.failed = Some((height, format!("writing {}: {e}", path.display())));
                    break;
                }
            }
        }
        pass.left = match self.held_listing() {
            Ok(listing) => listing.files,
            Err(e) => {
                if line_due(&self.held_list_fault_said, std::time::Instant::now(), HELD_FAULT_LINE_EVERY) {
                    tracing::warn!(
                        %e,
                        dir = %self.held_dir.display(),
                        "held blocks: the directory could not be listed (the held blocks are counted as this node kept count of them)"
                    );
                }
                self.held_blocks()
            }
        };
        pass
    }

    /// THE START PROBE: move ONE held block, the lowest, into the block log before the
    /// node goes on, and answer whether THAT write ended in an I/O error
    /// ([`HeldProbe::write_failed`]). It is [`Self::drain_held`] with one write and no
    /// height in other hands (no other writer runs at a start): held files that are not
    /// their block or that `accept` refuses are set aside on the way, held copies whose
    /// block the block log holds are removed, and neither of the two is a failure. A
    /// block directory that could not be read for the lowest held block is no failed
    /// write either: no write was tried, and the answer is [`HeldProbe::Nothing`]. The
    /// blocks that stay held are the drain's.
    #[allow(dead_code)] // called by the node's start, before the engine
    pub fn probe_held(&self, accept: &dyn Fn(&StoredBlock) -> bool) -> HeldProbe {
        let pass = self.drain_held(1, accept, &|_: u64| false);
        match (pass.failed, pass.last_moved) {
            (Some((height, error)), _) => HeldProbe::WriteFailed { height, error },
            (None, Some(height)) => HeldProbe::Moved { height },
            (None, None) => HeldProbe::Nothing,
        }
    }

    /// The heights of the block log alone, ascending: per-height files plus every
    /// segment's index, without the held heights.
    pub fn block_log_heights(&self) -> Result<Vec<u64>> {
        let mut hs = Vec::new();
        let mut segments = Vec::new();
        for entry in std::fs::read_dir(&self.blocks_dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if let Some(num) = name.strip_prefix('b').and_then(|s| s.strip_suffix(".bin")) {
                if let Ok(h) = num.parse::<u64>() {
                    hs.push(h);
                }
            } else if let Some(num) = name.strip_prefix("seg").and_then(|s| s.strip_suffix(".hkb")) {
                if let Ok(id) = num.parse::<u64>() {
                    segments.push(id);
                }
            }
        }
        for id in segments {
            match self.segment_heights(id) {
                Ok(list) => hs.extend(list),
                Err(e) => tracing::warn!(%e, segment = id, "unreadable block-log segment (skipped)"),
            }
        }
        hs.sort_unstable();
        hs.dedup();
        Ok(hs)
    }

    // ---- C2.8: segments ----

    fn segment_path(&self, id: u64) -> PathBuf {
        self.blocks_dir.join(format!("seg{id:09}.hkb"))
    }

    /// Read `(index_offset, file)` of a segment, validating both magics.
    fn open_segment(&self, id: u64) -> Result<Option<(std::fs::File, u64)>> {
        Self::open_segment_at(&self.segment_path(id))
    }

    /// [`Self::open_segment`] for a segment file at any path: the temp file of a packing
    /// is read back through the same checks before it gets its name.
    fn open_segment_at(path: &Path) -> Result<Option<(std::fs::File, u64)>> {
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).wrap_err_with(|| format!("opening {}", path.display())),
        };
        let len = f.metadata()?.len();
        if len < (4 + SEGMENT_INDEX_BYTES + SEGMENT_TRAILER) as u64 {
            return Err(eyre::eyre!("segment {} is truncated ({len} bytes)", path.display()));
        }
        let mut head = [0u8; 4];
        f.read_exact(&mut head)?;
        let mut trailer = [0u8; SEGMENT_TRAILER];
        f.seek(SeekFrom::End(-(SEGMENT_TRAILER as i64)))?;
        f.read_exact(&mut trailer)?;
        if &head != SEGMENT_MAGIC || &trailer[8..12] != SEGMENT_MAGIC {
            return Err(eyre::eyre!("segment {} has a bad magic", path.display()));
        }
        let index_offset = u64::from_le_bytes(trailer[..8].try_into().unwrap());
        if index_offset.checked_add((SEGMENT_INDEX_BYTES + SEGMENT_TRAILER) as u64) != Some(len) {
            return Err(eyre::eyre!("segment {} index offset does not match its length", path.display()));
        }
        Ok(Some((f, index_offset)))
    }

    fn load_from_segment(&self, height: u64) -> Result<Option<StoredBlock>> {
        let id = height / SEGMENT_SPAN;
        let Some((mut f, index_offset)) = self.open_segment(id)? else { return Ok(None) };
        let slot = (height % SEGMENT_SPAN) * 8;
        f.seek(SeekFrom::Start(index_offset + slot))?;
        let mut off = [0u8; 8];
        f.read_exact(&mut off)?;
        let off = u64::from_le_bytes(off);
        if off == 0 {
            return Ok(None);
        }
        // The frame lies whole between the magic and the index, or it is no frame: the
        // slot and the length are held to that before a byte is allocated for the frame.
        let header_fits =
            off >= SEGMENT_MAGIC.len() as u64 && off.checked_add(4).is_some_and(|end| end <= index_offset);
        if !header_fits {
            return Err(eyre::eyre!(
                "corrupt frame for height {height} in segment {id}: its slot points outside the frames"
            ));
        }
        f.seek(SeekFrom::Start(off))?;
        let mut len = [0u8; 4];
        f.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if (off + 4).saturating_add(len as u64) > index_offset {
            return Err(eyre::eyre!(
                "corrupt frame for height {height} in segment {id}: its length runs into the index"
            ));
        }
        let mut bytes = vec![0u8; len];
        f.read_exact(&mut bytes)?;
        let block: StoredBlock = bincode::deserialize(&bytes)
            .wrap_err_with(|| format!("corrupt frame for height {height} in segment {id}"))?;
        if block.height != height {
            return Err(eyre::eyre!("segment {id} slot for {height} holds height {}", block.height));
        }
        Ok(Some(block))
    }

    /// Heights present in one segment (from its index; one 8 KB read).
    fn segment_heights(&self, id: u64) -> Result<Vec<u64>> {
        let Some((mut f, index_offset)) = self.open_segment(id)? else { return Ok(Vec::new()) };
        f.seek(SeekFrom::Start(index_offset))?;
        let mut index = vec![0u8; SEGMENT_INDEX_BYTES];
        f.read_exact(&mut index)?;
        let base = id * SEGMENT_SPAN;
        Ok(index
            .chunks_exact(8)
            .enumerate()
            .filter(|(_, c)| u64::from_le_bytes((*c).try_into().unwrap()) != 0)
            .map(|(i, _)| base + i as u64)
            .collect())
    }

    /// Pack the per-height files of segment `id` into its segment file, then delete them.
    /// Idempotent. Returns the number of per-height files retired; a span the packing
    /// guard set aside retires none. [`Self::pack_segment`] is the same step with its
    /// outcome spelled out.
    pub fn compact_segment(&self, id: u64) -> Result<usize> {
        Ok(match self.pack_segment(id)? {
            PackOutcome::Packed { files } | PackOutcome::Merged { files, .. } => files,
            PackOutcome::Nothing | PackOutcome::Skipped(_) => 0,
        })
    }

    /// Pack the per-height files of segment `id`, one packing at a time per store.
    ///
    /// - No segment yet: the files are streamed into a new segment.
    /// - A segment already: a file whose bytes the segment holds in its slot is a copy
    ///   and is removed; any other file (a height the segment lacks, or bytes that differ
    ///   from the slot's frame) is merged, by rebuilding the segment from its own frames
    ///   plus those files.
    ///
    /// Every write goes through [`packing_guard`] first and through one temp file that is
    /// read back whole before the rename and removed on every other way out. A per-height
    /// file is removed only after the segment that holds it has its name. A file that
    /// does not decode as the block of its height is neither merged nor removed, and its
    /// span is left exactly as it is. An error sets the id aside for this process; a
    /// guard that finds no room sets it aside until the block disk shows the room or
    /// stops reading low ([`Self::compact_next`]). The served floor is not moved.
    pub fn pack_segment(&self, id: u64) -> Result<PackOutcome> {
        let _guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = self.pack_segment_locked(id);
        let mut set_aside = self.compact_set_aside.lock().unwrap_or_else(|e| e.into_inner());
        match &outcome {
            // A low spell ends by itself: the span is a candidate again right after it.
            Ok(PackOutcome::Skipped(PackRefusal::SeatLow)) => {}
            // Set aside with the size of the temp file the guard refused.
            Ok(PackOutcome::Skipped(PackRefusal::NoRoom)) => {
                set_aside.insert(id, Some(self.refused_temp_bytes.load(Ordering::Relaxed)));
            }
            Err(_) => {
                set_aside.insert(id, None);
            }
            Ok(PackOutcome::Nothing | PackOutcome::Packed { .. } | PackOutcome::Merged { .. }) => {
                set_aside.remove(&id);
            }
        }
        outcome
    }

    fn pack_segment_locked(&self, id: u64) -> Result<PackOutcome> {
        if self.block_disk_low() {
            self.note_packing_skipped(id, PackRefusal::SeatLow, 0, FreeSpace::UNKNOWN, 0, 0);
            return Ok(PackOutcome::Skipped(PackRefusal::SeatLow));
        }
        self.low_skip_said.store(false, Ordering::Relaxed);

        let base = id * SEGMENT_SPAN;
        let files = self.span_files(base)?;
        if files.is_empty() {
            return Ok(PackOutcome::Nothing);
        }
        let seg_path = self.segment_path(id);
        let old = match Self::open_segment_at(&seg_path)? {
            Some((f, index_offset)) => {
                let slots = segment_slots(&f, index_offset, base)?;
                Some((f, slots))
            }
            None => None,
        };

        // `held`: files the segment holds byte for byte (copies). `merge`: files whose
        // bytes go into the segment that is written now. Each is (height, length).
        let mut held: Vec<(u64, u64)> = Vec::new();
        let mut merge: Vec<(u64, u64)> = Vec::new();
        match &old {
            None => merge = files,
            Some((f, slots)) => {
                for (h, _) in files {
                    let bytes = match std::fs::read(self.block_path(h)) {
                        Ok(b) => b,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e).wrap_err_with(|| format!("reading block {h} for compaction")),
                    };
                    // A file that is not the block of its height is neither merged nor
                    // removed: the span stays exactly as it is.
                    check_source(h, &bytes)?;
                    let same = match slots[(h - base) as usize] {
                        Slot::Frame { offset, len } if len as usize == bytes.len() => read_frame(f, offset, len)? == bytes,
                        _ => false,
                    };
                    if same {
                        held.push((h, bytes.len() as u64));
                    } else {
                        merge.push((h, bytes.len() as u64));
                    }
                }
            }
        }
        let tmp = seg_path.with_extension("tmp");
        if old.is_some() && merge.is_empty() {
            // Copies only: nothing is written, so nothing is asked of the guard.
            let retired = self.remove_packed_files(&held, &tmp)?;
            return Ok(if retired == 0 { PackOutcome::Nothing } else { PackOutcome::Merged { files: retired, merged: 0 } });
        }

        // The plan of the new segment, slot by slot: where the frame comes from and how
        // long it is. The heights it holds are the segment's own slots plus the merged
        // files; a merged file takes the place of its slot's frame.
        let mut plan: Vec<Option<(FrameSource, u64)>> = match &old {
            None => vec![None; SEGMENT_SPAN as usize],
            Some((_, slots)) => slots
                .iter()
                .map(|slot| match *slot {
                    Slot::Frame { offset, len } => Some((FrameSource::Frame { offset, len }, len as u64)),
                    Slot::Absent | Slot::Damaged => None,
                })
                .collect(),
        };
        for (h, len) in &merge {
            plan[(*h - base) as usize] = Some((FrameSource::File, *len));
        }
        if let Some((_, slots)) = &old {
            let lost = slots.iter().zip(plan.iter()).position(|(slot, planned)| *slot == Slot::Damaged && planned.is_none());
            if let Some(i) = lost {
                return Err(eyre::eyre!(
                    "segment {id}: the frame of height {} does not read back and no block file replaces it — nothing changed",
                    base + i as u64
                ));
            }
        }
        let temp_bytes = plan
            .iter()
            .flatten()
            .fold((SEGMENT_MAGIC.len() + SEGMENT_INDEX_BYTES + SEGMENT_TRAILER) as u64, |sum, (_, len)| {
                sum.saturating_add(4).saturating_add(*len)
            });

        // THE GUARD: the temp file stands whole before a byte is freed.
        let free = self.free_space();
        let floor = self.packing_floor();
        let margin = packing_margin(temp_bytes);
        if let Err(refusal) = packing_guard(free, temp_bytes, floor, margin, self.block_disk_low()) {
            self.refused_temp_bytes.store(temp_bytes, Ordering::Relaxed);
            self.note_packing_skipped(id, refusal, temp_bytes, free, floor, margin);
            return Ok(PackOutcome::Skipped(refusal));
        }

        // From here to the rename every way out removes the temp file (`temp`'s drop).
        let mut temp = PackTemp { store: self, path: tmp.clone(), armed: true };
        self.pack_step(PackStep::Create, &tmp)?;
        let file = std::fs::File::create(&tmp).wrap_err_with(|| format!("creating {}", tmp.display()))?;
        let mut out = std::io::BufWriter::with_capacity(PACK_BUFFER_BYTES, file);
        let index = stream_segment(
            &mut out,
            base,
            |h| match plan[(h - base) as usize] {
                None => Ok(None),
                Some((FrameSource::File, _)) => match std::fs::read(self.block_path(h)) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) => Err(e).wrap_err_with(|| format!("reading block {h} for compaction")),
                },
                Some((FrameSource::Frame { offset, len }, _)) => match &old {
                    Some((f, _)) => read_frame(f, offset, len).map(Some),
                    None => Err(eyre::eyre!("segment {id} has no earlier file to read height {h} from")),
                },
            },
            |step, written| {
                self.pack_temp_bytes.store(written, Ordering::Relaxed);
                self.pack_step(step, &tmp)
            },
        )?;
        self.pack_step(PackStep::Sync, &tmp)?;
        out.flush()?;
        out.get_ref().sync_all()?;
        drop(out);
        self.pack_temp_bytes.store(std::fs::metadata(&tmp)?.len(), Ordering::Relaxed);

        // Read the temp file back whole BEFORE it gets the segment's name: both magics,
        // every slot's frame header, the frames in slot order from the magic to the
        // index, and exactly the planned heights at the offsets that were written.
        self.pack_step(PackStep::Verify, &tmp)?;
        let read_back = read_back_segment(&tmp, base)?;
        for (i, (slot, planned)) in read_back.iter().zip(plan.iter()).enumerate() {
            let as_written = match (*slot, planned) {
                (Slot::Absent, None) => true,
                (Slot::Frame { offset, .. }, Some(_)) => offset == index[i],
                _ => false,
            };
            if !as_written {
                return Err(eyre::eyre!(
                    "segment {id}: the temp file's slot for height {} is not what was written — nothing renamed, nothing removed",
                    base + i as u64
                ));
            }
        }

        let rebuilt = old.is_some();
        drop(old);
        self.pack_step(PackStep::Rename, &tmp)?;
        std::fs::rename(&tmp, &seg_path).wrap_err_with(|| format!("giving segment {id} its name"))?;
        temp.armed = false;
        // After the rename only deletes happen, and only of files the segment holds.
        self.pack_step(PackStep::SyncDir, &tmp)?;
        sync_parent_dir(&seg_path).wrap_err_with(|| format!("syncing the block directory after segment {id}"))?;
        let merged = merge.len();
        held.extend(merge);
        let still_held: u64 = held.iter().map(|(_, len)| *len).sum();
        self.pack_temp_bytes.store(still_held, Ordering::Relaxed);
        let retired = self.remove_packed_files(&held, &tmp)?;
        if rebuilt {
            tracing::info!(segment = id, merged, "block log: late block files merged into their segment");
            Ok(PackOutcome::Merged { files: retired, merged })
        } else {
            Ok(PackOutcome::Packed { files: retired })
        }
    }

    /// The per-height files of the span that starts at `base`, as (height, length).
    fn span_files(&self, base: u64) -> Result<Vec<(u64, u64)>> {
        let mut files = Vec::new();
        for i in 0..SEGMENT_SPAN {
            let h = base + i;
            match std::fs::metadata(self.block_path(h)) {
                Ok(meta) => files.push((h, meta.len())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).wrap_err_with(|| format!("reading block {h} for compaction")),
            }
        }
        Ok(files)
    }

    /// Remove the per-height files `files` (height, length), each of which its segment
    /// holds. Only deletes; a file that is gone already is not counted.
    fn remove_packed_files(&self, files: &[(u64, u64)], tmp: &Path) -> Result<usize> {
        let mut retired = 0usize;
        for (h, len) in files {
            self.pack_step(PackStep::Remove, tmp)?;
            match std::fs::remove_file(self.block_path(*h)) {
                Ok(()) => retired += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).wrap_err_with(|| format!("removing block file {h}")),
            }
            let _ = self
                .pack_temp_bytes
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| Some(held.saturating_sub(*len)));
        }
        Ok(retired)
    }

    /// One line and one count for a packing the guard set aside. A low spell says its
    /// line once and counts once, however many passes it lasts.
    fn note_packing_skipped(&self, id: u64, why: PackRefusal, temp_bytes: u64, free: FreeSpace, floor: u64, margin: u64) {
        match why {
            PackRefusal::SeatLow => {
                if !self.low_skip_said.swap(true, Ordering::Relaxed) {
                    self.packings_skipped.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        segment = id,
                        "block log: packing skipped while the block disk reads low (per-height files kept)"
                    );
                }
            }
            PackRefusal::NoRoom => {
                self.packings_skipped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    segment = id,
                    needed_bytes = temp_bytes,
                    free_bytes = ?free.bytes,
                    free_file_entries = ?free.file_entries,
                    floor_bytes = floor,
                    margin_bytes = margin,
                    "block log: packing skipped, free space would fall under the floor plus the margin (per-height files kept; tried again when the block disk has the room or stops reading low, and at the next start)"
                );
            }
        }
    }

    /// A packing passes each of its steps through here. The node has nothing to say; a
    /// test stops the packing at the step it names.
    #[cfg(not(test))]
    #[inline]
    fn pack_step(&self, _step: PackStep, _tmp: &Path) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(test)]
    fn pack_step(&self, step: PackStep, tmp: &Path) -> std::io::Result<()> {
        match self.pack_hook.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(hook) => hook(step, tmp),
            None => Ok(()),
        }
    }

    #[cfg(test)]
    fn set_pack_hook(&self, hook: impl Fn(PackStep, &Path) -> std::io::Result<()> + Send + Sync + 'static) {
        let hook: PackHook = Box::new(hook);
        *self.pack_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    #[cfg(test)]
    fn clear_pack_hook(&self) {
        *self.pack_hook.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The start-time cleanup of the block directory: remove every temp file a block
    /// write (`b{height}.tmp`), the drain of held blocks (`b{height}.drain.tmp`) or a
    /// packing (`seg{id}.tmp`) left there, and answer how many were removed. Nothing else is touched: no block file, no segment, no file of
    /// another name, no directory. Call it at start, before the first block write and
    /// the first packing of the run, never beside a block write (it would take that
    /// write's temp file away).
    #[allow(dead_code)] // called by the node's start
    pub fn remove_stale_block_temps(&self) -> Result<usize> {
        let _guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;
        for entry in std::fs::read_dir(&self.blocks_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if !is_block_temp_name(&name.to_string_lossy()) || entry.file_type()?.is_dir() {
                continue;
            }
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).wrap_err_with(|| format!("removing {}", entry.path().display())),
            }
        }
        if removed > 0 {
            // Best effort: a temp file that comes back after a power cut is removed by
            // the next start.
            let _ = sync_parent_dir(&self.block_path(0));
        }
        Ok(removed)
    }

    /// Segment ids whose whole span lies at-or-below `through` and that still have
    /// per-height files (candidates for compaction), ascending.
    ///
    /// Every packing pass starts with this listing of the block directory, and the
    /// listing also counts the block files that stand beside a segment of their own span,
    /// whatever `through` is ([`Self::late_files`]).
    pub fn compactable_segments(&self, through: u64) -> Result<Vec<u64>> {
        let mut ids = std::collections::BTreeSet::new();
        // Block files per span, and the spans that have a segment.
        let mut loose: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
        let mut packed = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&self.blocks_dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if let Some(num) = name.strip_prefix('b').and_then(|s| s.strip_suffix(".bin")) {
                if let Ok(h) = num.parse::<u64>() {
                    let id = h / SEGMENT_SPAN;
                    *loose.entry(id).or_insert(0) += 1;
                    if (id + 1) * SEGMENT_SPAN - 1 <= through {
                        ids.insert(id);
                    }
                }
            } else if let Some(num) = name.strip_prefix("seg").and_then(|s| s.strip_suffix(".hkb")) {
                if let Ok(id) = num.parse::<u64>() {
                    packed.insert(id);
                }
            }
        }
        let late: u64 = loose.iter().filter(|(id, _)| packed.contains(*id)).map(|(_, files)| *files).sum();
        self.late_files.store(late, Ordering::Relaxed);
        // A span with a height that is still held on the home disk waits: its block file
        // comes with the drain, and the span is packed once, with every block it has.
        if !ids.is_empty() {
            if let Ok(held) = self.held_files() {
                for (height, _) in held {
                    ids.remove(&(height / SEGMENT_SPAN));
                }
            }
        }
        Ok(ids.into_iter().collect())
    }

    /// One step of the snapshot-time pass: pack the oldest candidate at or below
    /// `through` that this process has not set aside, and answer its id with what
    /// happened (`None`: no such candidate). A span whose packing ended in an error is
    /// set aside until the next start, so it does not hold back the spans after it. A
    /// span for which the guard found no room is set aside as well, and is a candidate
    /// again as soon as a pass finds that the block disk has the room for the temp file
    /// that was refused (free space less that file at or above the floor plus the
    /// margin), or once the block disk has stopped reading low
    /// ([`Self::set_block_disk_low`]). While the block disk reads low the oldest
    /// candidate stays the answer and nothing is packed.
    pub fn compact_next(&self, through: u64) -> Result<Option<(u64, Result<PackOutcome>)>> {
        let ids = self.compactable_segments(through)?;
        self.release_spans_set_aside_for_room(false);
        let set_aside = self.compact_set_aside.lock().unwrap_or_else(|e| e.into_inner());
        let next = ids.into_iter().find(|id| !set_aside.contains_key(id));
        drop(set_aside);
        Ok(next.map(|id| (id, self.pack_segment(id))))
    }

    /// Compact the oldest compactable segment (≤ `through`) that this process has not
    /// set aside ([`Self::compact_next`]) on a detached thread; a no-op if a compaction
    /// is already running. Called at snapshot time so the commit path never waits on a
    /// segment rewrite. After a packing of this process has ended in a panic, no span is
    /// packed from here until the next start, and one ERROR says so.
    pub fn compact_one_background(self: &std::sync::Arc<Self>, through: u64) {
        match self.compact_lock.try_lock() {
            Ok(_free) => {}
            Err(std::sync::TryLockError::WouldBlock) => return,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                if !self.compact_poison_said.swap(true, Ordering::Relaxed) {
                    tracing::error!(
                        "block log: a packing of this process ended in a panic; no span is packed at a state image until the next start (the block files are kept and every block is served). Report this line and restart the node"
                    );
                }
                return;
            }
        }
        let store = self.clone();
        let _ = std::thread::Builder::new().name("hk-compact".into()).spawn(move || {
            match store.compact_next(through) {
                Ok(Some((id, Ok(PackOutcome::Packed { files })))) => {
                    tracing::info!(segment = id, files, "block log: segment compacted")
                }
                Ok(Some((id, Ok(PackOutcome::Merged { files, merged })))) => {
                    tracing::info!(segment = id, files, merged, "block log: segment compacted")
                }
                // A span the guard set aside has said its one line already.
                Ok(Some((_, Ok(PackOutcome::Nothing | PackOutcome::Skipped(_))))) | Ok(None) => {}
                Ok(Some((id, Err(e)))) => tracing::warn!(
                    %e,
                    segment = id,
                    "block log: compaction failed (files kept; this segment is tried again at the next start)"
                ),
                Err(e) => tracing::warn!(%e, "block log: could not list segments"),
            }
        });
    }

    /// Retention (`HK_RETAIN_BLOCKS`): delete whole segments whose every height is
    /// older than `tip - retain`. Never touches per-height files or the segment that
    /// holds `tip - retain` itself. Returns the first height still on disk after
    /// pruning (`None` = nothing pruned).
    pub fn prune_below(&self, tip: u64, retain: u64) -> Result<Option<u64>> {
        if retain == 0 || tip <= retain {
            return Ok(None);
        }
        let keep_from = tip - retain;
        let keep_seg = keep_from / SEGMENT_SPAN;
        let mut pruned = false;
        for entry in std::fs::read_dir(&self.blocks_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(num) = name.strip_prefix("seg").and_then(|s| s.strip_suffix(".hkb")) {
                if let Ok(id) = num.parse::<u64>() {
                    if id < keep_seg {
                        std::fs::remove_file(entry.path())
                            .wrap_err_with(|| format!("pruning segment {id}"))?;
                        pruned = true;
                    }
                }
            }
        }
        Ok(pruned.then_some(keep_seg * SEGMENT_SPAN))
    }

    // ---- snapshot ----

    /// Write the state image, whole or not at all, under the newest image's name
    /// (`snapshot4.bin`). After a start that did not run on the file under that name
    /// ([`Self::set_newest_image_not_used`]) that file is first copied aside, once
    /// ([`Self::keep_unused_image_once`]), and the image that is written here ends that
    /// state: from then on the file under the name is an image of this process.
    pub fn save_snapshot(&self, snap: &NodeSnapshot) -> Result<()> {
        let bytes = bincode::serialize(snap)?;
        self.keep_unused_image_once();
        write_atomic(&self.snapshot_path, &bytes).wrap_err("writing snapshot")?;
        self.newest_image_unused.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// The node's word at a start that does NOT run on the file that stands as
    /// `snapshot4.bin`: the file did not pass the node's checks, and the node runs on
    /// another image or on none. Until this process has written an image of its own
    /// ([`Self::save_snapshot`]):
    ///
    /// - no copy is made over the kept previous image
    ///   ([`Self::keep_previous_snapshot_for_next_image`]): the file under the newest name
    ///   is not an image to keep, and the kept previous image may be the one the node runs
    ///   on;
    /// - the first image write copies the file aside before it takes the name, once, as
    ///   `snapshot4.bin.failed`, so that it can be looked at.
    #[allow(dead_code)] // called by the node's restore
    pub fn set_newest_image_not_used(&self) {
        self.newest_image_unused.store(true, Ordering::SeqCst);
    }

    /// Whether the node said that its start does not run on the file under the newest
    /// image's name, and this process has written no image since.
    #[allow(dead_code)] // read by the node's tests and by the kept previous image
    pub fn newest_image_not_used(&self) -> bool {
        self.newest_image_unused.load(Ordering::SeqCst)
    }

    /// The copy of the file a start did not run on, BEFORE the first image of this process
    /// takes its name: `snapshot4.bin` is copied to `snapshot4.bin.failed` in the home, in
    /// the place of a file of that name, so one is kept. It is made once per process, and
    /// only after [`Self::set_newest_image_not_used`]. No start reads the copy. A copy that
    /// cannot be made is one WARN, and the image is written all the same.
    fn keep_unused_image_once(&self) {
        if !self.newest_image_unused.load(Ordering::SeqCst) {
            return;
        }
        if self.unused_image_kept.swap(true, Ordering::SeqCst) {
            return;
        }
        let kept = self.home.join(UNUSED_IMAGE_NAME);
        match std::fs::copy(&self.snapshot_path, &kept) {
            Ok(_) => {
                // Best effort: the copy is for a person to look at.
                let _ = std::fs::OpenOptions::new().write(true).open(&kept).and_then(|copy| copy.sync_all());
                let _ = sync_parent_dir(kept.as_path());
                tracing::info!(
                    file = %kept.display(),
                    "the state image this start did not run on is kept under this name before the next state image takes its place. Keep the file to look at, or delete it; no start reads it"
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = std::fs::remove_file(&kept);
                tracing::warn!(
                    %e,
                    file = %kept.display(),
                    "the state image this start did not run on could not be copied aside before the next state image takes its place: the new image is written all the same"
                );
            }
        }
    }

    pub fn load_snapshot(&self) -> Result<Option<NodeSnapshot>> {
        // Both formats may coexist on a node that has run v0.11 and v0.12 binaries
        // (e.g. a rolled-back voter: a stale snapshot2.bin from the newer binary next
        // to a FRESHER snapshot.bin written by the older one afterwards). Never let
        // the file format decide — load whatever is present and resume from the
        // HIGHEST height. (Lesson from the aborted v0.12.1 roll, 2026-09-02.)
        let mut candidates: Vec<NodeSnapshot> = Vec::new();
        if self.snapshot_path.exists() {
            let bytes = std::fs::read(&self.snapshot_path)?;
            candidates.push(bincode::deserialize(&bytes).wrap_err("corrupt snapshot4.bin")?);
        }
        if self.v3_snapshot_path.exists() {
            let bytes = std::fs::read(&self.v3_snapshot_path)?;
            let snap: V3NodeSnapshot = bincode::deserialize(&bytes).wrap_err("corrupt snapshot3.bin")?;
            candidates.push(snap.into());
        }
        if self.v2_snapshot_path.exists() {
            let bytes = std::fs::read(&self.v2_snapshot_path)?;
            let snap: V2NodeSnapshot = bincode::deserialize(&bytes).wrap_err("corrupt snapshot2.bin")?;
            candidates.push(snap.into());
        }
        if self.legacy_snapshot_path.exists() {
            let bytes = std::fs::read(&self.legacy_snapshot_path)?;
            let snap: LegacyNodeSnapshot =
                bincode::deserialize(&bytes).wrap_err("corrupt snapshot.bin (legacy)")?;
            candidates.push(snap.into());
        }
        // Highest height wins regardless of format (a rolled-back voter may have a
        // fresher older-format file next to a stale newer one).
        Ok(candidates.into_iter().max_by_key(|s| s.height))
    }

    // ---- the candidates of the state image at a start ----

    fn snapshot_candidate_path(&self, name: SnapshotName) -> &Path {
        match name {
            SnapshotName::Current => self.snapshot_path.as_path(),
            SnapshotName::Previous => self.prev_snapshot_path.as_path(),
            SnapshotName::V3 => self.v3_snapshot_path.as_path(),
            SnapshotName::V2 => self.v2_snapshot_path.as_path(),
            SnapshotName::Legacy => self.legacy_snapshot_path.as_path(),
        }
    }

    /// Read ONE candidate of the state image, on its own: absent, an image that decodes,
    /// a file that does not decode, or a file that could not be read. Nothing is renamed
    /// and no other file is looked at, so a file that does not decode says nothing about
    /// the others. Whether the node runs on an image that decodes (its recomputed
    /// commitment, its validator list) is the caller's check.
    #[allow(dead_code)] // called by the node's restore, one candidate at a time
    pub fn read_snapshot_candidate(&self, name: SnapshotName) -> SnapshotRead {
        let bytes = match std::fs::read(self.snapshot_candidate_path(name)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SnapshotRead::Absent,
            Err(e) => return SnapshotRead::Unreadable(e.to_string()),
        };
        let decoded: std::result::Result<NodeSnapshot, bincode::Error> = match name {
            SnapshotName::Current | SnapshotName::Previous => bincode::deserialize::<NodeSnapshot>(&bytes),
            SnapshotName::V3 => bincode::deserialize::<V3NodeSnapshot>(&bytes).map(NodeSnapshot::from),
            SnapshotName::V2 => bincode::deserialize::<V2NodeSnapshot>(&bytes).map(NodeSnapshot::from),
            SnapshotName::Legacy => bincode::deserialize::<LegacyNodeSnapshot>(&bytes).map(NodeSnapshot::from),
        };
        match decoded {
            Ok(image) => SnapshotRead::Image(Box::new(image)),
            Err(e) => SnapshotRead::Undecodable(e.to_string()),
        }
    }

    /// The candidates of the state image that stand in the home, in the order the caller
    /// tries them: first those that decode, the highest height first (equal heights in
    /// the order of [`SnapshotName::ALL`], so the newest format comes first), then those
    /// that do not decode or could not be read, in the order of the names. A name with
    /// no file is left out.
    ///
    /// Each file is read and decoded on its own and dropped before the next is read, so
    /// one image is in memory at a time. The caller then reads the candidates one by one
    /// in this order ([`Self::read_snapshot_candidate`]), runs its checks, and installs
    /// the first that passes; only after that does it name the ones that failed to
    /// [`Self::set_failed_snapshots_aside`].
    #[allow(dead_code)] // called by the node's restore
    pub fn snapshot_candidates(&self) -> Vec<SnapshotCandidate> {
        let mut decoding: Vec<(u64, SnapshotName)> = Vec::new();
        let mut failing: Vec<SnapshotCandidate> = Vec::new();
        for name in SnapshotName::ALL.iter().copied() {
            match self.read_snapshot_candidate(name) {
                SnapshotRead::Absent => {}
                SnapshotRead::Image(image) => decoding.push((image.height, name)),
                SnapshotRead::Undecodable(why) => {
                    failing.push(SnapshotCandidate { name, state: CandidateState::Undecodable(why) })
                }
                SnapshotRead::Unreadable(why) => {
                    failing.push(SnapshotCandidate { name, state: CandidateState::Unreadable(why) })
                }
            }
        }
        // A stable sort: equal heights keep the order of the names.
        decoding.sort_by_key(|(height, _)| std::cmp::Reverse(*height));
        decoding
            .into_iter()
            .map(|(height, name)| SnapshotCandidate { name, state: CandidateState::Decodes { height } })
            .chain(failing)
            .collect()
    }

    /// Set aside the candidates in `failed`, AFTER the candidate `installed` has passed
    /// the caller's checks and is installed. Each is renamed (its name with `.unreadable`
    /// appended, in the home; never removed), and the answer says what was done with
    /// each name, in the order given.
    ///
    /// - `snapshot4.bin` is NEVER renamed, whatever the caller names: the next image the
    ///   node writes takes its place atomically, and a file under that name is what an
    ///   older release starts from.
    /// - The installed image is never renamed.
    /// - While no file stands at the name of `installed`, nothing is renamed at all: a
    ///   start at which no candidate passed leaves every file under its name.
    #[allow(dead_code)] // called by the node's restore, after it installed an image
    pub fn set_failed_snapshots_aside(
        &self,
        installed: SnapshotName,
        failed: &[SnapshotName],
    ) -> Vec<(SnapshotName, SetAside)> {
        let stands = std::fs::metadata(self.snapshot_candidate_path(installed)).is_ok();
        let mut renamed = false;
        let mut done = Vec::with_capacity(failed.len());
        for name in failed.iter().copied() {
            let outcome = if !stands || name == SnapshotName::Current || name == installed {
                SetAside::Kept
            } else {
                set_file_aside(self.snapshot_candidate_path(name))
            };
            renamed |= matches!(outcome, SetAside::Renamed(_));
            done.push((name, outcome));
        }
        if renamed {
            // Best effort: a name that comes back after a power cut is a candidate the
            // next start reads and sets aside again.
            let _ = sync_parent_dir(self.snapshot_path.as_path());
        }
        done
    }

    // ---- S2: persisted search index ----

    /// Persist the node-local search index (atomic; `index3.bin`).
    pub fn save_index(&self, ix: &PersistedIndex) -> Result<()> {
        let bytes = bincode::serialize(ix)?;
        write_atomic(&self.index_path, &bytes).wrap_err("writing search index")
    }

    /// The persisted search index, if any. A corrupt file is treated as absent (the
    /// index is derivable: the background pass rebuilds it from the block log).
    pub fn load_index(&self) -> Option<PersistedIndex> {
        let bytes = std::fs::read(&self.index_path).ok()?;
        match bincode::deserialize::<PersistedIndex>(&bytes) {
            Ok(ix) => Some(ix),
            Err(e) => {
                tracing::warn!(%e, "index3.bin unreadable — the search index will be rebuilt from the block log");
                None
            }
        }
    }

    // ---- S3: snapshot rotation knob ----

    /// Keep the previous snapshot as `snapshot4.prev.bin` (`HK_KEEP_PREV_SNAPSHOT=1`):
    /// an operator's escape hatch if the newest image ever fails its commitment check,
    /// and a candidate the node reads by itself at a start
    /// ([`Self::snapshot_candidates`]). The copy is made by
    /// [`Self::keep_previous_snapshot`]: whole and synced, or not at all. No copy is made
    /// while the file under the newest image's name is one the start did not run on
    /// ([`Self::keep_previous_snapshot_for_next_image`]).
    pub fn rotate_snapshot_if_configured(&self) {
        if std::env::var("HK_KEEP_PREV_SNAPSHOT").map(|v| v == "1").unwrap_or(false) {
            if let Err(e) = self.keep_previous_snapshot_for_next_image() {
                tracing::warn!(%e, "could not keep the previous snapshot");
            }
        }
    }

    /// [`Self::keep_previous_snapshot`] as the writer of the state image calls it before an
    /// image: the copy is made unless the node said that its start does not run on the
    /// file under the newest image's name ([`Self::set_newest_image_not_used`]) and this
    /// process has written no image since. `Ok(false)` then, and nothing is written: the
    /// kept previous image stays as it is until an image of this process stands under the
    /// newest name.
    pub fn keep_previous_snapshot_for_next_image(&self) -> std::io::Result<bool> {
        if self.newest_image_not_used() {
            return Ok(false);
        }
        self.keep_previous_snapshot()
    }

    /// Copy the state image that stands (`snapshot4.bin`) to `snapshot4.prev.bin`, BEFORE
    /// the next image takes its name. The copy is written to `snapshot4.prev.tmp`, synced,
    /// and renamed over the kept name, and the home is synced: a stop at any moment leaves
    /// the kept name with the copy it had or with the new one, whole. `Ok(false)`: no
    /// image stands, and nothing was written. One caller at a time (the writer of the
    /// state image).
    pub fn keep_previous_snapshot(&self) -> std::io::Result<bool> {
        let tmp = self.prev_snapshot_path.with_extension("tmp");
        match std::fs::copy(&self.snapshot_path, &tmp) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        }
        let renamed = std::fs::OpenOptions::new()
            .write(true)
            .open(&tmp)
            .and_then(|copy| copy.sync_all())
            .and_then(|()| std::fs::rename(&tmp, &self.prev_snapshot_path));
        if let Err(e) = renamed {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        sync_parent_dir(self.prev_snapshot_path.as_path())?;
        Ok(true)
    }

    // ---- mempool WAL ----

    /// Append one admitted tx: u32-LE length + bincode frame. The frame is written and
    /// synced under the small lock of the pool log, so it lands whole in the file that
    /// is the log, before a reset or after it and never inside one. A frame appended
    /// while a reset is open is kept for that reset, which writes it after its bytes.
    pub fn wal_append(&self, tx: &SignedTx) -> Result<()> {
        let frame = bincode::serialize(tx)?;
        let mut wal = self.wal_state.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        f.write_all(&(frame.len() as u32).to_le_bytes())?;
        f.write_all(&frame)?;
        // H6 (v0.13.2): an admission the client was told "accepted" survives a power
        // cut. One fdatasync per admission by default; `HK_WAL_FSYNC=0` trades that
        // for throughput on benches (the storm harness) — never on a public node.
        if wal_fsync_enabled() {
            f.sync_data()?;
        }
        if wal.open_reset.is_some() {
            if wal.kept.len() + 4 + frame.len() > WAL_KEEP_MAX_BYTES {
                // More than an open reset keeps in memory: the reset is given up (its
                // write answers an error), and the log stays as it is, with this frame.
                wal.open_reset = None;
                wal.kept = Vec::new();
            } else {
                wal.kept.extend_from_slice(&(frame.len() as u32).to_le_bytes());
                wal.kept.extend_from_slice(&frame);
            }
        }
        Ok(())
    }

    /// Load every intact frame; a torn tail (crash mid-append) ends the stream.
    pub fn wal_load(&self) -> Vec<SignedTx> {
        let Ok(bytes) = std::fs::read(&self.wal_path) else { return Vec::new() };
        let mut txs = Vec::new();
        let mut off = 0usize;
        while off + 4 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
            off += 4;
            if off + len > bytes.len() {
                break; // torn tail
            }
            match bincode::deserialize::<SignedTx>(&bytes[off..off + len]) {
                Ok(tx) => txs.push(tx),
                Err(_) => break,
            }
            off += len;
        }
        txs
    }

    /// Rewrite the WAL to exactly the given txs (called at snapshot time, after
    /// included txs were pruned — the snapshot carries them; the WAL restarts). The
    /// write and its sync run under the small lock of the pool log. A caller that holds
    /// its pool's lock across this call gets exactly its pool; a caller that builds the
    /// bytes first and writes them outside its pool's lock uses
    /// [`Self::wal_reset_begin`].
    #[cfg_attr(not(test), allow(dead_code))] // the node's image writer resets through `wal_reset_begin`
    pub fn wal_reset<'a>(&self, txs: impl IntoIterator<Item = &'a SignedTx>) -> Result<()> {
        let buf = Self::wal_frames(txs)?;
        let _wal = self.wal_state.lock().unwrap_or_else(|e| e.into_inner());
        write_atomic(&self.wal_path, &buf).wrap_err("resetting mempool WAL")
    }

    /// The bytes of a pool log that holds exactly `txs`: one frame each, as
    /// [`Self::wal_append`] writes them. No lock of the store is taken and no file is
    /// touched: the caller builds the bytes under its own lock and writes them later.
    pub fn wal_frames<'a>(txs: impl IntoIterator<Item = &'a SignedTx>) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        for tx in txs {
            let frame = bincode::serialize(tx)?;
            buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            buf.extend_from_slice(&frame);
        }
        Ok(buf)
    }

    /// BEGIN a reset of the pool log whose bytes the caller builds and writes outside
    /// its pool's lock. The order, for the caller:
    ///
    /// 1. `wal_reset_begin()`, BEFORE the pool is read: from here on every appended
    ///    frame is also kept in memory for this reset.
    /// 2. Build the bytes of the pool ([`Self::wal_frames`]) under the pool's lock, and
    ///    release that lock.
    /// 3. [`WalReset::write`] with the bytes: they are written, followed by the kept
    ///    frames, and synced under the small lock of the pool log alone.
    ///
    /// So a transaction that was admitted after step 2 read the pool is in the log after
    /// the reset: its frame was appended after step 1 and is among the kept ones. A
    /// transaction that step 2 saw and whose frame was appended after step 1 stands in
    /// the log twice, as a frame appended after a reset under the pool's lock does;
    /// the restore takes each transaction once.
    ///
    /// Beginning a reset while another is open gives the earlier one up (its write
    /// answers an error and changes nothing). The kept frames are bounded
    /// ([`WAL_KEEP_MAX_BYTES`]): past that the open reset is given up the same way.
    #[allow(dead_code)] // called by the node's snapshot writer before it reads the pool
    pub fn wal_reset_begin(&self) -> WalReset<'_> {
        let mut wal = self.wal_state.lock().unwrap_or_else(|e| e.into_inner());
        wal.resets_begun += 1;
        let number = wal.resets_begun;
        wal.open_reset = Some(number);
        wal.kept = Vec::new();
        WalReset { store: self, number }
    }

    /// The write of the reset `number` ([`WalReset::write`]).
    fn wal_reset_finish(&self, number: u64, bytes: &[u8]) -> Result<()> {
        let mut wal = self.wal_state.lock().unwrap_or_else(|e| e.into_inner());
        if wal.open_reset != Some(number) {
            return Err(eyre::eyre!(
                "the reset of the mempool WAL was given up (a later reset was begun, or more frames were appended meanwhile than a reset keeps): the log is as it was"
            ));
        }
        wal.open_reset = None;
        let kept = std::mem::take(&mut wal.kept);
        let mut buf = Vec::with_capacity(bytes.len() + kept.len());
        buf.extend_from_slice(bytes);
        buf.extend_from_slice(&kept);
        write_atomic(&self.wal_path, &buf).wrap_err("resetting mempool WAL")
    }
}

/// One slot of a segment's index, as its frame header reads back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// Offset 0: the segment holds no block for the height.
    Absent,
    /// A frame that lies whole between the magic and the index and starts with the
    /// slot's height. `offset` is where its length field stands.
    Frame { offset: u64, len: u32 },
    /// A non-zero offset whose frame does not read back as the block of the slot's
    /// height.
    Damaged,
}

/// Where one frame of a packing comes from.
#[derive(Clone, Copy)]
enum FrameSource {
    /// The per-height file of the height.
    File,
    /// A frame of the segment that is being rebuilt.
    Frame { offset: u64, len: u32 },
}

/// The temp file of one packing. Dropping it removes the file unless the rename has
/// given it the segment's name (`armed == false`), and ends the add-back of the
/// packing's bytes in [`NodeStore::free_space`]: so every way out of a packing that is
/// not the rename, an error and a panic included, leaves no temp file.
struct PackTemp<'a> {
    store: &'a NodeStore,
    path: PathBuf,
    armed: bool,
}

impl Drop for PackTemp<'_> {
    fn drop(&mut self) {
        if self.armed {
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(
                    %e,
                    file = %self.path.display(),
                    "block log: a packing temp file could not be removed (the next start removes it)"
                ),
            }
        }
        self.store.pack_temp_bytes.store(0, Ordering::Relaxed);
    }
}

/// A source of a segment frame must decode as the block of its height: a packing never
/// writes, and never removes, what replay would refuse.
fn check_source(height: u64, bytes: &[u8]) -> Result<()> {
    let block: StoredBlock = bincode::deserialize(bytes)
        .wrap_err_with(|| format!("the stored block for height {height} does not decode — its span is left as it is"))?;
    if block.height != height {
        return Err(eyre::eyre!(
            "the stored block for height {height} holds height {} — its span is left as it is",
            block.height
        ));
    }
    Ok(())
}

/// Write one segment to `out` as a stream, in the layout of the module docs: the magic,
/// one frame (`u32` LE length, then the bytes) for every height of the span that `source`
/// answers, the index of frame offsets, the index offset, the magic. One source is in
/// memory at a time, and each is decoded as the block of its height before it is
/// written. `progress` hears, before each frame and before the index, which step comes
/// and how many bytes were written so far; its error ends the writing. Answers the index
/// as written (0 = no frame for the slot).
fn stream_segment<W: Write>(
    out: &mut W,
    base: u64,
    mut source: impl FnMut(u64) -> Result<Option<Vec<u8>>>,
    mut progress: impl FnMut(PackStep, u64) -> std::io::Result<()>,
) -> Result<Vec<u64>> {
    let mut index = vec![0u64; SEGMENT_SPAN as usize];
    out.write_all(SEGMENT_MAGIC)?;
    let mut at = SEGMENT_MAGIC.len() as u64;
    for i in 0..SEGMENT_SPAN {
        let h = base + i;
        let Some(bytes) = source(h)? else { continue };
        check_source(h, &bytes)?;
        let len = u32::try_from(bytes.len())
            .map_err(|_| eyre::eyre!("the stored block for height {h} is too long for a segment frame"))?;
        progress(PackStep::Frame, at)?;
        index[i as usize] = at;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(&bytes)?;
        at += 4 + bytes.len() as u64;
    }
    progress(PackStep::Index, at)?;
    let mut tail = Vec::with_capacity(SEGMENT_INDEX_BYTES + SEGMENT_TRAILER);
    for offset in &index {
        tail.extend_from_slice(&offset.to_le_bytes());
    }
    tail.extend_from_slice(&at.to_le_bytes());
    tail.extend_from_slice(SEGMENT_MAGIC);
    out.write_all(&tail)?;
    Ok(index)
}

/// Read the index of an open segment and the frame header of every slot: the 4-byte
/// length and the first 8 bytes of the record, which are its height. A slot is a
/// [`Slot::Frame`] only if its frame lies whole between the magic and the index and
/// starts with the slot's own height.
fn segment_slots(f: &std::fs::File, index_offset: u64, base: u64) -> Result<Vec<Slot>> {
    let mut r = f;
    Seek::seek(&mut r, SeekFrom::Start(index_offset))?;
    let mut index = vec![0u8; SEGMENT_INDEX_BYTES];
    Read::read_exact(&mut r, &mut index)?;
    let mut slots = Vec::with_capacity(SEGMENT_SPAN as usize);
    for (i, entry) in index.chunks_exact(8).enumerate() {
        let offset = u64::from_le_bytes(entry.try_into().unwrap());
        if offset == 0 {
            slots.push(Slot::Absent);
            continue;
        }
        let header_fits =
            offset >= SEGMENT_MAGIC.len() as u64 && offset.checked_add(12).is_some_and(|end| end <= index_offset);
        if !header_fits {
            slots.push(Slot::Damaged);
            continue;
        }
        Seek::seek(&mut r, SeekFrom::Start(offset))?;
        let mut header = [0u8; 12];
        Read::read_exact(&mut r, &mut header)?;
        let len = u32::from_le_bytes(header[..4].try_into().unwrap());
        let height = u64::from_le_bytes(header[4..].try_into().unwrap());
        let whole = len >= 8 && offset + 4 + len as u64 <= index_offset;
        slots.push(if whole && height == base + i as u64 { Slot::Frame { offset, len } } else { Slot::Damaged });
    }
    Ok(slots)
}

/// The bytes of the frame whose length field stands at `offset` of an open segment.
fn read_frame(f: &std::fs::File, offset: u64, len: u32) -> Result<Vec<u8>> {
    let mut r = f;
    Seek::seek(&mut r, SeekFrom::Start(offset + 4))?;
    let mut bytes = vec![0u8; len as usize];
    Read::read_exact(&mut r, &mut bytes)?;
    Ok(bytes)
}

/// Read the segment file at `path` back whole: both magics and the index offset
/// ([`NodeStore::open_segment_at`]), every slot's frame header ([`segment_slots`]), and
/// the tiling: the frames stand in slot order, the first right after the magic, each
/// where the one before it ends, the last ending where the index starts. Any slot that
/// does not read back so is an error. Answers the slots.
fn read_back_segment(path: &Path, base: u64) -> Result<Vec<Slot>> {
    let Some((f, index_offset)) = NodeStore::open_segment_at(path)? else {
        return Err(eyre::eyre!("{} is not there to be read back", path.display()));
    };
    let slots = segment_slots(&f, index_offset, base)?;
    let mut next = SEGMENT_MAGIC.len() as u64;
    for (i, slot) in slots.iter().enumerate() {
        match *slot {
            Slot::Absent => {}
            Slot::Frame { offset, len } if offset == next => next = offset + 4 + len as u64,
            _ => {
                return Err(eyre::eyre!(
                    "{}: the frame of height {} does not read back in its place",
                    path.display(),
                    base + i as u64
                ))
            }
        }
    }
    if next != index_offset {
        return Err(eyre::eyre!("{}: the frames do not end where the index starts", path.display()));
    }
    Ok(slots)
}

/// The temp names this node leaves in the block directory: `b{digits}.tmp` (a block
/// write), `b{digits}.drain.tmp` (a block the drain of held blocks writes) and
/// `seg{digits}.tmp` (a packing). No other name is one of them.
fn is_block_temp_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".tmp") else { return false };
    let digits = match stem.strip_suffix(DRAIN_TEMP_MARK) {
        Some(drain_stem) => drain_stem.strip_prefix('b'),
        None => stem.strip_prefix("seg").or_else(|| stem.strip_prefix('b')),
    };
    matches!(digits, Some(d) if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a line that is written at most once in `every` is due at `now`, given when
/// it was last written (`last`). A yes is remembered as written at `now`.
fn line_due(
    last: &std::sync::Mutex<Option<std::time::Instant>>,
    now: std::time::Instant,
    every: std::time::Duration,
) -> bool {
    let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
    let due = match *last {
        Some(written) => now.saturating_duration_since(written) >= every,
        None => true,
    };
    if due {
        *last = Some(now);
    }
    due
}

/// The temp name a hold leaves in the held directory: `b{digits}.tmp`. No other name is
/// one.
fn is_held_temp_name(name: &str) -> bool {
    let digits = name.strip_suffix(".tmp").and_then(|stem| stem.strip_prefix('b'));
    matches!(digits, Some(d) if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The height of a held file by its name, for a name in the exact form a hold writes
/// (`b{height:012}.bin`). Every other name, a file that was set aside included, is no
/// held block.
fn held_height_of(name: &str) -> Option<u64> {
    let height: u64 = name.strip_prefix('b')?.strip_suffix(".bin")?.parse().ok()?;
    (name == format!("b{height:012}.bin")).then_some(height)
}

/// `bytes` as the stored block of `height`, or the reason why they are not: they do not
/// decode, or they hold the block of another height.
fn decode_block(height: u64, bytes: &[u8]) -> std::result::Result<StoredBlock, String> {
    match bincode::deserialize::<StoredBlock>(bytes) {
        Ok(block) if block.height == height => Ok(block),
        Ok(block) => Err(format!("it holds the block of height {}", block.height)),
        Err(e) => Err(format!("it does not decode as a block ({e})")),
    }
}

/// The name a file gets when it is set aside: its own with [`SET_ASIDE_ENDING`]
/// appended, in the same directory.
fn set_aside_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|name| name.to_os_string()).unwrap_or_default();
    name.push(SET_ASIDE_ENDING);
    path.with_file_name(name)
}

/// Rename the file at `path` aside ([`set_aside_path`]). Nothing is removed and nothing
/// is written; a file that was set aside under the same name earlier is replaced, so one
/// is kept.
fn set_file_aside(path: &Path) -> SetAside {
    let aside = set_aside_path(path);
    match std::fs::rename(path, &aside) {
        Ok(()) => SetAside::Renamed(aside),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SetAside::NotThere,
        Err(e) => SetAside::Failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use hk_state::tx::Tx;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "hk-store-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn dummy_tx(nonce: u64) -> SignedTx {
        SignedTx {
            sender: H256([7; 32]),
            nonce,
            payload: Tx::Transfer { to: H256([8; 32]), asset: H256([9; 32]), amount: 5 },
            next_auth: H256([1; 32]),
            lamport_pk: vec![2; 64],
            sig: vec![3; 64],
        }
    }

    fn dummy_cert(height: u64) -> RawCommitCertificate {
        use hk_consensus::{HkHeight, HkValueId};
        use malachitebft_app_channel::app::types::core::Round;
        RawCommitCertificate {
            height: HkHeight::new(height),
            round: Round::ZERO,
            value_id: HkValueId::new([0xAB; 32]),
            commit_signatures: vec![crate::codec::RawCommitSignature {
                address: hk_consensus::HkAddress::new([1; 20]),
                signature: vec![0xCD; 40],
            }],
        }
    }

    #[test]
    fn block_roundtrip_and_height_listing() {
        let home = tmpdir("blocks");
        let store = NodeStore::open(&home).unwrap();
        for h in [3u64, 1, 2] {
            store
                .save_block(&StoredBlock {
                    height: h,
                    value_bytes: vec![h as u8; 10],
                    certificate: dummy_cert(h),
                    agg_valid: h == 2,
                })
                .unwrap();
        }
        assert_eq!(store.block_heights().unwrap(), vec![1, 2, 3], "ascending order");
        let b2 = store.load_block(2).unwrap().expect("stored");
        assert_eq!(b2.height, 2);
        assert_eq!(b2.value_bytes, vec![2u8; 10]);
        assert!(b2.agg_valid);
        assert!(store.load_block(99).unwrap().is_none());
        std::fs::remove_dir_all(&home).ok();
    }

    fn stored(h: u64) -> StoredBlock {
        StoredBlock { height: h, value_bytes: vec![(h % 251) as u8; 40 + (h % 7) as usize], certificate: dummy_cert(h), agg_valid: h % 3 == 0 }
    }

    #[test]
    fn c28_segment_compaction_roundtrip_and_idempotence() {
        let home = tmpdir("seg");
        let store = NodeStore::open(&home).unwrap();
        // segment 1 complete (1024..2047) with one hole, plus a hot tail in segment 2
        for h in (1024..2048).chain(2048..2060) {
            if h == 1500 { continue; }
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compactable_segments(3100).unwrap(), vec![1, 2], "both spans lie at-or-below 3100");
        assert_eq!(store.compactable_segments(2100).unwrap(), vec![1], "segment 2's span ends at 3071 — not yet");
        let retired = store.compact_segment(1).unwrap();
        assert_eq!(retired, 1023, "every per-height file of segment 1 retired");
        assert!(store.segment_path(1).exists());
        assert!(!store.block_path(1024).exists());
        // reads come from the segment now, holes stay holes, the tail is untouched
        let b = store.load_block(1024).unwrap().expect("first height");
        assert_eq!(b.height, 1024);
        let b = store.load_block(2047).unwrap().expect("last height");
        assert_eq!(b.value_bytes, stored(2047).value_bytes);
        assert!(b.agg_valid == (2047 % 3 == 0));
        assert!(store.load_block(1500).unwrap().is_none(), "the hole");
        assert!(store.load_block(2059).unwrap().is_some(), "hot tail per-height file");
        let hs = store.block_heights().unwrap();
        assert_eq!(hs.len(), 1023 + 12);
        assert_eq!(hs[0], 1024);
        assert!(!hs.contains(&1500));
        // idempotent: a second pass finds the segment and nothing to retire
        assert_eq!(store.compact_segment(1).unwrap(), 0);
        // a crash between write and delete: a per-height file reappears, the next pass retires it
        store.save_block(&stored(1030)).unwrap();
        assert_eq!(store.compact_segment(1).unwrap(), 1);
        assert!(store.load_block(1030).unwrap().is_some());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn c28_retention_prunes_whole_old_segments_only() {
        let home = tmpdir("prune");
        let store = NodeStore::open(&home).unwrap();
        for h in 0..3072 { store.save_block(&stored(h)).unwrap(); }
        for id in 0..3 { store.compact_segment(id).unwrap(); }
        assert_eq!(store.prune_below(3071, 0).unwrap(), None, "retain=0 keeps everything");
        // tip 3071, retain 1500 → keep_from 1571 → keep segment 1 and up; segment 0 goes
        assert_eq!(store.prune_below(3071, 1500).unwrap(), Some(1024));
        assert!(store.load_block(5).unwrap().is_none());
        assert!(store.load_block(1024).unwrap().is_some());
        assert_eq!(store.block_heights().unwrap().first().copied(), Some(1024));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn s2_index_roundtrip() {
        let home = tmpdir("index");
        let store = NodeStore::open(&home).unwrap();
        assert!(store.load_index().is_none());
        let ix = PersistedIndex { through_height: 42, tx: vec![([1; 32], 7, 0)], acct: vec![(H256([2; 32]), vec![([1; 32], 7, "transfer".into())])] };
        store.save_index(&ix).unwrap();
        let got = store.load_index().expect("index loads");
        assert_eq!(got.through_height, 42);
        assert_eq!(got.tx.len(), 1);
        assert_eq!(got.acct[0].1[0].2, "transfer");
        std::fs::write(home.join("index3.bin"), b"garbage").unwrap();
        assert!(store.load_index().is_none(), "corrupt index is treated as absent");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn snapshot_roundtrip() {
        let home = tmpdir("snap");
        let store = NodeStore::open(&home).unwrap();
        assert!(store.load_snapshot().unwrap().is_none(), "fresh home has no snapshot");
        let st = hk_state::State::default();
        let snap = NodeSnapshot {
            app_hash: st.state_commitment().0,
            height: 0,
            state: st.to_snapshot(),
            pool_notes: vec![(H256([5; 32]), vec![1, 2, 3])],
            receipts: vec![([6; 32], "ok: 1 event(s)".into())],
            mempool: vec![dummy_tx(4)],
            validators: Vec::new(),
            current_epoch: 2,
            highest_issued_epoch: 3,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        };
        store.save_snapshot(&snap).unwrap();
        let got = store.load_snapshot().unwrap().expect("snapshot loads");
        assert_eq!(got.app_hash, snap.app_hash);
        assert_eq!(got.height, 0);
        assert_eq!(got.pool_notes.len(), 1);
        assert_eq!(got.receipts[0].1, "ok: 1 event(s)");
        assert_eq!(got.mempool[0].nonce, 4);
        assert_eq!(got.current_epoch, 2);
        // The restored Σ recomputes to the recorded commitment (the restore guard).
        let restored = hk_state::State::from_snapshot(got.state);
        assert_eq!(restored.state_commitment().0, got.app_hash);
        std::fs::remove_dir_all(&home).ok();
    }

    /// P6 roll insurance: a `snapshot3.bin` in the v0.18.x layout (no pools, no per-asset
    /// feeds) loads through the v3 mirror at the SAME app_hash — the fleet restarts from
    /// its existing image, never from genesis.
    #[test]
    fn p6_v3_snapshot_loads_through_the_mirror() {
        let home = tmpdir("snap3");
        let store = NodeStore::open(&home).unwrap();
        let st = hk_state::State::default();
        let s3 = st.to_snapshot();
        let v3 = V3NodeSnapshot {
            app_hash: st.state_commitment().0,
            height: 7,
            state: V3StateSnapshot {
                height: s3.height,
                time: s3.time,
                accounts: s3.accounts,
                balances: s3.balances,
                mandates: s3.mandates,
                root_funding: s3.root_funding,
                channels: s3.channels,
                pool: s3.pool,
                fees_burned: s3.fees_burned,
                assets: s3.assets,
            },
            pool_notes: vec![(H256([9; 32]), vec![4, 5])],
            receipts: vec![([1; 32], "ok: 0 event(s)".into())],
            mempool: vec![dummy_tx(2)],
            validators: Vec::new(),
            current_epoch: 5,
            highest_issued_epoch: 6,
        };
        std::fs::write(home.join("snapshot3.bin"), bincode::serialize(&v3).unwrap()).unwrap();
        let got = store.load_snapshot().unwrap().expect("v3 snapshot loads through the mirror");
        assert_eq!(got.height, 7);
        assert_eq!(got.app_hash, v3.app_hash);
        assert!(got.state.pools.is_empty(), "pools restore empty from a v3 file");
        assert!(got.pool_notes_by_asset.is_empty());
        assert_eq!(got.pool_notes.len(), 1);
        assert_eq!(got.current_epoch, 5);
        let restored = hk_state::State::from_snapshot(got.state);
        assert_eq!(restored.state_commitment().0, v3.app_hash, "the restore guard passes on a pre-P6 image");
        // A newer v4 image next to it wins by height (the rolled-back-voter rule).
        let mut v4 = NodeSnapshot {
            app_hash: v3.app_hash,
            height: 9,
            state: hk_state::State::default().to_snapshot(),
            pool_notes: Vec::new(),
            receipts: Vec::new(),
            mempool: Vec::new(),
            validators: Vec::new(),
            current_epoch: 5,
            highest_issued_epoch: 6,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        };
        v4.state.height = 9;
        store.save_snapshot(&v4).unwrap();
        assert_eq!(store.load_snapshot().unwrap().unwrap().height, 9);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn wal_appends_survive_and_torn_tail_is_tolerated() {
        let home = tmpdir("wal");
        let store = NodeStore::open(&home).unwrap();
        store.wal_append(&dummy_tx(0)).unwrap();
        store.wal_append(&dummy_tx(1)).unwrap();
        assert_eq!(store.wal_load().len(), 2);

        // Simulate a crash mid-append: garbage length prefix + partial frame.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(home.join("mempool.wal"))
                .unwrap();
            f.write_all(&(1000u32).to_le_bytes()).unwrap();
            f.write_all(&[0xEE; 7]).unwrap();
        }
        let txs = store.wal_load();
        assert_eq!(txs.len(), 2, "torn tail ignored, intact frames kept");
        assert_eq!(txs[1].nonce, 1);

        // Reset rewrites cleanly.
        let mut q = VecDeque::new();
        q.push_back(dummy_tx(9));
        store.wal_reset(&q).unwrap();
        let txs = store.wal_load();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].nonce, 9);
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- packing: the streamed writer, the guard, the merge of a late block file ----

    /// Free room far above every floor and margin of these tests.
    fn roomy() -> FreeSpace {
        FreeSpace { bytes: Some(1 << 50), file_entries: Some(1 << 30) }
    }

    /// A store in a scratch home whose free-space read is injected ([`roomy`]), so that
    /// no packing of a test depends on the disk of the machine.
    fn store_with_room(tag: &str) -> (PathBuf, std::sync::Arc<NodeStore>) {
        let home = tmpdir(tag);
        let store = std::sync::Arc::new(NodeStore::open(&home).unwrap());
        store.set_free_space_reader(|_| roomy());
        (home, store)
    }

    /// A store whose injected free bytes the test moves through the third answer.
    fn store_with_free_bytes(tag: &str, bytes: u64) -> (PathBuf, std::sync::Arc<NodeStore>, std::sync::Arc<AtomicU64>) {
        let home = tmpdir(tag);
        let store = std::sync::Arc::new(NodeStore::open(&home).unwrap());
        let free = std::sync::Arc::new(AtomicU64::new(bytes));
        let read = free.clone();
        store.set_free_space_reader(move |_| FreeSpace { bytes: Some(read.load(Ordering::Relaxed)), file_entries: None });
        (home, store, free)
    }

    /// The names a directory holds, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn temps_in(dir: &Path) -> Vec<String> {
        names_in(dir).into_iter().filter(|n| n.ends_with(".tmp")).collect()
    }

    /// The segment layout of the module docs, built whole in memory from one source per
    /// slot: the reference the streamed writer is held to, byte for byte. `None` when no
    /// slot has a source.
    fn reference_layout(source: impl Fn(u64) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(SEGMENT_MAGIC);
        let mut index = vec![0u64; SEGMENT_SPAN as usize];
        let mut present = 0usize;
        for i in 0..SEGMENT_SPAN {
            let Some(bytes) = source(i) else { continue };
            index[i as usize] = body.len() as u64;
            body.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            body.extend_from_slice(&bytes);
            present += 1;
        }
        if present == 0 {
            return None;
        }
        let index_offset = body.len() as u64;
        for off in &index {
            body.extend_from_slice(&off.to_le_bytes());
        }
        body.extend_from_slice(&index_offset.to_le_bytes());
        body.extend_from_slice(SEGMENT_MAGIC);
        Some(body)
    }

    /// [`reference_layout`] of the per-height files of segment `id`.
    fn reference_segment(store: &NodeStore, id: u64) -> Option<Vec<u8>> {
        reference_layout(|i| std::fs::read(store.block_path(id * SEGMENT_SPAN + i)).ok())
    }

    /// The bytes of the frame a segment holds for `height`, if its slot reads back.
    fn frame_bytes(store: &NodeStore, height: u64) -> Option<Vec<u8>> {
        let id = height / SEGMENT_SPAN;
        let (f, index_offset) = store.open_segment(id).unwrap()?;
        let slots = segment_slots(&f, index_offset, id * SEGMENT_SPAN).unwrap();
        match slots[(height % SEGMENT_SPAN) as usize] {
            Slot::Frame { offset, len } => Some(read_frame(&f, offset, len).unwrap()),
            _ => None,
        }
    }

    /// Make the `nth` passing of `step` (counted from 0) end in an error. The answer
    /// says whether the temp file stood at that moment.
    fn fail_at(store: &NodeStore, step: PackStep, nth: usize) -> std::sync::Arc<AtomicBool> {
        let temp_stood = std::sync::Arc::new(AtomicBool::new(false));
        let stood = temp_stood.clone();
        let seen = std::sync::atomic::AtomicUsize::new(0);
        store.set_pack_hook(move |at, tmp| {
            if at == step && seen.fetch_add(1, Ordering::Relaxed) == nth {
                stood.store(tmp.exists(), Ordering::Relaxed);
                return Err(std::io::Error::other("no space left on device (injected)"));
            }
            Ok(())
        });
        temp_stood
    }

    /// Change the segment file at `path` in one of four ways, aimed at index slot `slot`
    /// (which holds a frame).
    fn damage(path: &Path, way: usize, slot: usize) -> std::io::Result<()> {
        let mut bytes = std::fs::read(path)?;
        let entry = bytes.len() - SEGMENT_TRAILER - SEGMENT_INDEX_BYTES + slot * 8;
        let offset = u64::from_le_bytes(bytes[entry..entry + 8].try_into().unwrap()) as usize;
        match way {
            // The slot loses its offset.
            0 => bytes[entry..entry + 8].fill(0),
            // The frame no longer starts with its height.
            1 => bytes[offset + 4] ^= 0xFF,
            // The slot points one byte off.
            2 => bytes[entry..entry + 8].copy_from_slice(&(offset as u64 + 1).to_le_bytes()),
            // The file ends one byte early.
            _ => {
                bytes.pop();
            }
        }
        std::fs::write(path, bytes)
    }

    #[test]
    fn a_streamed_segment_is_byte_for_byte_the_segment_layout() {
        let (home, store) = store_with_room("pack-bytes");
        // Span 1 lacks its first height and one inside; span 2 holds every height; span
        // 3 holds three.
        let spans: [Vec<u64>; 3] = [
            (1024..2048).filter(|h| *h != 1024 && *h != 1500).collect(),
            (2048..3072).collect(),
            vec![3072, 3500, 4095],
        ];
        for heights in &spans {
            for h in heights {
                store.save_block(&stored(*h)).unwrap();
            }
        }
        for (heights, id) in spans.iter().zip(1u64..) {
            let reference = reference_segment(&store, id).expect("the span holds blocks");
            assert_eq!(store.pack_segment(id).unwrap(), PackOutcome::Packed { files: heights.len() });
            assert!(
                std::fs::read(store.segment_path(id)).unwrap() == reference,
                "segment {id} has exactly the bytes of the layout"
            );
            for h in heights {
                assert!(!store.block_path(*h).exists());
                let b = store.load_block(*h).unwrap().expect("served from the segment");
                assert_eq!(b.height, *h);
                assert_eq!(b.value_bytes, stored(*h).value_bytes);
                assert_eq!(b.agg_valid, *h % 3 == 0);
            }
        }
        assert!(store.load_block(1024).unwrap().is_none(), "a hole in the first slot stays a hole");
        assert!(store.load_block(1500).unwrap().is_none(), "a hole inside stays a hole");
        assert!(temps_in(store.blocks_dir()).is_empty());
        assert_eq!(store.block_heights().unwrap().len(), 1022 + 1024 + 3);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_span_without_a_block_writes_no_file() {
        let (home, store) = store_with_room("pack-empty");
        store.save_block(&stored(5000)).unwrap(); // a block of another span
        let before = names_in(store.blocks_dir());
        assert!(reference_segment(&store, 2).is_none());
        assert_eq!(store.pack_segment(2).unwrap(), PackOutcome::Nothing);
        assert_eq!(store.compact_segment(2).unwrap(), 0);
        assert_eq!(names_in(store.blocks_dir()), before, "no segment and no temp file");
        assert_eq!(store.packings_skipped(), 0);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_writer_is_handed_one_frame_at_a_time() {
        struct Recording {
            bytes: Vec<u8>,
            largest_write: usize,
        }
        impl Write for Recording {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.largest_write = self.largest_write.max(buf.len());
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // A span of blocks of about 12 KiB each, with holes (the first slot among them).
        let base = 7 * SEGMENT_SPAN;
        let frames: Vec<Option<Vec<u8>>> = (0..SEGMENT_SPAN)
            .map(|i| {
                if i % 97 == 0 {
                    return None;
                }
                let block = StoredBlock {
                    height: base + i,
                    value_bytes: vec![(i % 251) as u8; 12 * 1024 + (i % 5) as usize],
                    certificate: dummy_cert(base + i),
                    agg_valid: i % 2 == 0,
                };
                Some(bincode::serialize(&block).unwrap())
            })
            .collect();
        let largest = frames.iter().flatten().map(|f| f.len()).max().unwrap();
        assert!(largest > SEGMENT_INDEX_BYTES + SEGMENT_TRAILER, "a frame is the largest thing the writer holds");

        let mut out = Recording { bytes: Vec::new(), largest_write: 0 };
        let index =
            stream_segment(&mut out, base, |h| Ok(frames[(h - base) as usize].clone()), |_, _| Ok(())).unwrap();
        assert!(out.largest_write <= largest, "no single write is larger than one frame");
        assert!(out.bytes == reference_layout(|i| frames[i as usize].clone()).unwrap());
        assert_eq!(index.iter().filter(|o| **o != 0).count(), frames.iter().flatten().count());
        assert_eq!(index[0], 0, "a slot without a source has no offset");
    }

    #[test]
    fn a_packing_that_fails_leaves_no_temp_file_and_every_source_file() {
        let (home, store) = store_with_room("pack-fail");
        for h in 1024..1044 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);
        let steps = [
            (PackStep::Create, 0usize),
            (PackStep::Frame, 0),
            (PackStep::Frame, 13),
            (PackStep::Index, 0),
            (PackStep::Sync, 0),
            (PackStep::Verify, 0),
            (PackStep::Rename, 0),
        ];
        for (step, nth) in steps {
            let temp_stood = fail_at(&store, step, nth);
            assert!(store.pack_segment(1).is_err(), "{step:?} #{nth}: the packing ends in an error");
            assert_eq!(
                temp_stood.load(Ordering::Relaxed),
                step != PackStep::Create,
                "{step:?} #{nth}: the temp file stood when the step failed"
            );
            assert_eq!(names_in(&dir), before, "{step:?} #{nth}: no temp file, no segment, every source file");
            assert_eq!(store.free_space(), roomy(), "{step:?} #{nth}: nothing is added back once the temp file is gone");
        }
        store.clear_pack_hook();
        // The block write that follows goes through, and the span is packed whole.
        store.save_block(&stored(1044)).unwrap();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Packed { files: 21 });
        for h in 1024..1045 {
            assert_eq!(store.load_block(h).unwrap().expect("served from the segment").height, h);
        }
        assert_eq!(names_in(&dir), vec!["seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn after_the_rename_only_block_files_the_segment_holds_are_removed() {
        let (home, store) = store_with_room("pack-after-rename");
        for h in 1024..1044 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();
        let reference = reference_segment(&store, 1).unwrap();
        let mut with_segment = names_in(&dir);
        with_segment.push("seg000000001.hkb".to_string());

        // The directory sync after the rename fails: the segment has its name and its
        // bytes, and no block file is removed.
        fail_at(&store, PackStep::SyncDir, 0);
        assert!(store.pack_segment(1).is_err());
        assert!(std::fs::read(store.segment_path(1)).unwrap() == reference);
        assert_eq!(names_in(&dir), with_segment);

        // The sixth removal fails: five copies are gone and every height is served.
        fail_at(&store, PackStep::Remove, 5);
        assert!(store.pack_segment(1).is_err());
        assert_eq!(names_in(&dir).len(), with_segment.len() - 5);
        assert!(temps_in(&dir).is_empty());
        for h in 1024..1044 {
            assert_eq!(store.load_block(h).unwrap().expect("served").height, h);
        }

        store.clear_pack_hook();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 15, merged: 0 });
        assert_eq!(names_in(&dir), vec!["seg000000001.hkb".to_string()]);
        assert!(std::fs::read(store.segment_path(1)).unwrap() == reference, "removing copies writes nothing");
        assert_eq!(store.free_space(), roomy());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_start_cleanup_removes_left_over_temp_files_and_nothing_else() {
        let (home, store) = store_with_room("stale-temps");
        for h in 1024..1034 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 10);
        for h in 2048..2052 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();
        std::fs::write(dir.join("seg000000002.tmp"), b"half a segment").unwrap();
        std::fs::write(dir.join("b000000002050.tmp"), b"half a block").unwrap();
        // Bystanders: names that are no temp name of this node, a directory, and a temp
        // name outside the block directory.
        std::fs::write(dir.join("notes.tmp"), b"keep").unwrap();
        std::fs::write(dir.join("seg.tmp"), b"keep").unwrap();
        std::fs::write(dir.join("b12x.tmp"), b"keep").unwrap();
        std::fs::write(dir.join("seg000000002.tmp.bak"), b"keep").unwrap();
        std::fs::create_dir(dir.join("b000000000007.tmp")).unwrap();
        std::fs::write(home.join("seg000000009.tmp"), b"keep").unwrap();

        let heights = store.block_heights().unwrap();
        let mut expected = names_in(&dir);
        expected.retain(|n| n != "seg000000002.tmp" && n != "b000000002050.tmp");
        assert_eq!(store.remove_stale_block_temps().unwrap(), 2);
        assert_eq!(names_in(&dir), expected);
        assert!(home.join("seg000000009.tmp").exists());
        assert_eq!(store.block_heights().unwrap(), heights, "the same heights are stored");
        assert_eq!(heights.len(), 14);
        assert_eq!(store.remove_stale_block_temps().unwrap(), 0);
        assert_eq!(names_in(&dir), expected);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_packing_guard_keeps_the_floor_plus_the_margin_free() {
        let known = |bytes: u64| FreeSpace { bytes: Some(bytes), file_entries: None };
        let (temp, floor, margin) = (1_000u64, 5_000u64, 300u64);
        // Exactly at the floor plus the margin the packing starts; one byte below it
        // does not.
        assert_eq!(packing_guard(known(temp + floor + margin), temp, floor, margin, false), Ok(()));
        assert_eq!(packing_guard(known(temp + floor + margin - 1), temp, floor, margin, false), Err(PackRefusal::NoRoom));
        assert_eq!(packing_guard(known(temp + floor + margin + 1), temp, floor, margin, false), Ok(()));
        // A temp file larger than the free space never starts, with no floor at all.
        assert_eq!(packing_guard(known(999), 1_000, 0, 0, false), Err(PackRefusal::NoRoom));
        assert_eq!(packing_guard(known(1_000), 1_000, 0, 0, false), Ok(()));
        // The low flag refuses with any number, an unknown one too.
        assert_eq!(packing_guard(known(u64::MAX), temp, floor, margin, true), Err(PackRefusal::SeatLow));
        assert_eq!(packing_guard(FreeSpace::UNKNOWN, temp, floor, margin, true), Err(PackRefusal::SeatLow));
        // Unknown free space never counts as low, whatever is asked of it.
        assert_eq!(packing_guard(FreeSpace::UNKNOWN, u64::MAX, u64::MAX, u64::MAX, false), Ok(()));
        assert_eq!(packing_guard(FreeSpace { bytes: None, file_entries: Some(0) }, temp, floor, margin, false), Ok(()));
        // A floor and a margin that do not fit one number together still refuse.
        assert_eq!(packing_guard(known(u64::MAX - 1), 0, u64::MAX, 1, false), Err(PackRefusal::NoRoom));

        assert_eq!(packing_margin(0), PACK_MARGIN_MIN_BYTES);
        assert_eq!(packing_margin(4 * PACK_MARGIN_MIN_BYTES), PACK_MARGIN_MIN_BYTES);
        assert_eq!(packing_margin(8 * PACK_MARGIN_MIN_BYTES), 2 * PACK_MARGIN_MIN_BYTES);
    }

    #[test]
    fn a_span_that_would_take_free_space_under_the_floor_is_not_packed() {
        let (home, store, free) = store_with_free_bytes("guard-room", 0);
        for h in 1024..1044 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();
        let temp_bytes = reference_segment(&store, 1).unwrap().len() as u64;
        let floor = 10_000_000u64;
        store.set_packing_floor(floor);
        let enough = temp_bytes + floor + packing_margin(temp_bytes);
        let before = names_in(&dir);

        // One byte short: nothing is written, one count, and the span is set aside.
        free.store(enough - 1, Ordering::Relaxed);
        assert!(matches!(
            store.compact_next(2100).unwrap(),
            Some((1, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        assert_eq!(names_in(&dir), before, "no temp file, no segment, every block file");
        assert_eq!(store.packings_skipped(), 1);
        assert!(store.compact_next(2100).unwrap().is_none(), "the pass does not come back to a span it set aside");
        assert_eq!(store.packings_skipped(), 1);
        assert_eq!(store.compact_segment(1).unwrap(), 0, "asked for by its id, the span meets the same guard");
        assert_eq!(store.packings_skipped(), 2);
        assert_eq!(names_in(&dir), before);

        // The block write that follows goes through.
        store.save_block(&stored(2048)).unwrap();

        // Exactly enough: the span is packed.
        free.store(enough, Ordering::Relaxed);
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Packed { files: 20 });
        assert_eq!(store.packings_skipped(), 2);
        assert_eq!(names_in(&dir), vec!["b000000002048.bin".to_string(), "seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn nothing_is_packed_while_the_block_disk_reads_low() {
        let (home, store) = store_with_room("guard-low");
        for h in 1024..1034 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);
        store.set_block_disk_low(true);
        for pass in 1..=3u64 {
            assert!(matches!(
                store.compact_next(5000).unwrap(),
                Some((1, Ok(PackOutcome::Skipped(PackRefusal::SeatLow))))
            ));
            assert_eq!(store.packings_skipped(), 1, "pass {pass}: a low spell counts one skipped packing");
        }
        assert_eq!(names_in(&dir), before);

        // The low spell is over: the same span is the next one packed.
        store.set_block_disk_low(false);
        assert!(matches!(store.compact_next(5000).unwrap(), Some((1, Ok(PackOutcome::Packed { files: 10 })))));
        assert_eq!(store.packings_skipped(), 1);

        // A late block file is not merged while the disk reads low, and is afterwards.
        // The second low spell counts once more, however often it is asked.
        store.save_block(&stored(1500)).unwrap();
        store.set_block_disk_low(true);
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Skipped(PackRefusal::SeatLow));
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Skipped(PackRefusal::SeatLow));
        assert_eq!(store.packings_skipped(), 2);
        assert!(store.block_path(1500).exists());
        store.set_block_disk_low(false);
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 1 });
        assert_eq!(names_in(&dir), vec!["seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_span_that_cannot_be_packed_does_not_hold_back_the_next_one() {
        let (home, store) = store_with_room("pack-next");
        for h in (1024..1034).chain(2048..2058) {
            store.save_block(&stored(h)).unwrap();
        }
        let odd = store.block_path(1040);
        std::fs::write(&odd, b"not a block").unwrap();
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);

        assert!(matches!(store.compact_next(5000).unwrap(), Some((1, Err(_)))));
        assert_eq!(names_in(&dir), before, "the span with the file that does not decode is as it was");
        assert!(matches!(store.compact_next(5000).unwrap(), Some((2, Ok(PackOutcome::Packed { files: 10 })))));
        assert!(store.compact_next(5000).unwrap().is_none());
        assert_eq!(std::fs::read(&odd).unwrap(), b"not a block");
        assert!(!store.segment_path(1).exists());
        for h in 1024..1034 {
            assert!(store.block_path(h).exists());
        }

        // Asked for by its id, as a start does, the span is tried again; once every
        // file of it is a block it is packed.
        assert!(store.compact_segment(1).is_err());
        store.save_block(&stored(1040)).unwrap();
        assert_eq!(store.compact_segment(1).unwrap(), 11);
        assert!(store.compact_next(5000).unwrap().is_none());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_late_block_file_is_merged_and_its_height_is_then_served_from_the_segment() {
        let (home, store) = store_with_room("merge");
        for h in (1024..2048).filter(|h| *h != 1500) {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 1023);
        assert!(store.load_block(1500).unwrap().is_none());
        store.set_disk_min(1501);

        // The block of 1500 arrives after its span became a segment.
        store.save_block(&stored(1500)).unwrap();
        let late = std::fs::read(store.block_path(1500)).unwrap();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 1 });
        assert!(!store.block_path(1500).exists());
        assert_eq!(names_in(store.blocks_dir()), vec!["seg000000001.hkb".to_string()]);
        assert_eq!(frame_bytes(&store, 1500).expect("the segment holds the height"), late, "the same bytes");
        let b = store.load_block(1500).unwrap().expect("served from the segment");
        assert_eq!(b.value_bytes, stored(1500).value_bytes);

        // The rebuilt segment is byte for byte the segment of all 1,024 heights, and
        // every height answers.
        let (whole_home, whole) = store_with_room("merge-whole");
        for h in 1024..2048 {
            whole.save_block(&stored(h)).unwrap();
        }
        let reference = reference_segment(&whole, 1).unwrap();
        assert!(std::fs::read(store.segment_path(1)).unwrap() == reference);
        for h in 1024..2048 {
            assert_eq!(store.load_block(h).unwrap().expect("served").height, h);
        }
        assert_eq!(store.disk_min(), 1501, "the served floor is not moved by a merge");
        assert_eq!(store.compact_segment(1).unwrap(), 0);
        std::fs::remove_dir_all(&home).ok();
        std::fs::remove_dir_all(&whole_home).ok();
    }

    #[test]
    fn a_merge_without_room_leaves_the_block_file_beside_its_segment() {
        let (home, store, free) = store_with_free_bytes("merge-room", 1 << 50);
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        let segment = std::fs::read(store.segment_path(1)).unwrap();
        store.save_block(&stored(1500)).unwrap();
        let late = std::fs::read(store.block_path(1500)).unwrap();
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);

        // The rebuilt segment is the segment plus one frame; the floor is 0 here.
        let temp_bytes = segment.len() as u64 + 4 + late.len() as u64;
        let enough = temp_bytes + packing_margin(temp_bytes);
        free.store(enough - 1, Ordering::Relaxed);
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Skipped(PackRefusal::NoRoom));
        assert_eq!(names_in(&dir), before, "the file stays beside the segment and no temp file is left");
        assert!(std::fs::read(store.segment_path(1)).unwrap() == segment, "the segment is as it was");
        assert_eq!(std::fs::read(store.block_path(1500)).unwrap(), late, "the file is as it was");
        assert_eq!(store.packings_skipped(), 1);
        assert_eq!(store.load_block(1500).unwrap().expect("served from its file").height, 1500);
        assert!(store.compact_next(5000).unwrap().is_none(), "the span is set aside");

        // With exactly enough room the file is merged.
        free.store(enough, Ordering::Relaxed);
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 1 });
        assert_eq!(frame_bytes(&store, 1500).unwrap(), late);
        assert_eq!(names_in(&dir), vec!["seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_temp_file_that_does_not_read_back_is_never_renamed() {
        let (home, store) = store_with_room("pack-read-back");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        let dir = store.blocks_dir().to_path_buf();

        // A first packing: no segment appears and no block file is removed.
        let before = names_in(&dir);
        for way in 0..4usize {
            store.set_pack_hook(move |step, tmp| if step == PackStep::Verify { damage(tmp, way, 3) } else { Ok(()) });
            assert!(store.pack_segment(1).is_err(), "way {way}");
            assert_eq!(names_in(&dir), before, "way {way}: no segment, no temp file, every block file");
        }
        store.clear_pack_hook();
        assert_eq!(store.compact_segment(1).unwrap(), 16);

        // A merge: the segment keeps its bytes and the late file stays. The damage is
        // aimed at the merged height's slot, then at a slot the segment held before.
        let segment = std::fs::read(store.segment_path(1)).unwrap();
        store.save_block(&stored(1500)).unwrap();
        let late = std::fs::read(store.block_path(1500)).unwrap();
        let before = names_in(&dir);
        for slot in [1500 - 1024usize, 3] {
            for way in 0..4usize {
                store.set_pack_hook(move |step, tmp| if step == PackStep::Verify { damage(tmp, way, slot) } else { Ok(()) });
                assert!(store.pack_segment(1).is_err(), "slot {slot}, way {way}");
                assert_eq!(names_in(&dir), before, "slot {slot}, way {way}: no temp file, the late file in place");
                assert!(
                    std::fs::read(store.segment_path(1)).unwrap() == segment,
                    "slot {slot}, way {way}: the segment keeps its bytes"
                );
                assert_eq!(std::fs::read(store.block_path(1500)).unwrap(), late);
            }
        }
        store.clear_pack_hook();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 1 });
        assert_eq!(frame_bytes(&store, 1500).unwrap(), late);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_block_file_beside_a_segment_slot_is_the_copy_that_is_served() {
        let (home, store) = store_with_room("file-first");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);

        // A file for a height the segment holds, with other bytes than the slot's frame.
        let other = StoredBlock { height: 1030, value_bytes: vec![0xEE; 77], certificate: dummy_cert(1030), agg_valid: true };
        assert_ne!(other.value_bytes, stored(1030).value_bytes);
        store.save_block(&other).unwrap();
        let served = store.load_block(1030).unwrap().expect("served");
        assert_eq!(served.value_bytes, vec![0xEE; 77], "the reader prefers the file");
        assert!(served.agg_valid);
        let in_slot = store.load_from_segment(1030).unwrap().expect("the slot still holds its frame");
        assert_eq!(in_slot.value_bytes, stored(1030).value_bytes);

        // A packing keeps the served copy: the file's bytes go into the segment before
        // the file is removed.
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 1 });
        assert!(!store.block_path(1030).exists());
        let served = store.load_block(1030).unwrap().expect("served from the segment");
        assert_eq!(served.value_bytes, vec![0xEE; 77]);
        assert!(served.agg_valid);

        // A file with the bytes of its slot's frame is a copy: it is removed and no
        // segment is written.
        let segment = std::fs::read(store.segment_path(1)).unwrap();
        store.save_block(&other).unwrap();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 1, merged: 0 });
        assert!(std::fs::read(store.segment_path(1)).unwrap() == segment);
        assert_eq!(names_in(store.blocks_dir()), vec!["seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_block_file_that_does_not_decode_is_neither_merged_nor_removed() {
        let (home, store) = store_with_room("merge-undecodable");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        let segment = std::fs::read(store.segment_path(1)).unwrap();
        // A file that is no block at a height the segment lacks, and a good late file
        // beside it.
        std::fs::write(store.block_path(1500), b"not a block").unwrap();
        store.save_block(&stored(1501)).unwrap();
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);

        assert!(store.pack_segment(1).is_err());
        assert_eq!(names_in(&dir), before, "both files stay and no temp file is left");
        assert_eq!(std::fs::read(store.block_path(1500)).unwrap(), b"not a block");
        assert!(std::fs::read(store.segment_path(1)).unwrap() == segment, "the segment is as it was");
        assert_eq!(store.load_block(1501).unwrap().expect("served from its file").height, 1501);
        assert!(store.compact_next(5000).unwrap().is_none(), "the span is set aside");

        // A file whose block is of another height is no block of its own height either.
        std::fs::write(store.block_path(1500), bincode::serialize(&stored(1499)).unwrap()).unwrap();
        assert!(store.pack_segment(1).is_err());
        assert_eq!(names_in(&dir), before);
        assert!(std::fs::read(store.segment_path(1)).unwrap() == segment);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_segment_frame_that_does_not_read_back_stops_a_merge_unless_a_block_file_replaces_it() {
        let (home, store) = store_with_room("merge-frame");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        // The frame of 1030 no longer starts with its height.
        damage(&store.segment_path(1), 1, 1030 - 1024).unwrap();
        let segment = std::fs::read(store.segment_path(1)).unwrap();
        store.save_block(&stored(1500)).unwrap();
        let dir = store.blocks_dir().to_path_buf();
        let before = names_in(&dir);

        assert!(store.pack_segment(1).is_err());
        assert_eq!(names_in(&dir), before, "the late file stays and no temp file is left");
        assert!(std::fs::read(store.segment_path(1)).unwrap() == segment, "nothing on disk changed");
        assert!(store.compact_next(5000).unwrap().is_none(), "the span is set aside");

        // A block file for that height takes the frame's place in the rebuilt segment.
        store.save_block(&stored(1030)).unwrap();
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Merged { files: 2, merged: 2 });
        let (whole_home, whole) = store_with_room("merge-frame-whole");
        for h in (1024..1040).chain(std::iter::once(1500)) {
            whole.save_block(&stored(h)).unwrap();
        }
        assert!(std::fs::read(store.segment_path(1)).unwrap() == reference_segment(&whole, 1).unwrap());
        assert_eq!(store.load_block(1030).unwrap().expect("served from the segment").height, 1030);
        assert_eq!(names_in(&dir), vec!["seg000000001.hkb".to_string()]);
        std::fs::remove_dir_all(&home).ok();
        std::fs::remove_dir_all(&whole_home).ok();
    }

    #[test]
    fn the_free_space_read_adds_back_the_bytes_of_a_running_packing() {
        let home = tmpdir("free-read");
        let store = std::sync::Arc::new(NodeStore::open(&home).unwrap());
        let injected = FreeSpace { bytes: Some(1_000_000_000_000), file_entries: Some(77) };
        store.set_free_space_reader(move |_| injected);
        assert_eq!(store.free_space(), injected);

        for h in 1024..1044 {
            store.save_block(&stored(h)).unwrap();
        }
        // What the read answers while the whole temp file stands, and the temp's size.
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(FreeSpace, u64)>>> = Default::default();
        let (inner, noted) = (store.clone(), seen.clone());
        store.set_pack_hook(move |step, tmp| {
            if step == PackStep::Verify {
                noted.lock().unwrap().push((inner.free_space(), std::fs::metadata(tmp)?.len()));
            }
            Ok(())
        });
        assert_eq!(store.pack_segment(1).unwrap(), PackOutcome::Packed { files: 20 });
        store.clear_pack_hook();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let (during, temp_len) = seen[0];
        assert!(temp_len > 0);
        assert_eq!(during, FreeSpace { bytes: Some(1_000_000_000_000 + temp_len), file_entries: Some(77) });
        assert_eq!(store.free_space(), injected, "the packing is over: nothing is added back");

        // An unknown number stays unknown, and it refuses no packing under any floor.
        store.set_free_space_reader(|_| FreeSpace::UNKNOWN);
        store.pack_temp_bytes.store(500, Ordering::Relaxed);
        assert_eq!(store.free_space(), FreeSpace::UNKNOWN);
        store.pack_temp_bytes.store(0, Ordering::Relaxed);
        store.set_packing_floor(u64::MAX);
        for h in 2048..2052 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.pack_segment(2).unwrap(), PackOutcome::Packed { files: 4 });
        assert_eq!(store.packings_skipped(), 0);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_system_reader_answers_for_a_directory_and_says_unknown_where_it_cannot() {
        let home = tmpdir("free-system");
        let store = NodeStore::open(&home).unwrap();
        #[cfg(unix)]
        {
            assert!(
                store.free_space().bytes.is_some(),
                "the block directory is on a file system that counts its free bytes"
            );
        }
        #[cfg(not(unix))]
        {
            assert_eq!(store.free_space(), FreeSpace::UNKNOWN);
        }
        assert_eq!(system_free_space(&home.join("no-such-directory")), FreeSpace::UNKNOWN);
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- held blocks ----

    fn held_dir(home: &Path) -> PathBuf {
        home.join("blocks-held")
    }

    /// The bytes of the record a block file holds for `block`.
    fn record(block: &StoredBlock) -> Vec<u8> {
        bincode::serialize(block).unwrap()
    }

    /// The caller's check of a held block against its certificate, when it passes.
    fn accept_all(_: &StoredBlock) -> bool {
        true
    }

    /// No other writer of the node has any height.
    fn in_no_other_hands(_: u64) -> bool {
        false
    }

    #[test]
    fn a_held_block_is_served_with_the_bytes_it_was_held_with() {
        let (home, store) = store_with_room("held-serve");
        let dir = held_dir(&home);
        assert!(!dir.exists(), "no directory before the first hold");
        assert_eq!((store.held_blocks(), store.held_bytes()), (0, 0));

        let block = stored(7);
        let bytes = record(&block);
        assert_eq!(store.hold_block(&block, 0), Ok(()));
        assert_eq!(
            names_in(&dir),
            vec!["b000000000007.bin".to_string()],
            "the name of the block file, and no temp file"
        );
        assert!(std::fs::read(dir.join("b000000000007.bin")).unwrap() == bytes, "the record a block file holds");
        assert!(!store.block_path(7).exists(), "nothing was written to the block directory");
        assert_eq!((store.held_blocks(), store.held_bytes()), (1, bytes.len() as u64));

        let served = store.load_block(7).unwrap().expect("served from the held copy");
        assert!(record(&served) == bytes, "the same bytes");
        assert_eq!(store.block_heights().unwrap(), vec![7], "a held height is a stored height");
        assert!(store.block_log_heights().unwrap().is_empty(), "and no height of the block log");
        assert_eq!(store.held_heights(), vec![7]);
        assert!(store.load_block(8).unwrap().is_none());

        // A start: the temp file an interrupted hold left is removed, nothing else is,
        // and the held block is counted and served.
        std::fs::write(dir.join("b000000000009.tmp"), b"half a block").unwrap();
        std::fs::write(dir.join("notes.tmp"), b"not a temp file of a hold").unwrap();
        let again = NodeStore::open(&home).unwrap();
        assert_eq!(names_in(&dir), vec!["b000000000007.bin".to_string(), "notes.tmp".to_string()]);
        assert_eq!((again.held_blocks(), again.held_bytes()), (1, bytes.len() as u64));
        assert!(record(&again.load_block(7).unwrap().expect("served after a start")) == bytes);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_cap_and_the_free_floor_of_held_blocks_at_their_edges() {
        const GIB: u64 = 1 << 30;
        let free = |bytes: u64| FreeSpace { bytes: Some(bytes), file_entries: None };

        // The cap: the smaller of 1 GiB and a quarter of the home's free space.
        assert_eq!(held_cap(free(8 * GIB)), GIB);
        assert_eq!(held_cap(free(4 * GIB)), GIB);
        assert_eq!(held_cap(free(4 * GIB - 4)), GIB - 1);
        assert_eq!(held_cap(free(400)), 100);
        assert_eq!(held_cap(free(0)), 0);
        assert_eq!(held_cap(FreeSpace::UNKNOWN), GIB);

        // The free floor: the larger of 1 GiB and four times snapshot plus index.
        assert_eq!(held_free_floor(0), GIB);
        assert_eq!(held_free_floor(GIB / 4), GIB);
        assert_eq!(held_free_floor(GIB / 4 + 1), GIB + 4);
        assert_eq!(held_free_floor(u64::MAX), u64::MAX);

        // At the floor exactly the block is held; one byte below it is not.
        assert_eq!(hold_guard(free(GIB + 500), 0, 500, GIB, GIB), Ok(()));
        assert_eq!(
            hold_guard(free(GIB + 499), 0, 500, GIB, GIB),
            Err(HoldRefusal::UnderFloor { free_bytes: GIB + 499, block_bytes: 500, floor_bytes: GIB })
        );
        assert_eq!(
            hold_guard(free(499), 0, 500, GIB, 0),
            Err(HoldRefusal::UnderFloor { free_bytes: 499, block_bytes: 500, floor_bytes: 0 }),
            "a block larger than the free space is never held"
        );

        // At the cap exactly the block is held; one byte above it is not.
        assert_eq!(hold_guard(free(8 * GIB), 1_000, 500, 1_500, GIB), Ok(()));
        assert_eq!(
            hold_guard(free(8 * GIB), 1_001, 500, 1_500, GIB),
            Err(HoldRefusal::OverCap { held_bytes: 1_001, block_bytes: 500, cap_bytes: 1_500 })
        );
        assert_eq!(
            hold_guard(free(8 * GIB), u64::MAX, 1, u64::MAX, GIB),
            Err(HoldRefusal::OverCap { held_bytes: u64::MAX, block_bytes: 1, cap_bytes: u64::MAX })
        );

        // Unknown free space refuses nothing by the floor; the cap holds all the same.
        assert_eq!(hold_guard(FreeSpace::UNKNOWN, 0, 500, 500, GIB), Ok(()));
        assert_eq!(
            hold_guard(FreeSpace::UNKNOWN, 1, 500, 500, GIB),
            Err(HoldRefusal::OverCap { held_bytes: 1, block_bytes: 500, cap_bytes: 500 })
        );
    }

    #[test]
    fn a_hold_that_is_refused_says_why_and_writes_nothing() {
        const GIB: u64 = 1 << 30;
        let block = stored(7);
        let len = record(&block).len() as u64;

        // The free floor of the home: 1 GiB stays free after the hold.
        let (home, store, free) = store_with_free_bytes("held-floor", GIB + len - 1);
        assert_eq!(
            store.hold_block(&block, 0),
            Err(HoldRefusal::UnderFloor { free_bytes: GIB + len - 1, block_bytes: len, floor_bytes: GIB })
        );
        assert!(!held_dir(&home).exists(), "a refused hold makes nothing");
        assert!(store.load_block(7).unwrap().is_none());
        assert_eq!((store.held_blocks(), store.held_bytes()), (0, 0));
        // The floor is four times snapshot plus index where that is more, as the caller
        // passes the sizes.
        free.store(3 * GIB, Ordering::Relaxed);
        assert_eq!(
            store.hold_block(&block, GIB),
            Err(HoldRefusal::UnderFloor { free_bytes: 3 * GIB, block_bytes: len, floor_bytes: 4 * GIB })
        );

        // At the floor exactly the block is held. The cap is a quarter of the free space
        // this hold read, however much room the home has later.
        free.store(GIB + len, Ordering::Relaxed);
        assert_eq!(store.hold_block(&block, 0), Ok(()));
        assert_eq!(store.held_bytes(), len);
        let cap = (GIB + len) / 4;
        free.store(1 << 50, Ordering::Relaxed);
        let next = stored(8);
        let next_len = record(&next).len() as u64;
        store.held_bytes.store(cap - next_len + 1, Ordering::Relaxed);
        assert_eq!(
            store.hold_block(&next, 0),
            Err(HoldRefusal::OverCap { held_bytes: cap - next_len + 1, block_bytes: next_len, cap_bytes: cap })
        );
        assert!(!held_dir(&home).join("b000000000008.bin").exists());
        assert!(store.load_block(8).unwrap().is_none());
        store.held_bytes.store(cap - next_len, Ordering::Relaxed);
        assert_eq!(store.hold_block(&next, 0), Ok(()), "at the cap exactly the block is held");
        assert_eq!(store.held_bytes(), cap);
        std::fs::remove_dir_all(&home).ok();

        // The home does not take the file: a file stands where the directory goes.
        let (home, store) = store_with_room("held-io");
        std::fs::write(held_dir(&home), b"not a folder").unwrap();
        assert!(matches!(store.hold_block(&block, 0), Err(HoldRefusal::Io(_))));
        assert_eq!((store.held_blocks(), store.held_bytes()), (0, 0));
        assert!(store.load_block(7).unwrap().is_none(), "a held directory that does not read is no error of a read");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_read_error_of_the_block_directory_still_serves_the_held_copy() {
        let (home, store) = store_with_room("held-read-error");
        let block = stored(7);
        let bytes = record(&block);
        store.hold_block(&block, 0).unwrap();

        // The read of one block file ends in an error (a directory stands at its name):
        // the held copy of that height answers. With no held copy the error is the
        // answer.
        store.hold_block(&stored(6), 0).unwrap();
        std::fs::create_dir(store.block_path(6)).unwrap();
        std::fs::create_dir(store.block_path(5)).unwrap();
        let served = store.load_block(6).expect("the held copy answers").expect("held");
        assert!(record(&served) == record(&stored(6)));
        assert!(store.load_block(5).is_err(), "no held copy: the read error stays the answer");

        // A file stands where the block directory goes: no read of it finds a block.
        std::fs::remove_dir_all(store.blocks_dir()).unwrap();
        std::fs::write(store.blocks_dir(), b"not a folder").unwrap();
        let served = store.load_block(7).expect("the held copy answers").expect("held");
        assert!(record(&served) == bytes);
        let read = store.read_block_for_replay(7).expect("the held copy answers the replay too");
        assert!(matches!(read.block, Some((_, BlockSource::Held))));

        // A height with no held copy: the read error of the block directory is the
        // answer.
        #[cfg(unix)]
        {
            assert!(store.load_block(8).is_err());
            assert!(store.read_block_for_replay(8).is_err());
        }
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_held_file_that_is_not_the_block_of_its_height_is_set_aside_and_reads_as_absent() {
        let (home, first) = store_with_room("held-other");
        let dir = held_dir(&home);
        first.hold_block(&stored(9), 0).unwrap();
        // One held file does not decode, one holds the block of another height.
        std::fs::write(dir.join("b000000000007.bin"), b"not a block").unwrap();
        std::fs::write(dir.join("b000000000008.bin"), record(&stored(9))).unwrap();

        // A start counts held files by their names.
        let store = NodeStore::open(&home).unwrap();
        assert_eq!(store.held_blocks(), 3);
        assert_eq!(store.block_heights().unwrap(), vec![7, 8, 9]);

        assert!(store.load_block(7).expect("never an error").is_none());
        assert!(store.load_block(8).expect("never an error").is_none());
        assert_eq!(store.load_block(9).unwrap().expect("the block of its height").height, 9);
        assert_eq!(
            names_in(&dir),
            vec![
                "b000000000007.bin.unreadable".to_string(),
                "b000000000008.bin.unreadable".to_string(),
                "b000000000009.bin".to_string(),
            ]
        );
        assert_eq!(
            std::fs::read(dir.join("b000000000007.bin.unreadable")).unwrap(),
            b"not a block",
            "renamed, with its bytes"
        );
        assert_eq!((store.held_blocks(), store.held_set_aside()), (1, 2));
        assert_eq!(store.block_heights().unwrap(), vec![9]);
        assert!(store.load_block(7).unwrap().is_none(), "absent from then on");

        // The caller's check of a held block against its certificate sets it aside the
        // same way.
        assert!(store.set_held_aside(9, "its content does not match its certificate"));
        assert!(store.load_block(9).unwrap().is_none());
        assert!(dir.join("b000000000009.bin.unreadable").exists());
        assert!(!store.set_held_aside(9, "its content does not match its certificate"), "nothing is left to set aside");
        assert_eq!((store.held_blocks(), store.held_set_aside()), (0, 3));

        // The read of the replay answers a gap and names the held file it set aside.
        std::fs::write(dir.join("b000000000010.bin"), b"not a block either").unwrap();
        let read = store.read_block_for_replay(10).expect("a gap, never an error");
        assert!(read.is_gap());
        assert_eq!(read.damaged.len(), 1);
        assert_eq!(read.damaged[0].0, BlockSource::Held);
        assert!(dir.join("b000000000010.bin.unreadable").exists());
        assert!(!dir.join("b000000000010.bin").exists());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_drain_moves_held_blocks_lowest_first_and_writes_no_height_the_block_log_holds() {
        let (home, store) = store_with_room("held-drain");
        let dir = held_dir(&home);
        for h in [8u64, 5, 7, 6] {
            store.hold_block(&stored(h), 0).unwrap();
        }
        // The block log holds height 6 already, with other bytes than the held copy.
        let in_log = StoredBlock { height: 6, value_bytes: vec![0xEE; 77], certificate: dummy_cert(6), agg_valid: true };
        assert_ne!(record(&in_log), record(&stored(6)));
        store.save_block(&in_log).unwrap();

        // One write: the lowest held height.
        let pass = store.drain_held(1, &accept_all, &in_no_other_hands);
        assert_eq!(pass, HeldDrain { moved: 1, last_moved: Some(5), left: 3, ..HeldDrain::default() });
        assert!(std::fs::read(store.block_path(5)).unwrap() == record(&stored(5)), "the held bytes are the block file");
        assert_eq!(store.held_heights(), vec![6, 7, 8]);
        assert!(!store.block_path(7).exists());

        // The rest, in order: height 6 is not written, its held copy is removed.
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(
            pass,
            HeldDrain { moved: 2, already_in_log: 1, last_moved: Some(8), left: 0, ..HeldDrain::default() }
        );
        assert!(
            std::fs::read(store.block_path(6)).unwrap() == record(&in_log),
            "the block the block log held is as it was"
        );
        for h in [7u64, 8] {
            assert!(std::fs::read(store.block_path(h)).unwrap() == record(&stored(h)));
        }
        assert!(names_in(&dir).is_empty(), "no held copy and no temp file is left");
        assert_eq!((store.held_blocks(), store.held_bytes(), store.held_drained()), (0, 0, 4));
        assert_eq!(store.block_heights().unwrap(), vec![5, 6, 7, 8]);

        // A height another writer of the node has is left to it; its held copy goes
        // once the block log holds the height.
        store.hold_block(&stored(9), 0).unwrap();
        store.hold_block(&stored(10), 0).unwrap();
        let pass = store.drain_held(usize::MAX, &accept_all, &|h: u64| h == 9);
        assert_eq!(pass, HeldDrain { moved: 1, not_moved: 1, last_moved: Some(10), left: 1, ..HeldDrain::default() });
        assert!(!store.block_path(9).exists());
        assert_eq!(store.load_block(9).unwrap().expect("still served from the home").height, 9);
        store.save_block(&stored(9)).unwrap();
        let pass = store.drain_held(usize::MAX, &accept_all, &|h: u64| h == 9);
        assert_eq!(pass, HeldDrain { already_in_log: 1, ..HeldDrain::default() });
        assert!(names_in(&dir).is_empty());

        // A held block the caller's check refuses is set aside and never written.
        store.hold_block(&stored(11), 0).unwrap();
        let pass = store.drain_held(usize::MAX, &|block: &StoredBlock| block.height != 11, &in_no_other_hands);
        assert_eq!(pass, HeldDrain { set_aside: 1, ..HeldDrain::default() });
        assert!(!store.block_path(11).exists());
        assert_eq!(names_in(&dir), vec!["b000000000011.bin.unreadable".to_string()]);
        assert_eq!(store.held_set_aside(), 1);

        // A held file named for one height that holds the block of another is set aside
        // by the pass and written under neither height.
        std::fs::write(dir.join("b000000000012.bin"), record(&stored(13))).unwrap();
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!((pass.set_aside, pass.moved), (1, 0));
        assert!(!store.block_path(12).exists() && !store.block_path(13).exists());
        assert!(dir.join("b000000000012.bin.unreadable").exists());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_held_copy_stays_until_its_block_file_is_durable_and_the_start_probe_answers_for_its_one_write() {
        let (home, store) = store_with_room("held-probe");
        assert_eq!(store.probe_held(&accept_all), HeldProbe::Nothing, "nothing is held");
        store.hold_block(&stored(5), 0).unwrap();
        store.hold_block(&stored(6), 0).unwrap();
        let held_five = record(&stored(5));

        // The block directory does not take the write of height 5: a directory stands
        // where the temp file of that write goes.
        let in_the_way = store.drain_temp_path(5);
        std::fs::create_dir(&in_the_way).unwrap();
        let probe = store.probe_held(&accept_all);
        assert!(probe.write_failed());
        assert!(matches!(probe, HeldProbe::WriteFailed { height: 5, .. }));
        assert!(!store.block_path(5).exists());
        assert_eq!(store.held_heights(), vec![5, 6], "no held copy left the home");
        assert!(record(&store.load_block(5).unwrap().expect("still served")) == held_five);
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!((pass.moved, pass.already_in_log, pass.left), (0, 0, 2));
        assert_eq!(
            pass.failed.as_ref().map(|(height, _)| *height),
            Some(5),
            "a pass ends at the first height the block log does not take"
        );
        assert!(!store.block_path(6).exists());
        assert_eq!(store.held_drained(), 0);

        // The block directory takes writes again: ONE block moves, the lowest.
        std::fs::remove_dir(&in_the_way).unwrap();
        let probe = store.probe_held(&accept_all);
        assert_eq!(probe, HeldProbe::Moved { height: 5 });
        assert!(!probe.write_failed());
        assert!(std::fs::read(store.block_path(5)).unwrap() == held_five);
        assert_eq!(store.held_heights(), vec![6]);
        assert!(!store.block_path(6).exists(), "one block, not a pass");
        assert_eq!(store.probe_held(&accept_all), HeldProbe::Moved { height: 6 });
        assert_eq!(store.probe_held(&accept_all), HeldProbe::Nothing);
        assert!(names_in(&held_dir(&home)).is_empty());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_span_with_a_held_height_is_no_packing_candidate_until_the_height_has_moved() {
        let (home, store) = store_with_room("held-span");
        for h in 1024..1030 {
            store.save_block(&stored(h)).unwrap();
        }
        store.hold_block(&stored(1500), 0).unwrap();
        assert_eq!(store.block_heights().unwrap().last().copied(), Some(1500));
        assert!(store.compactable_segments(5000).unwrap().is_empty());
        assert!(store.compact_next(5000).unwrap().is_none());

        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!((pass.moved, pass.left), (1, 0));
        assert_eq!(store.compactable_segments(5000).unwrap(), vec![1]);
        assert_eq!(store.compact_segment(1).unwrap(), 7);
        assert_eq!(store.load_block(1500).unwrap().expect("served from the segment").height, 1500);
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- the candidates of the state image, and the read of the replay ----

    fn image_at(height: u64) -> NodeSnapshot {
        let st = hk_state::State::default();
        NodeSnapshot {
            app_hash: st.state_commitment().0,
            height,
            state: st.to_snapshot(),
            pool_notes: Vec::new(),
            receipts: Vec::new(),
            mempool: Vec::new(),
            validators: Vec::new(),
            current_epoch: 0,
            highest_issued_epoch: 0,
            pool_notes_by_asset: std::collections::BTreeMap::new(),
        }
    }

    fn v3_image_at(height: u64) -> V3NodeSnapshot {
        let st = hk_state::State::default();
        let s3 = st.to_snapshot();
        V3NodeSnapshot {
            app_hash: st.state_commitment().0,
            height,
            state: V3StateSnapshot {
                height: s3.height,
                time: s3.time,
                accounts: s3.accounts,
                balances: s3.balances,
                mandates: s3.mandates,
                root_funding: s3.root_funding,
                channels: s3.channels,
                pool: s3.pool,
                fees_burned: s3.fees_burned,
                assets: s3.assets,
            },
            pool_notes: Vec::new(),
            receipts: Vec::new(),
            mempool: Vec::new(),
            validators: Vec::new(),
            current_epoch: 0,
            highest_issued_epoch: 0,
        }
    }

    /// The names in `home` that start with `snapshot`, sorted.
    fn snapshot_names(home: &Path) -> Vec<String> {
        names_in(home).into_iter().filter(|name| name.starts_with("snapshot")).collect()
    }

    #[test]
    fn when_no_state_image_passes_no_file_is_renamed() {
        let home = tmpdir("snap-none");
        let store = NodeStore::open(&home).unwrap();
        assert!(store.snapshot_candidates().is_empty(), "a fresh home has no candidate");
        std::fs::write(home.join("snapshot4.bin"), b"not an image").unwrap();
        std::fs::write(home.join("snapshot3.bin"), b"not an image").unwrap();
        std::fs::write(home.join("snapshot2.bin"), b"").unwrap();
        let before = snapshot_names(&home);

        // Each file is read on its own; none decodes.
        let candidates = store.snapshot_candidates();
        assert_eq!(
            candidates.iter().map(|c| c.name).collect::<Vec<_>>(),
            vec![SnapshotName::Current, SnapshotName::V3, SnapshotName::V2]
        );
        assert!(candidates.iter().all(|c| matches!(c.state, CandidateState::Undecodable(_))));
        assert!(matches!(store.read_snapshot_candidate(SnapshotName::V2), SnapshotRead::Undecodable(_)));
        assert!(matches!(store.read_snapshot_candidate(SnapshotName::Previous), SnapshotRead::Absent));

        // No candidate was installed, so no call can name an installed image that
        // stands: nothing is renamed.
        let failed = [SnapshotName::Current, SnapshotName::V3, SnapshotName::V2];
        let done = store.set_failed_snapshots_aside(SnapshotName::Previous, &failed);
        assert_eq!(done.len(), 3);
        assert!(done.iter().all(|(_, outcome)| *outcome == SetAside::Kept));
        assert_eq!(snapshot_names(&home), before, "every file keeps its name");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn once_an_image_is_installed_only_the_failed_ones_are_renamed_and_never_the_newest_name() {
        let home = tmpdir("snap-aside");
        let store = NodeStore::open(&home).unwrap();
        store.save_snapshot(&image_at(20)).unwrap();
        std::fs::write(home.join("snapshot4.prev.bin"), bincode::serialize(&image_at(9)).unwrap()).unwrap();
        std::fs::write(home.join("snapshot3.bin"), bincode::serialize(&v3_image_at(30)).unwrap()).unwrap();
        std::fs::write(home.join("snapshot2.bin"), b"").unwrap();
        std::fs::write(home.join("snapshot.bin"), b"not an image").unwrap();
        let newest = std::fs::read(home.join("snapshot4.bin")).unwrap();
        assert_eq!(store.image_bytes_on_disk(), newest.len() as u64, "the image, and no index yet");

        // The candidates: those that decode by height, the highest first, then the
        // others in the order of the names.
        let candidates = store.snapshot_candidates();
        assert_eq!(
            candidates.iter().map(|c| (c.name, c.state.clone())).take(3).collect::<Vec<_>>(),
            vec![
                (SnapshotName::V3, CandidateState::Decodes { height: 30 }),
                (SnapshotName::Current, CandidateState::Decodes { height: 20 }),
                (SnapshotName::Previous, CandidateState::Decodes { height: 9 }),
            ]
        );
        assert_eq!(
            candidates.iter().map(|c| c.name).skip(3).collect::<Vec<_>>(),
            vec![SnapshotName::V2, SnapshotName::Legacy]
        );
        assert!(candidates.iter().skip(3).all(|c| matches!(c.state, CandidateState::Undecodable(_))));
        // Each is read on its own.
        match store.read_snapshot_candidate(SnapshotName::Previous) {
            SnapshotRead::Image(image) => assert_eq!(image.height, 9),
            _ => panic!("the previous image decodes"),
        }

        // The caller's checks refused the two higher images and passed the previous one,
        // which it installed. It names every other candidate, and the installed one too.
        let failed = [
            SnapshotName::V3,
            SnapshotName::Current,
            SnapshotName::V2,
            SnapshotName::Legacy,
            SnapshotName::Previous,
        ];
        let done = store.set_failed_snapshots_aside(SnapshotName::Previous, &failed);
        assert_eq!(
            done,
            vec![
                (SnapshotName::V3, SetAside::Renamed(home.join("snapshot3.bin.unreadable"))),
                (SnapshotName::Current, SetAside::Kept),
                (SnapshotName::V2, SetAside::Renamed(home.join("snapshot2.bin.unreadable"))),
                (SnapshotName::Legacy, SetAside::Renamed(home.join("snapshot.bin.unreadable"))),
                (SnapshotName::Previous, SetAside::Kept),
            ]
        );
        assert_eq!(
            snapshot_names(&home),
            vec![
                "snapshot.bin.unreadable".to_string(),
                "snapshot2.bin.unreadable".to_string(),
                "snapshot3.bin.unreadable".to_string(),
                "snapshot4.bin".to_string(),
                "snapshot4.prev.bin".to_string(),
            ]
        );
        assert!(std::fs::read(home.join("snapshot4.bin")).unwrap() == newest, "the newest name keeps its bytes");
        assert_eq!(
            store.set_failed_snapshots_aside(SnapshotName::Previous, &[SnapshotName::V2]),
            vec![(SnapshotName::V2, SetAside::NotThere)],
            "a name with no file: nothing to rename"
        );
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_block_that_is_absent_or_does_not_decode_reads_as_a_gap_and_a_read_error_stays_an_error() {
        let (home, store) = store_with_room("replay-read");
        // Absent from every source: a gap.
        let read = store.read_block_for_replay(5).expect("a gap");
        assert!(read.is_gap() && read.damaged.is_empty());

        // A block file that does not decode, and one that holds another height: a gap
        // each, with the file named.
        std::fs::write(store.block_path(6), b"not a block").unwrap();
        std::fs::write(store.block_path(7), record(&stored(8))).unwrap();
        for h in [6u64, 7] {
            let read = store.read_block_for_replay(h).expect("a gap, not an error");
            assert!(read.is_gap());
            assert_eq!(read.damaged.len(), 1);
            assert_eq!(read.damaged[0].0, BlockSource::File);
        }
        assert_eq!(names_in(store.blocks_dir()).len(), 2, "the read renames nothing");

        // A block file that is the block of its height.
        store.save_block(&stored(8)).unwrap();
        let read = store.read_block_for_replay(8).unwrap();
        assert!(matches!(read.block, Some((ref block, BlockSource::File)) if block.height == 8));
        assert!(read.damaged.is_empty());

        // A block file that does not decode beside the segment's copy of its height: the
        // segment answers the replay, and once the file is set aside every read is
        // served.
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        std::fs::write(store.block_path(1030), b"not a block").unwrap();
        assert!(store.load_block(1030).is_err(), "the file is the copy a plain read is held to");
        let read = store.read_block_for_replay(1030).unwrap();
        assert!(matches!(read.block, Some((ref block, BlockSource::Segment)) if block.height == 1030));
        assert_eq!(read.damaged.len(), 1);
        assert_eq!(read.damaged[0].0, BlockSource::File);
        let aside = store.blocks_dir().join("b000000001030.bin.unreadable");
        assert_eq!(store.set_block_file_aside(1030), SetAside::Renamed(aside.clone()));
        assert_eq!(std::fs::read(&aside).unwrap(), b"not a block", "renamed, with its bytes");
        assert_eq!(store.load_block(1030).unwrap().expect("served from the segment").height, 1030);
        assert_eq!(store.set_block_file_aside(1030), SetAside::NotThere);
        assert_eq!(
            store.compactable_segments(5000).unwrap(),
            vec![0],
            "a file that was set aside is no block file of its span"
        );

        // A frame of the segment that is not the block of its height: a gap.
        damage(&store.segment_path(1), 1, 1031 - 1024).unwrap();
        let read = store.read_block_for_replay(1031).expect("a gap, not an error");
        assert!(read.is_gap());
        assert_eq!(read.damaged.len(), 1);
        assert_eq!(read.damaged[0].0, BlockSource::Segment);

        // A read error is no gap: a directory stands where the block file of height 9
        // goes, so the read of that name ends in an error of the file system.
        std::fs::create_dir(store.block_path(9)).unwrap();
        assert!(store.read_block_for_replay(9).is_err());
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- the pool log's lock, and the served floor ----

    /// The frames of the pool log, or `None` if a byte of the file lies outside a frame
    /// that decodes.
    fn whole_log(home: &Path) -> Option<Vec<SignedTx>> {
        let bytes = std::fs::read(home.join("mempool.wal")).ok()?;
        let mut txs = Vec::new();
        let mut off = 0usize;
        while off < bytes.len() {
            let len = u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().unwrap()) as usize;
            let frame = bytes.get(off + 4..off + 4 + len)?;
            txs.push(bincode::deserialize::<SignedTx>(frame).ok()?);
            off += 4 + len;
        }
        Some(txs)
    }

    fn nonces_in_log(home: &Path) -> Vec<u64> {
        whole_log(home).expect("every byte of the log is inside a frame that decodes").iter().map(|tx| tx.nonce).collect()
    }

    #[test]
    fn a_frame_appended_while_a_reset_is_built_is_in_the_log_after_the_reset() {
        let home = tmpdir("wal-carry");
        let store = NodeStore::open(&home).unwrap();
        store.wal_append(&dummy_tx(0)).unwrap();
        store.wal_append(&dummy_tx(1)).unwrap();

        // The caller begins a reset and builds the bytes of its pool (nonce 1 alone);
        // a transaction is admitted and appended before those bytes are written.
        let reset = store.wal_reset_begin();
        let pool = [dummy_tx(1)];
        let bytes = NodeStore::wal_frames(pool.iter()).unwrap();
        store.wal_append(&dummy_tx(2)).unwrap();
        reset.write(&bytes).unwrap();
        assert_eq!(nonces_in_log(&home), vec![1, 2], "the pool as it was built, then the frame appended meanwhile");
        assert_eq!(store.wal_load().len(), 2);

        // A frame appended after the reset stands in the log once.
        store.wal_append(&dummy_tx(3)).unwrap();
        assert_eq!(nonces_in_log(&home), vec![1, 2, 3]);

        // A reset that is given up leaves the log as it is, and a later one keeps
        // nothing of it.
        let given_up = store.wal_reset_begin();
        store.wal_append(&dummy_tx(4)).unwrap();
        drop(given_up);
        assert_eq!(nonces_in_log(&home), vec![1, 2, 3, 4]);
        let reset = store.wal_reset_begin();
        reset.write(&NodeStore::wal_frames(pool.iter()).unwrap()).unwrap();
        assert_eq!(nonces_in_log(&home), vec![1]);

        // A reset that a later one overtook changes nothing.
        let earlier = store.wal_reset_begin();
        let later = store.wal_reset_begin();
        assert!(earlier.write(&[]).is_err());
        assert_eq!(nonces_in_log(&home), vec![1]);
        later.write(&[]).unwrap();
        assert!(nonces_in_log(&home).is_empty());

        // The reset from a list of transactions writes exactly that list.
        store.wal_append(&dummy_tx(5)).unwrap();
        store.wal_reset([dummy_tx(9)].iter()).unwrap();
        assert_eq!(nonces_in_log(&home), vec![9]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn appends_and_resets_from_two_threads_leave_a_whole_log() {
        const ADMISSIONS: u64 = 120;
        let home = tmpdir("wal-threads");
        let store = std::sync::Arc::new(NodeStore::open(&home).unwrap());
        // The pool of this test: every transaction that was admitted, in order.
        let pool: std::sync::Arc<std::sync::Mutex<Vec<SignedTx>>> = Default::default();
        let done = std::sync::Arc::new(AtomicBool::new(false));

        let admissions = {
            let (store, pool, done) = (store.clone(), pool.clone(), done.clone());
            std::thread::spawn(move || {
                for nonce in 0..ADMISSIONS {
                    // Into the pool under its lock, into the log after it: the order of
                    // an admission.
                    pool.lock().unwrap().push(dummy_tx(nonce));
                    store.wal_append(&dummy_tx(nonce)).unwrap();
                }
                done.store(true, Ordering::SeqCst);
            })
        };
        let resets = {
            let (store, pool, done) = (store.clone(), pool.clone(), done.clone());
            std::thread::spawn(move || {
                let mut resets = 0u64;
                while resets == 0 || !done.load(Ordering::SeqCst) {
                    let reset = store.wal_reset_begin();
                    let bytes = NodeStore::wal_frames(pool.lock().unwrap().iter()).unwrap();
                    reset.write(&bytes).unwrap();
                    resets += 1;
                }
                resets
            })
        };
        admissions.join().unwrap();
        assert!(resets.join().unwrap() >= 1);

        let txs = whole_log(&home).expect("every byte of the log is inside a frame that decodes");
        for nonce in 0..ADMISSIONS {
            assert!(txs.iter().any(|tx| tx.nonce == nonce), "the admission with nonce {nonce} is in the log");
        }
        assert_eq!(store.wal_load().len(), txs.len(), "the log loads whole");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_served_floor_never_falls() {
        let home = tmpdir("floor");
        let store = NodeStore::open(&home).unwrap();
        assert_eq!(store.disk_min(), 0, "unknown at first");
        store.set_disk_min(5);
        assert_eq!(store.disk_min(), 5);
        store.set_disk_min(3);
        assert_eq!(store.disk_min(), 5, "a lower value changes nothing");
        store.set_disk_min(0);
        assert_eq!(store.disk_min(), 5);
        store.set_disk_min(9);
        assert_eq!(store.disk_min(), 9);
        store.set_disk_min(8);
        assert_eq!(store.disk_min(), 9);
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- the read behind a block file, and the kept previous image ----

    #[test]
    fn the_read_behind_a_block_file_asks_the_segment_and_the_held_copy_and_renames_nothing() {
        let (home, store) = store_with_room("behind-file");
        // A per-height file alone: behind it stands nothing, which is a gap.
        store.save_block(&stored(5)).unwrap();
        let behind = store.read_block_behind_its_file(5).expect("a gap, not an error");
        assert!(behind.is_gap() && behind.damaged.is_empty());
        assert!(matches!(store.read_block_for_replay(5).unwrap().block, Some((_, BlockSource::File))));

        // A per-height file beside the segment's copy of its height: the segment answers.
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        store.save_block(&stored(1030)).unwrap();
        let behind = store.read_block_behind_its_file(1030).unwrap();
        assert!(matches!(behind.block, Some((ref block, BlockSource::Segment)) if block.height == 1030));

        // A per-height file beside a held copy: the held copy answers.
        store.save_block(&stored(7)).unwrap();
        store.hold_block(&stored(7), 0).expect("the home has room");
        let behind = store.read_block_behind_its_file(7).unwrap();
        assert!(matches!(behind.block, Some((ref block, BlockSource::Held)) if block.height == 7));

        // Nothing was renamed by any of these reads.
        assert!(names_in(store.blocks_dir()).iter().all(|name| !name.ends_with(".unreadable")));
        assert!(store.block_path(5).is_file() && store.block_path(7).is_file() && store.block_path(1030).is_file());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_kept_previous_image_is_a_whole_copy_of_the_image_that_stood() {
        let home = tmpdir("keep-prev");
        let store = NodeStore::open(&home).unwrap();
        // No image stands: nothing is written.
        assert!(!store.keep_previous_snapshot().unwrap());
        assert!(snapshot_names(&home).is_empty());

        store.save_snapshot(&image_at(16)).unwrap();
        let first = std::fs::read(home.join("snapshot4.bin")).unwrap();
        assert!(store.keep_previous_snapshot().unwrap());
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), first);
        assert_eq!(
            snapshot_names(&home),
            vec!["snapshot4.bin".to_string(), "snapshot4.prev.bin".to_string()],
            "no temp file is left"
        );

        // The next image takes the name; the kept copy is the one before it, and it reads
        // as a candidate at its own height.
        store.save_snapshot(&image_at(32)).unwrap();
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), first);
        match store.read_snapshot_candidate(SnapshotName::Previous) {
            SnapshotRead::Image(image) => assert_eq!(image.height, 16),
            _ => panic!("the kept previous image decodes"),
        }
        // A copy that cannot be made leaves the kept name as it was: a folder stands at
        // the temp name of the copy.
        std::fs::create_dir(home.join("snapshot4.prev.tmp")).unwrap();
        assert!(store.keep_previous_snapshot().is_err());
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), first);
        std::fs::remove_dir_all(&home).ok();
    }

    /// After a start that did not run on the file under the newest image's name, the kept
    /// previous image is not replaced until this process has written an image of its own,
    /// and the first image write copies the file it replaces to `snapshot4.bin.failed`,
    /// once. An image write that fails changes none of that. From the first image of the
    /// process on, the previous image is kept as before and nothing more is copied aside.
    #[test]
    fn the_file_a_start_did_not_run_on_is_never_copied_over_the_kept_previous_image_and_is_kept_once() {
        let home = tmpdir("unused-newest");
        let store = NodeStore::open(&home).unwrap();
        store.save_snapshot(&image_at(16)).unwrap();
        assert!(store.keep_previous_snapshot().unwrap());
        let previous = std::fs::read(home.join("snapshot4.prev.bin")).unwrap();
        assert!(!home.join("snapshot4.bin.failed").exists(), "an image write of an ordinary run copies nothing aside");

        // The file under the newest name is one the node's checks did not pass; the node
        // runs on the kept previous image and says so.
        let unused = b"a file that did not pass the checks of a start".to_vec();
        std::fs::write(home.join("snapshot4.bin"), &unused).unwrap();
        assert!(!store.newest_image_not_used());
        store.set_newest_image_not_used();
        assert!(store.newest_image_not_used());

        // No copy over the kept previous image, and nothing is copied aside yet.
        assert!(!store.keep_previous_snapshot_for_next_image().unwrap(), "no copy is made");
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), previous);
        assert!(!home.join("snapshot4.bin.failed").exists());

        // An image write that fails (a folder stands at its temp name): the file is copied
        // aside before the write, the newest name keeps its file, and the state stands.
        std::fs::create_dir(home.join("snapshot4.tmp")).unwrap();
        assert!(store.save_snapshot(&image_at(48)).is_err());
        assert_eq!(std::fs::read(home.join("snapshot4.bin.failed")).unwrap(), unused);
        assert_eq!(std::fs::read(home.join("snapshot4.bin")).unwrap(), unused);
        assert!(store.newest_image_not_used(), "no image of this process stands yet");
        assert!(!store.keep_previous_snapshot_for_next_image().unwrap());
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), previous);
        std::fs::remove_dir(home.join("snapshot4.tmp")).unwrap();

        // The first image of this process takes the newest name.
        store.save_snapshot(&image_at(48)).unwrap();
        match store.read_snapshot_candidate(SnapshotName::Current) {
            SnapshotRead::Image(image) => assert_eq!(image.height, 48),
            _ => panic!("the image of this process decodes"),
        }
        assert!(!store.newest_image_not_used());
        assert_eq!(std::fs::read(home.join("snapshot4.bin.failed")).unwrap(), unused);
        assert_eq!(std::fs::read(home.join("snapshot4.prev.bin")).unwrap(), previous);

        // From here on the previous image is kept as before, and nothing more is copied aside.
        assert!(store.keep_previous_snapshot_for_next_image().unwrap());
        match store.read_snapshot_candidate(SnapshotName::Previous) {
            SnapshotRead::Image(image) => assert_eq!(image.height, 48),
            _ => panic!("the kept previous image decodes"),
        }
        store.save_snapshot(&image_at(64)).unwrap();
        assert_eq!(std::fs::read(home.join("snapshot4.bin.failed")).unwrap(), unused, "one copy, made once");
        assert_eq!(
            snapshot_names(&home),
            vec!["snapshot4.bin".to_string(), "snapshot4.bin.failed".to_string(), "snapshot4.prev.bin".to_string()]
        );
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- the count of held blocks, and what the drain meets in the block directory ----

    #[test]
    fn a_pass_of_the_drain_counts_the_held_blocks_from_the_directory_as_it_stands() {
        let (home, store) = store_with_room("held-listing");
        let dir = held_dir(&home);
        assert_eq!(store.held_listing().unwrap(), HeldListing::default(), "a home without the directory holds nothing");
        store.hold_block(&stored(5), 0).unwrap();
        store.hold_block(&stored(6), 0).unwrap();
        assert_eq!((store.held_blocks(), store.held_lowest()), (2, Some(5)));

        // The held files leave the directory beside the running store (moved into the
        // block directory by hand): the next pass finds none, answers that none is
        // left, and the counters say so.
        for h in [5u64, 6] {
            std::fs::rename(store.held_path(h), store.block_path(h)).unwrap();
        }
        assert_eq!(store.held_blocks(), 2, "the counters follow a listing, not the directory itself");
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(pass, HeldDrain::default(), "nothing to move, and none left");
        assert_eq!((store.held_blocks(), store.held_bytes(), store.held_lowest()), (0, 0, None));

        // Held files the counters do not count (they came into the directory beside the
        // store): a pass moves them like any other, and what it leaves is counted from
        // the directory.
        store.hold_block(&stored(7), 0).unwrap();
        for h in [8u64, 9] {
            std::fs::write(dir.join(format!("b{h:012}.bin")), record(&stored(h))).unwrap();
        }
        assert_eq!(store.held_blocks(), 1);
        let pass = store.drain_held(1, &accept_all, &in_no_other_hands);
        assert_eq!(pass, HeldDrain { moved: 1, last_moved: Some(7), left: 2, ..HeldDrain::default() });
        let two = (record(&stored(8)).len() + record(&stored(9)).len()) as u64;
        assert_eq!((store.held_blocks(), store.held_bytes(), store.held_lowest()), (2, two, Some(8)));
        assert_eq!(store.held_listing().unwrap(), HeldListing { files: 2, bytes: two, lowest: Some(8) });
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(pass, HeldDrain { moved: 2, last_moved: Some(9), left: 0, ..HeldDrain::default() });
        assert_eq!((store.held_blocks(), store.held_bytes(), store.held_lowest()), (0, 0, None));
        for h in 5..=9u64 {
            assert_eq!(store.load_block(h).unwrap().expect("in the block log").height, h);
        }
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_lowest_held_height_is_kept_beside_the_counters() {
        let (home, store) = store_with_room("held-lowest");
        assert_eq!(store.held_lowest(), None);
        for h in [8u64, 5, 7] {
            store.hold_block(&stored(h), 0).unwrap();
        }
        assert_eq!(store.held_lowest(), Some(5));
        // The drain moves the lowest: the one above it is the lowest now.
        let pass = store.drain_held(1, &accept_all, &in_no_other_hands);
        assert_eq!(pass.last_moved, Some(5));
        assert_eq!(store.held_lowest(), Some(7));
        // A held file that is set aside is no held block.
        assert!(store.set_held_aside(7, "its content does not match its certificate"));
        assert_eq!(store.held_lowest(), Some(8));
        // A hold below the lowest moves it down.
        store.hold_block(&stored(6), 0).unwrap();
        assert_eq!(store.held_lowest(), Some(6));

        // The answer is what the store keeps: no directory is read for it. A listing
        // sets it to what stands in the directory, and so does a start.
        std::fs::remove_file(store.held_path(6)).unwrap();
        assert_eq!(store.held_lowest(), Some(6));
        assert_eq!(store.held_listing().unwrap().lowest, Some(8));
        assert_eq!(store.held_lowest(), Some(8));
        let again = NodeStore::open(&home).unwrap();
        assert_eq!((again.held_blocks(), again.held_lowest()), (1, Some(8)));
        std::fs::remove_dir_all(&home).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_block_directory_that_cannot_be_read_is_no_failed_write() {
        let (home, store) = store_with_room("held-read-fault");
        store.hold_block(&stored(5), 0).unwrap();
        store.hold_block(&stored(6), 0).unwrap();

        // The read of the per-height name of height 5 ends in an error of the file
        // system: the name is a link that leads back to itself.
        let name = store.block_path(5);
        std::os::unix::fs::symlink(&name, &name).unwrap();
        assert!(std::fs::read(&name).is_err() && !name.is_dir());
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(pass.failed, None, "no write was tried, so none failed");
        assert_eq!(pass.failed_read.as_ref().map(|(height, _)| *height), Some(5));
        assert_eq!((pass.moved, pass.already_in_log, pass.left), (0, 0, 2), "the pass ends at that height");
        assert_eq!(store.held_heights(), vec![5, 6]);
        assert!(temps_in(store.blocks_dir()).is_empty());
        // The start probe answers for its one write, and none was tried.
        let probe = store.probe_held(&accept_all);
        assert_eq!(probe, HeldProbe::Nothing);
        assert!(!probe.write_failed());

        // A folder at the name is no error of a read: the write is tried, and its error
        // is the answer.
        std::fs::remove_file(&name).unwrap();
        std::fs::create_dir(&name).unwrap();
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(pass.failed_read, None);
        assert_eq!(pass.failed.as_ref().map(|(height, _)| *height), Some(5));
        assert!(store.probe_held(&accept_all).write_failed());
        assert!(temps_in(store.blocks_dir()).is_empty(), "the write that failed leaves no temp file");
        assert!(name.is_dir(), "a folder is never renamed aside");
        assert_eq!(store.held_heights(), vec![5, 6]);

        // The name is free again: both blocks move.
        std::fs::remove_dir(&name).unwrap();
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!((pass.moved, pass.left, pass.failed.is_none(), pass.failed_read.is_none()), (2, 0, true, true));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_block_file_that_is_not_the_block_is_set_aside_before_the_held_block_takes_its_name() {
        let (home, store) = store_with_room("held-other-file");
        // The caller's check takes every block but one with these bytes.
        let refused_at = |height: u64| StoredBlock {
            height,
            value_bytes: vec![0xEE; 77],
            certificate: dummy_cert(height),
            agg_valid: true,
        };
        let accept = |block: &StoredBlock| block.value_bytes != vec![0xEE; 77];
        assert!(!accept(&refused_at(6)) && accept(&stored(6)));

        // Height 5: the file at the name does not decode. Height 6: the file decodes as
        // height 6, and the check refuses it.
        store.hold_block(&stored(5), 0).unwrap();
        store.hold_block(&stored(6), 0).unwrap();
        std::fs::write(store.block_path(5), b"not a block").unwrap();
        store.save_block(&refused_at(6)).unwrap();

        let pass = store.drain_held(usize::MAX, &accept, &in_no_other_hands);
        assert_eq!(pass, HeldDrain { moved: 2, last_moved: Some(6), left: 0, ..HeldDrain::default() });
        for h in [5u64, 6] {
            assert!(std::fs::read(store.block_path(h)).unwrap() == record(&stored(h)), "the held block has the name");
        }
        let aside = |h: u64| set_aside_path(&store.block_path(h));
        assert_eq!(std::fs::read(aside(5)).unwrap(), b"not a block", "renamed, with its bytes");
        assert!(std::fs::read(aside(6)).unwrap() == record(&refused_at(6)));
        assert!(names_in(&held_dir(&home)).is_empty(), "the held copies went after their writes");
        assert_eq!(store.held_blocks(), 0);

        // A height in another writer's hands: nothing is renamed and nothing is written.
        store.hold_block(&stored(7), 0).unwrap();
        std::fs::write(store.block_path(7), b"not a block").unwrap();
        let pass = store.drain_held(usize::MAX, &accept, &|h: u64| h == 7);
        assert_eq!(pass, HeldDrain { not_moved: 1, left: 1, ..HeldDrain::default() });
        assert_eq!(std::fs::read(store.block_path(7)).unwrap(), b"not a block");
        assert!(!aside(7).exists());

        // A segment frame that the check refuses is no block of the log either: the
        // held block is written as the block file, which is the copy that is served.
        for h in 1024..1040u64 {
            let block = if h == 1030 { refused_at(h) } else { stored(h) };
            store.save_block(&block).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        store.hold_block(&stored(1030), 0).unwrap();
        let pass = store.drain_held(usize::MAX, &accept, &|h: u64| h == 7);
        assert_eq!((pass.moved, pass.already_in_log, pass.last_moved), (1, 0, Some(1030)));
        assert!(record(&store.load_block(1030).unwrap().expect("served from its file")) == record(&stored(1030)));

        // A block file that the check takes is the block: its held copy is removed and
        // the file is as it was.
        store.hold_block(&stored(1030), 0).unwrap();
        let pass = store.drain_held(usize::MAX, &accept, &|h: u64| h == 7);
        assert_eq!((pass.moved, pass.already_in_log), (0, 1));
        assert!(!set_aside_path(&store.block_path(1030)).exists());
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn the_drain_writes_through_a_temp_name_of_its_own() {
        let (home, store) = store_with_room("held-temp");
        let dir = store.blocks_dir().to_path_buf();
        store.hold_block(&stored(5), 0).unwrap();
        // Another writer of height 5 is in the middle of its write: its temp file stands.
        let other = store.block_path(5).with_extension("tmp");
        std::fs::write(&other, b"half a block of another writer").unwrap();
        assert_eq!(store.drain_temp_path(5), dir.join("b000000000005.drain.tmp"));
        assert_ne!(store.drain_temp_path(5), other);

        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!((pass.moved, pass.left), (1, 0));
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"half a block of another writer",
            "the other writer's temp file is as it was"
        );
        assert!(std::fs::read(store.block_path(5)).unwrap() == record(&stored(5)));
        assert_eq!(temps_in(&dir), vec!["b000000000005.tmp".to_string()], "the drain's own temp file is gone");

        // The start cleanup removes a temp file the drain left, and takes that name for
        // one only where it is the name of a block.
        std::fs::write(dir.join("b000000000009.drain.tmp"), b"half a block").unwrap();
        std::fs::write(dir.join("seg000000002.drain.tmp"), b"keep").unwrap();
        std::fs::write(dir.join("b.drain.tmp"), b"keep").unwrap();
        assert_eq!(store.remove_stale_block_temps().unwrap(), 2);
        assert_eq!(temps_in(&dir), vec!["b.drain.tmp".to_string(), "seg000000002.drain.tmp".to_string()]);
        assert!(is_block_temp_name("b000000000009.drain.tmp") && !is_block_temp_name("b000000000009.drain"));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_block_write_that_fails_leaves_no_temp_file() {
        let (home, store) = store_with_room("save-fail");
        // The block directory does not take the block of height 5: a folder stands at
        // its name, so the written temp file cannot get that name.
        std::fs::create_dir(store.block_path(5)).unwrap();
        assert!(store.save_block(&stored(5)).is_err());
        assert!(temps_in(store.blocks_dir()).is_empty(), "the temp file of the write that failed is removed");
        std::fs::remove_dir(store.block_path(5)).unwrap();
        store.save_block(&stored(5)).unwrap();
        assert_eq!(names_in(store.blocks_dir()), vec!["b000000000005.bin".to_string()]);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_line_that_is_written_once_a_minute_is_due_again_after_the_minute() {
        let last = std::sync::Mutex::new(None);
        let start = std::time::Instant::now();
        let secs = std::time::Duration::from_secs;
        assert_eq!(HELD_FAULT_LINE_EVERY, secs(60));
        assert!(line_due(&last, start, HELD_FAULT_LINE_EVERY), "the first time");
        assert!(!line_due(&last, start, HELD_FAULT_LINE_EVERY));
        assert!(!line_due(&last, start + secs(59), HELD_FAULT_LINE_EVERY));
        assert!(line_due(&last, start + secs(60), HELD_FAULT_LINE_EVERY));
        assert!(!line_due(&last, start + secs(119), HELD_FAULT_LINE_EVERY), "counted from the line that was written");
        assert!(line_due(&last, start + secs(120), HELD_FAULT_LINE_EVERY));

        // A held directory that cannot be listed says so through this: a second fault
        // inside the minute writes no line, whichever call meets it.
        let (home, store) = store_with_room("held-list-fault");
        std::fs::write(held_dir(&home), b"not a folder").unwrap();
        assert!(store.held_list_fault_said.lock().unwrap().is_none());
        assert!(store.held_heights().is_empty());
        let written = *store.held_list_fault_said.lock().unwrap();
        assert!(written.is_some());
        let pass = store.drain_held(usize::MAX, &accept_all, &in_no_other_hands);
        assert_eq!(pass, HeldDrain::default());
        assert_eq!(*store.held_list_fault_said.lock().unwrap(), written, "one line for both");
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- packing: the bounds of a frame, the count of a low spell, room that comes back ----

    #[test]
    fn a_segment_frame_is_held_to_the_frames_before_it_is_read() {
        let (home, store) = store_with_room("frame-bounds");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.compact_segment(1).unwrap(), 16);
        let path = store.segment_path(1);
        let whole = std::fs::read(&path).unwrap();
        let index_offset = whole.len() - SEGMENT_TRAILER - SEGMENT_INDEX_BYTES;
        let refusal = || match store.load_block(1039) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("what does not lie whole between the magic and the index is no frame"),
        };

        // The last frame ends exactly where the index starts, and it is read.
        let entry = index_offset + 15 * 8;
        let offset = u64::from_le_bytes(whole[entry..entry + 8].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(whole[offset..offset + 4].try_into().unwrap());
        assert_eq!(offset + 4 + len as usize, index_offset);
        assert_eq!(store.load_block(1039).unwrap().expect("served from the segment").height, 1039);

        // Its length says one byte more: the frame would run into the index.
        let mut longer = whole.clone();
        longer[offset..offset + 4].copy_from_slice(&(len + 1).to_le_bytes());
        std::fs::write(&path, &longer).unwrap();
        assert!(refusal().contains("corrupt frame for height 1039"), "{}", refusal());
        assert_eq!(store.load_block(1038).unwrap().expect("the frame before it is read").height, 1038);

        // A slot that points behind the last frame, behind the file, or into the magic.
        for slot in [index_offset as u64 - 3, whole.len() as u64 + 100, 2, u64::MAX] {
            let mut moved = whole.clone();
            moved[entry..entry + 8].copy_from_slice(&slot.to_le_bytes());
            std::fs::write(&path, &moved).unwrap();
            assert!(refusal().contains("corrupt frame for height 1039"), "{slot}: {}", refusal());
        }
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_span_set_aside_for_room_is_tried_again_when_the_disk_has_the_room_or_stops_reading_low() {
        let (home, store, free) = store_with_free_bytes("room-again", 0);
        for h in (1024..1044).chain(2048..2058) {
            store.save_block(&stored(h)).unwrap();
        }
        let floor = 10_000_000u64;
        store.set_packing_floor(floor);
        // The free bytes at which the guard lets the packing of a span start.
        let enough_for = |id: u64| {
            let temp_bytes = reference_segment(&store, id).unwrap().len() as u64;
            temp_bytes + floor + packing_margin(temp_bytes)
        };
        let (first, second) = (enough_for(1), enough_for(2));

        // One byte short: the span is set aside, and stays so pass after pass.
        free.store(first - 1, Ordering::Relaxed);
        assert!(matches!(
            store.compact_next(2100).unwrap(),
            Some((1, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        for _ in 0..3 {
            assert!(store.compact_next(2100).unwrap().is_none());
        }
        assert_eq!(store.packings_skipped(), 1, "a span that is set aside is not tried, so it is not counted again");
        // The disk shows the room: the next pass packs the span.
        free.store(first, Ordering::Relaxed);
        assert!(matches!(store.compact_next(2100).unwrap(), Some((1, Ok(PackOutcome::Packed { files: 20 })))));

        // The next span is set aside the same way. Nothing is tried while the block disk
        // reads low; once it has stopped reading low the span is tried again whatever
        // room the disk shows, and is refused and counted once more.
        free.store(second - 1, Ordering::Relaxed);
        assert!(matches!(
            store.compact_next(3100).unwrap(),
            Some((2, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        store.set_block_disk_low(true);
        assert!(store.compact_next(3100).unwrap().is_none());
        store.set_block_disk_low(false);
        assert!(matches!(
            store.compact_next(3100).unwrap(),
            Some((2, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        assert_eq!(store.packings_skipped(), 3);
        assert!(store.compact_next(3100).unwrap().is_none());

        // A span whose packing ended in an error is given back by neither: it waits for
        // the next start.
        free.store(1 << 50, Ordering::Relaxed);
        std::fs::write(store.block_path(4100), b"not a block").unwrap();
        assert!(matches!(store.compact_next(6000).unwrap(), Some((2, Ok(PackOutcome::Packed { files: 10 })))));
        assert!(matches!(store.compact_next(6000).unwrap(), Some((4, Err(_)))));
        assert!(store.compact_next(6000).unwrap().is_none());
        store.set_block_disk_low(true);
        store.set_block_disk_low(false);
        assert!(store.compact_next(6000).unwrap().is_none());

        // The same holds while another span is set aside for room beside it: the end of
        // a low spell and the room the disk shows give back that other span alone.
        for h in 5120..5130 {
            store.save_block(&stored(h)).unwrap();
        }
        let third = enough_for(5);
        free.store(third - 1, Ordering::Relaxed);
        assert!(matches!(
            store.compact_next(7000).unwrap(),
            Some((5, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        assert!(store.compact_next(7000).unwrap().is_none());
        store.set_block_disk_low(true);
        store.set_block_disk_low(false);
        assert!(matches!(
            store.compact_next(7000).unwrap(),
            Some((5, Ok(PackOutcome::Skipped(PackRefusal::NoRoom))))
        ));
        free.store(third, Ordering::Relaxed);
        assert!(matches!(store.compact_next(7000).unwrap(), Some((5, Ok(PackOutcome::Packed { files: 10 })))));
        assert!(store.compact_next(7000).unwrap().is_none());
        assert_eq!(std::fs::read(store.block_path(4100)).unwrap(), b"not a block");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_packing_pass_counts_the_block_files_that_stand_beside_a_segment_of_their_span() {
        let (home, store) = store_with_room("late-files");
        for h in 1024..1040 {
            store.save_block(&stored(h)).unwrap();
        }
        assert!(matches!(store.compact_next(2100).unwrap(), Some((1, Ok(PackOutcome::Packed { files: 16 })))));
        assert_eq!(store.late_files(), 0);

        // Two blocks arrive for the packed span, and one for a span that is no segment.
        for h in [1500u64, 1501, 2048] {
            store.save_block(&stored(h)).unwrap();
        }
        assert_eq!(store.late_files(), 0, "counted by a packing pass, not by a write");
        // A pass while the block disk reads low merges nothing and counts what stands.
        store.set_block_disk_low(true);
        assert!(matches!(
            store.compact_next(2100).unwrap(),
            Some((1, Ok(PackOutcome::Skipped(PackRefusal::SeatLow))))
        ));
        assert_eq!(store.late_files(), 2);

        // The next pass merges both; the pass after it lists the directory without them.
        store.set_block_disk_low(false);
        assert!(matches!(
            store.compact_next(2100).unwrap(),
            Some((1, Ok(PackOutcome::Merged { files: 2, merged: 2 })))
        ));
        assert!(store.compact_next(2100).unwrap().is_none());
        assert_eq!(store.late_files(), 0);
        assert!(store.block_path(2048).exists(), "a block file of a span without a segment is no late file");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn after_a_packing_that_panicked_no_span_is_packed_at_an_image_and_it_is_said_once() {
        let (home, store) = store_with_room("pack-poison");
        for h in 1024..1034 {
            store.save_block(&stored(h)).unwrap();
        }
        let before = names_in(store.blocks_dir());
        // A thread that has the packing lock ends in a panic.
        let holder = store.clone();
        let ended = std::thread::spawn(move || {
            let _packing = holder.compact_lock.lock().unwrap();
            panic!("a packing that ends early");
        })
        .join();
        assert!(ended.is_err() && store.compact_lock.is_poisoned());
        assert!(!store.compact_poison_said.load(Ordering::Relaxed));

        store.compact_one_background(5000);
        assert!(store.compact_poison_said.load(Ordering::Relaxed), "the line is written");
        store.compact_one_background(5000);
        assert_eq!(names_in(store.blocks_dir()), before, "no span is packed from the pass of an image");
        // Asked for by its id, as a start does, the span is packed.
        assert_eq!(store.compact_segment(1).unwrap(), 10);
        std::fs::remove_dir_all(&home).ok();
    }
}

/// H6: WAL durability policy (read once). Default ON.
fn wal_fsync_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("HK_WAL_FSYNC").map(|v| v != "0").unwrap_or(true))
}
