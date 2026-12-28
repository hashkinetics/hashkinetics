//! Node trait implementation — mirrors the engine example's node.rs with HkContext.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::task::JoinHandle;
use tracing::{error, info, Instrument};

use malachitebft_app_channel::app::events::{RxEvent, TxEvent};
use malachitebft_app_channel::app::node::{EngineHandle, Node, NodeHandle};
use malachitebft_app_channel::app::types::Keypair;

use hk_consensus::{HkAddress, HkContext, HkHeight, HkPriv, HkPub, HkSigningProvider};

use crate::codec::HkCodec;
use crate::config::{load_config, Config};
use crate::genesis::HkGenesis;
use crate::state::HkApp;

/// What the owner guard decides (`owner_verdict`).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerVerdict {
    /// The user this process runs as owns the home's key file.
    Owner,
    /// The key file belongs to another user than the one this process runs as: the start,
    /// or the command, is refused before it writes anything.
    AnotherUser { owner: u32, running: u32 },
    /// The owner of the key file could not be read. That is not a refusal.
    OwnerNotRead,
}

/// The owner guard's decision, from the two user ids alone: `key_owner` is the user that
/// owns the home's key file (`None` when it could not be read), `running` the user this
/// process runs as. Equal ids pass, whatever the id (a home of the administrator's, run by
/// the administrator, passes like any other); unequal ids are refused, whichever of the two
/// is the administrator's; an owner that could not be read is no refusal.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn owner_verdict(key_owner: Option<u32>, running: u32) -> OwnerVerdict {
    match key_owner {
        Some(owner) if owner == running => OwnerVerdict::Owner,
        Some(owner) => OwnerVerdict::AnotherUser { owner, running },
        None => OwnerVerdict::OwnerNotRead,
    }
}

/// What a start or a command is refused with when the home's key file belongs to another
/// user: both users, and the two steps that end the refusal. Either the node or the command
/// is run as the owner (for a node that a service unit starts, the unit's `User=` line names
/// the user), or the home is given to the user that runs it, while no node runs on it.
#[cfg_attr(not(unix), allow(dead_code))]
fn another_user_refusal(key_file: &std::path::Path, owner: u32, running: u32) -> String {
    format!(
        "this home's key file {} belongs to another user (uid {owner}) than the one running this command (uid {running}). \
         A node or a tool run by another user leaves files in the home that the home's own user cannot read. \
         Run it as the user that owns the home (for a node that a service unit starts: the User= line of the unit names that user), \
         or, while no node runs on the home, give the home and every file in it to the user that runs it (chown -R); \
         nothing was written",
        key_file.display()
    )
}

/// The owner guard: a node, and every command that writes into an existing home, runs as the
/// user that owns the home's key file (`<HOME>/priv_validator_key.json`). `start` calls it
/// first, before the home lock, and the commands call it before their first write: when the
/// key file belongs to another user the call is an error that names both users and the step,
/// and nothing was written. The decision is `owner_verdict`. A key file whose owner cannot
/// be read (it is not there, or it cannot be inspected) is no refusal: one line says that the
/// check was not made, and the caller goes on. On a system without file owners it passes.
pub(crate) fn ensure_home_owner(home: &std::path::Path) -> eyre::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let key_file = home.join("priv_validator_key.json");
        let (key_owner, why_not_read) = match std::fs::metadata(&key_file) {
            Ok(meta) => (Some(meta.uid()), String::new()),
            Err(e) => (None, e.to_string()),
        };
        // SAFETY: geteuid has no preconditions and always succeeds.
        let running: u32 = unsafe { libc::geteuid() };
        match owner_verdict(key_owner, running) {
            OwnerVerdict::Owner => Ok(()),
            OwnerVerdict::AnotherUser { owner, running } => {
                Err(eyre::eyre!("{}", another_user_refusal(&key_file, owner, running)))
            }
            OwnerVerdict::OwnerNotRead => {
                tracing::warn!(
                    key_file = %key_file.display(),
                    "the owner of this home's key file could not be read ({why_not_read}): the check that this command runs as the home's owner was not made"
                );
                Ok(())
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = home;
        Ok(())
    }
}

/// Remove the source names an earlier process left in the home. A state file that is made
/// only where none stands (`hk_crypto::fsutil::create_new_durable`) is written under a source
/// name, its own name with `hk_crypto::fsutil::CREATE_SOURCE_ENDING` appended, and linked to
/// its own name from there; a process that ended between the link and the removal of the
/// source name left that second name behind. `start` calls this once, after the owner guard
/// and the home lock and before any state file is made or attached. Only names of that
/// ending in the home's own folder are removed; the file such a name was linked to stays
/// whole under its own name, and every other file stays as it is. A removal that fails stops
/// nothing: one line says so and the start goes on.
fn remove_left_over_source_names(home: &std::path::Path) {
    match hk_crypto::fsutil::remove_stale_sources(home) {
        Ok(0) => {}
        Ok(removed) => info!(
            removed,
            ending = hk_crypto::fsutil::CREATE_SOURCE_ENDING,
            "left-over source names of state files were removed from the home"
        ),
        Err(e) => tracing::warn!(
            %e,
            ending = hk_crypto::fsutil::CREATE_SOURCE_ENDING,
            "left-over source names of state files could not be removed from the home: the start goes on"
        ),
    }
}

/// v0.19.14: one `hk-node start` per validator home. The operational signer keeps its place in
/// the one-time tree in memory and reads the state file only when it attaches, so a home is
/// run by exactly one process. `start` takes an exclusive advisory lock on `<HOME>/signer.lock`
/// before the signer attaches and holds it until the process ends; while it is held, a second
/// `start` on the same home is refused. The operating system releases the lock when the process
/// ends, however it ends, so nothing is left to clean up. The lock is per host: it does
/// not see the same home started on another machine, nor a copy of the home. When taking the
/// lock fails for any reason other than a held lock (as on a file system that cannot lock),
/// the node says so once and starts (the rule is then the operator's to keep). The lock is
/// the file itself: an operator must never delete `signer.lock` while a node runs on the home.
pub(crate) fn lock_home(home: &std::path::Path) -> eyre::Result<()> {
    let path = home.join("signer.lock");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        // The lock file is the owner's alone: no other local user can open it to hold the lock.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).map_err(|e| eyre::eyre!("{}", lock_open_error(&path, &e)))?;
    match file.try_lock() {
        Ok(()) => {
            // Held for the life of the process: this handle is never closed.
            std::mem::forget(file);
            info!(lock = %path.display(), "home locked: no second hk-node start on this home on this host while this process runs");
            Ok(())
        }
        Err(std::fs::TryLockError::WouldBlock) => eyre::bail!(
            "another hk-node process is running on this home ({}): a validator home runs in \
             exactly one process. Stop that process first, and never run a copy of a home beside it.",
            home.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            tracing::warn!(
                %e,
                lock = %path.display(),
                "the home cannot be locked on this file system — make sure no second process runs this home"
            );
            Ok(())
        }
    }
}

/// Whether a command makes the home's lock file where none stands (`lock_home_for_command`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockFile {
    /// The lock file is made where none stands, as a node's start makes it.
    Make,
    /// The lock is taken only where the lock file stands. A home without the file was never
    /// started by a node that locks its home; the command takes no lock there and leaves no
    /// lock file behind.
    OnlyWhereItStands,
}

/// The home lock as a command holds it: from `lock_home_for_command` until this value is
/// dropped, which is when the command ends. Closing the file ends the lock.
#[derive(Debug)]
pub(crate) struct CommandLock {
    _file: Option<std::fs::File>,
}

/// The home lock for a command that works in a home while no node runs on it: the same
/// exclusive lock on `<HOME>/signer.lock` a node's start takes (`lock_home`), asked without
/// waiting and held until the answer is dropped. While a node runs on the home, or another
/// command holds the lock, the call is an error and the command has written nothing;
/// `instead` is what the refusal tells the operator to do. While a command holds the lock, a
/// node's start on the home is refused the same way.
///
/// `lock_file` says what is done where no lock file stands (`LockFile`). A lock file that
/// cannot be opened is an error, as at a node's start. A file system that cannot lock is one
/// WARN line and the command goes on: the rule that no node runs meanwhile is then the
/// operator's to keep.
pub(crate) fn lock_home_for_command(
    home: &std::path::Path,
    lock_file: LockFile,
    instead: &str,
) -> eyre::Result<CommandLock> {
    let path = home.join("signer.lock");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).truncate(false).create(lock_file == LockFile::Make);
    #[cfg(unix)]
    {
        // The lock file is the owner's alone, as the one a node's start makes.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(e) if lock_file == LockFile::OnlyWhereItStands && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CommandLock { _file: None });
        }
        Err(e) => return Err(eyre::eyre!("{}", lock_open_error(&path, &e))),
    };
    let asked = file.try_lock();
    match asked {
        Ok(()) => Ok(CommandLock { _file: Some(file) }),
        Err(std::fs::TryLockError::WouldBlock) => eyre::bail!(
            "another hk-node process holds the lock of this home ({}): a node runs on it, or another \
             command works in it. This command changes a home only while no other process works in \
             it; nothing was written. {instead}",
            home.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            tracing::warn!(
                %e,
                lock = %path.display(),
                "the home cannot be locked on this file system: make sure no node runs on this home while this command works in it"
            );
            Ok(CommandLock { _file: Some(file) })
        }
    }
}

/// v0.19.14: why the home lock could not be opened. A lock file that this node's user may not
/// open is named with the two causes that keep a user out (the file, or the home, belongs to
/// another user; or the file's mode), with what to do.
fn lock_open_error(path: &std::path::Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "cannot open the home lock {}: {e}. This node's user may not open the lock file: it, or \
             the home, belongs to another user than the one this node runs as (as when a node was \
             started on this home as that user before), or its mode keeps this user out. \
             Run the node as the user that owns the home, or give the lock file to this node's user \
             (chown) while no node runs on the home. Never delete the lock file while a node runs \
             on the home",
            path.display()
        )
    } else {
        format!("cannot open the home lock {}: {e}", path.display())
    }
}

/// v0.19.14: the switches made for throwaway runs and benches, as the environment `var` sets
/// them: no store at all, a mempool log that is not synced, a window of decided heights with
/// no bound, one commit made to fail (the devnet gate's
/// `HK_DEVNET_FAIL_COMMIT_AT`, state.rs). On a network that pins its proof system (a real network: the same signal the
/// verifier check in `start` uses) a node refuses to start with one of them set, unless `HK_ALLOW_DEVNET_SWITCHES=1`
/// says the operator means it. `HK_NO_PERSIST` and `HK_DEVNET_FAIL_COMMIT_AT` are named when
/// they are set at all (the second whatever its value, also one the node reads as no height),
/// the other two at the value `0`, where the node acts on them.
/// The fifth is the rotation demo's trigger, `HK_ROTATE_EVERY`: with it a seat issues a key
/// rotation every so many heights, so its blocks carry a certificate and its home takes a
/// new signer state file each time. It is named at a number above 0, where the node acts on
/// it. `HK_MIN_BLOCK_INTERVAL_MS` (how long a round-0 proposer waits; `0` is the bench value)
/// is not on the list: it changes when this node proposes, and nothing of what a node
/// writes, checks or signs. The switches of `[hk_p2p]` that the environment can set
/// (`HK_P2P_GOSSIP_GATE`, `HK_P2P_RELAY_CHECK`, `HK_P2P_STALL_CLOSE`,
/// `HK_P2P_SYNC_STATUS_RULES`) are not on the list either: they are settings of a node of a
/// real network, and a pinned network starts with them.
fn devnet_switches_set(var: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    let mut set = Vec::new();
    if var("HK_NO_PERSIST").is_some() {
        set.push("HK_NO_PERSIST");
    }
    if var("HK_WAL_FSYNC").as_deref() == Some("0") {
        set.push("HK_WAL_FSYNC=0");
    }
    if var("HK_DECIDED_WINDOW").and_then(|v| v.parse::<u64>().ok()) == Some(0) {
        set.push("HK_DECIDED_WINDOW=0");
    }
    if var("HK_DEVNET_FAIL_COMMIT_AT").is_some() {
        set.push("HK_DEVNET_FAIL_COMMIT_AT");
    }
    if var("HK_ROTATE_EVERY").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n > 0) {
        set.push("HK_ROTATE_EVERY");
    }
    set
}

/// The bytes of a `vks.json` for three verifying keys: the keys in the fixed order `agg_vk`,
/// `mint_vk`, `spend_vk`, each as the lower-case hex of its bytes, two-space pretty JSON,
/// one final newline. This is the form of the kit file (`networks/<net>/vks.json`) byte for
/// byte, and the order is written out here, so no build setting of a JSON library decides
/// it. The one writer of the file: the node's own save (`save_vks`) and `hk-node vks-fetch`
/// both go through it, so a file from either is the same file for the same keys.
pub(crate) fn vks_file_bytes(spend_vk: &[u8], mint_vk: &[u8], agg_vk: &[u8]) -> Vec<u8> {
    format!(
        "{{\n  \"agg_vk\": \"{}\",\n  \"mint_vk\": \"{}\",\n  \"spend_vk\": \"{}\"\n}}\n",
        hex::encode(agg_vk),
        hex::encode(mint_vk),
        hex::encode(spend_vk),
    )
    .into_bytes()
}

/// Write a `vks.json` at `path` ([`vks_file_bytes`]) through
/// `hk_crypto::fsutil::write_atomic`: a reader finds the whole file or none of it. Answers
/// the number of bytes written.
pub(crate) fn write_vks_file(
    path: &std::path::Path,
    spend_vk: &[u8],
    mint_vk: &[u8],
    agg_vk: &[u8],
) -> std::io::Result<usize> {
    let bytes = vks_file_bytes(spend_vk, mint_vk, agg_vk);
    hk_crypto::fsutil::write_atomic(path, &bytes)?;
    Ok(bytes.len())
}

/// Where a node takes its verifying keys from. `start` asks the sources in the order of
/// this list (`vk_sources`) and uses the first whose set passes the check against the
/// genesis pins (`crate::verifier::check_vk_set`): the pins decide, so every source is
/// equal and none needs trust.
#[cfg(feature = "sp1-verify")]
#[derive(Clone, Debug, PartialEq, Eq)]
enum VkSource {
    /// The file `HK_VKS_FILE` names. The node reads it and never writes it.
    NamedFile(PathBuf),
    /// `<HOME>/vks.json`: the kit's file, or the file an earlier start saved.
    HomeFile(PathBuf),
    /// The set built into this binary (`crate::verifier::BUILT_IN_VKS_JSON`).
    BuiltIn,
    /// The prover `HK_PROVER_URL` names.
    Prover(String),
}

#[cfg(feature = "sp1-verify")]
impl VkSource {
    /// The `source` field of the check's log lines.
    fn label(&self) -> String {
        match self {
            VkSource::NamedFile(path) | VkSource::HomeFile(path) => format!("file {}", path.display()),
            VkSource::BuiltIn => "the set built into this binary".to_string(),
            VkSource::Prover(url) => format!("prover {url}"),
        }
    }
}

#[cfg(feature = "sp1-verify")]
impl std::fmt::Display for VkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VkSource::NamedFile(path) => write!(f, "the file HK_VKS_FILE names ({})", path.display()),
            VkSource::HomeFile(path) => write!(f, "the file {}", path.display()),
            VkSource::BuiltIn => f.write_str("the set built into this binary"),
            VkSource::Prover(url) => write!(f, "the prover {url}"),
        }
    }
}

/// What stands at a path, read without following a link.
#[cfg(feature = "sp1-verify")]
enum StandsAt {
    Nothing,
    RegularFile,
    /// Anything else, by its name in a message: a link, a link that leads nowhere, a directory.
    Other(&'static str),
}

#[cfg(feature = "sp1-verify")]
fn what_stands_at(path: &std::path::Path) -> std::io::Result<StandsAt> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StandsAt::Nothing),
        Err(e) => Err(e),
        Ok(meta) => {
            let kind = meta.file_type();
            Ok(if kind.is_file() {
                StandsAt::RegularFile
            } else if kind.is_symlink() {
                StandsAt::Other(if std::fs::metadata(path).is_ok() { "a link" } else { "a link that leads nowhere" })
            } else if kind.is_dir() {
                StandsAt::Other("a directory")
            } else {
                StandsAt::Other("not a regular file")
            })
        }
    }
}

/// Whether two paths name the same place: the same path, the same file once both are
/// resolved, or the same name in the same directory (neither file need exist).
#[cfg(feature = "sp1-verify")]
fn same_place(a: &std::path::Path, b: &std::path::Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(x), Ok(y)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if x == y {
            return true;
        }
    }
    let dir = |p: &std::path::Path| {
        let parent = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::canonicalize(parent).ok()
    };
    match (dir(a), dir(b)) {
        (Some(x), Some(y)) => x == y && a.file_name().is_some() && a.file_name() == b.file_name(),
        _ => false,
    }
}

/// The sources of this start, in the order they are asked: the file `HK_VKS_FILE` names if
/// it is set, `<HOME>/vks.json` if anything stands there, the built-in set only when the
/// genesis pins its proof system (without pins nothing could tell whose keys it holds),
/// the prover if `HK_PROVER_URL` is set. Whatever stands at `<HOME>/vks.json` is asked,
/// also a link that leads nowhere or a directory: it then says itself why it gives no keys.
/// When `HK_VKS_FILE` names the home's own file, that file is asked once, as the named one.
#[cfg(feature = "sp1-verify")]
fn vk_sources(
    home: &std::path::Path,
    named_file: Option<PathBuf>,
    prover_url: Option<String>,
    pinned: bool,
) -> Vec<VkSource> {
    let home_file = home.join("vks.json");
    let present = !matches!(what_stands_at(&home_file), Ok(StandsAt::Nothing));
    let named_is_the_home_file = named_file.as_deref().is_some_and(|named| same_place(named, &home_file));
    let mut sources = Vec::new();
    if let Some(path) = named_file {
        sources.push(VkSource::NamedFile(path));
    }
    if present && !named_is_the_home_file {
        sources.push(VkSource::HomeFile(home_file));
    }
    if pinned {
        sources.push(VkSource::BuiltIn);
    }
    if let Some(url) = prover_url {
        sources.push(VkSource::Prover(url));
    }
    sources
}

/// The most bytes a file of verifying keys may hold to be read: 64 KiB. A kit file holds a
/// few hundred bytes.
#[cfg(feature = "sp1-verify")]
const VKS_FILE_MAX_BYTES: u64 = 64 * 1024;

/// Whether what stands at `path` is read as a file of verifying keys: a regular file (a link
/// is followed) of at most `VKS_FILE_MAX_BYTES`. Anything else is not opened, so a pipe or a
/// device at the path cannot make a start wait, and the error says what stands there: the
/// source is passed over like any source that gives no keys.
#[cfg(feature = "sp1-verify")]
fn vks_file_is_read(path: &std::path::Path) -> eyre::Result<()> {
    let entry = std::fs::metadata(path).map_err(|e| eyre::eyre!("{}: {e}", path.display()))?;
    if !entry.is_file() {
        eyre::bail!(
            "{} is not a regular file (a directory, a pipe or another kind of entry stands at its path): it is not read",
            path.display()
        );
    }
    if entry.len() > VKS_FILE_MAX_BYTES {
        eyre::bail!(
            "{} holds {} bytes, more than the {VKS_FILE_MAX_BYTES} bytes a file of verifying keys is read up to: it is not read",
            path.display(),
            entry.len()
        );
    }
    Ok(())
}

/// The set a source gives, before any check. A file is read only when it is a regular file of
/// at most `VKS_FILE_MAX_BYTES` (`vks_file_is_read`).
#[cfg(feature = "sp1-verify")]
fn load_vks(source: &VkSource) -> eyre::Result<crate::verifier::VkSet> {
    match source {
        VkSource::NamedFile(path) | VkSource::HomeFile(path) => {
            vks_file_is_read(path).and_then(|()| crate::verifier::read_vks_file(path))
        }
        VkSource::BuiltIn => crate::verifier::built_in_vks(),
        VkSource::Prover(url) => crate::verifier::fetch_vks(url),
    }
}

/// What `choose_vks` found.
#[cfg(feature = "sp1-verify")]
struct VksChoice {
    /// The first source whose set passed the check, with the checked set.
    used: Option<(VkSource, crate::verifier::CheckedVks)>,
    /// Every source asked before it, in order, each with why its set is not used.
    skipped: Vec<(VkSource, String)>,
}

/// Ask `sources` in order and take the first set that passes the check against `pins`. A
/// source that cannot be read, or whose set does not pass, is one WARN with its reason, and
/// the next source is asked; a source after the one that is used is not asked at all. The
/// built-in set is never asked without pins. No SP1 client is built here.
#[cfg(feature = "sp1-verify")]
fn choose_vks(
    sources: &[VkSource],
    pins: Option<&crate::genesis::VkPins>,
    mut load: impl FnMut(&VkSource) -> eyre::Result<crate::verifier::VkSet>,
) -> VksChoice {
    let mut skipped = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        let checked = if matches!(source, VkSource::BuiltIn) && pins.is_none() {
            Err(eyre::eyre!("this genesis carries no vk pins to hold it to"))
        } else {
            load(source).and_then(|set| crate::verifier::check_vk_set(&set, pins, &source.label()))
        };
        match checked {
            Ok(keys) => return VksChoice { used: Some((source.clone(), keys)), skipped },
            Err(e) => {
                let then = if i + 1 < sources.len() { "trying the next source" } else { "no source is left" };
                tracing::warn!("verifying keys from {} not used: {}; {}", source, e, then);
                skipped.push((source.clone(), e.to_string()));
            }
        }
    }
    VksChoice { used: None, skipped }
}

/// What the late save of `start` needs from the choice of the keys.
#[cfg(feature = "sp1-verify")]
struct VksToSave {
    source: VkSource,
    /// The bytes the check hashed against the pins.
    spend_vk: Vec<u8>,
    mint_vk: Vec<u8>,
    agg_vk: Vec<u8>,
    /// `<HOME>/vks.json` was asked in this start and its set was not used.
    home_file_failed: bool,
    /// The file `HK_VKS_FILE` names, when it was asked in this start.
    named_file: Option<PathBuf>,
}

/// Whether the keys of this start are saved to the home, and what the save needs: only keys
/// that came from the built-in set or from the prover, and only on a genesis with pins
/// (without pins no check stood between the source and the file). Keys read from a file are
/// not written again.
#[cfg(feature = "sp1-verify")]
fn vks_save_for(choice: &VksChoice, pinned: bool) -> Option<VksToSave> {
    let (source, keys) = choice.used.as_ref()?;
    if !pinned || !matches!(source, VkSource::BuiltIn | VkSource::Prover(_)) {
        return None;
    }
    Some(VksToSave {
        source: source.clone(),
        spend_vk: keys.spend_bytes.clone(),
        mint_vk: keys.mint_bytes.clone(),
        agg_vk: keys.agg_bytes.clone(),
        home_file_failed: choice.skipped.iter().any(|(s, _)| matches!(s, VkSource::HomeFile(_))),
        named_file: choice.skipped.iter().find_map(|(s, _)| match s {
            VkSource::NamedFile(path) => Some(path.clone()),
            _ => None,
        }),
    })
}

/// What `save_vks` did.
#[cfg(feature = "sp1-verify")]
#[derive(Debug, PartialEq, Eq)]
enum VksSave {
    /// Nothing stood at `<HOME>/vks.json`: the file was written.
    Written,
    /// A regular file stood there whose set this start did not use: it was renamed to the
    /// path given here, then the file was written.
    SetAsideAndWritten(PathBuf),
    /// `HK_VKS_FILE` names `<HOME>/vks.json`: a file the operator named is never written.
    NamedByOperator,
    /// Something that is not a regular file stands there (named as a message names it):
    /// left as it is.
    NotARegularFile(&'static str),
    /// A regular file stands there that this start did not ask: left as it is.
    NotAsked,
}

/// Save the keys of this start to `<HOME>/vks.json`, so that the next start reads them from
/// the home. The save never replaces what stands there:
/// - nothing stands there (no entry at all, read without following a link): the file is
///   written, atomically, by the one writer (`write_vks_file`);
/// - a regular file whose set this start asked and did not use: it is renamed to
///   `vks.json.unmatched-<unix seconds>` beside it, keeping its bytes, then the file is
///   written; a name that is taken is not reused;
/// - a link, a link that leads nowhere, a directory, or a regular file this start did not
///   ask: left as it is;
/// - the file `HK_VKS_FILE` names, when that is this very path: never written.
/// An `Err` is a save that could not be made; the caller says so and the start goes on.
#[cfg(feature = "sp1-verify")]
fn save_vks(home: &std::path::Path, keys: &VksToSave, now_unix_secs: u64) -> Result<VksSave, String> {
    let target = home.join("vks.json");
    if keys.named_file.as_deref().is_some_and(|named| same_place(named, &target)) {
        return Ok(VksSave::NamedByOperator);
    }
    let set_aside = match what_stands_at(&target).map_err(|e| e.to_string())? {
        StandsAt::Nothing => None,
        StandsAt::Other(what) => return Ok(VksSave::NotARegularFile(what)),
        StandsAt::RegularFile if !keys.home_file_failed => return Ok(VksSave::NotAsked),
        StandsAt::RegularFile => {
            let aside = home.join(format!("vks.json.unmatched-{now_unix_secs}"));
            if !matches!(what_stands_at(&aside), Ok(StandsAt::Nothing)) {
                return Err(format!(
                    "the file that stands there could not be set aside: the name {} is taken",
                    aside.display()
                ));
            }
            std::fs::rename(&target, &aside).map_err(|e| {
                format!("the file that stands there could not be set aside as {}: {e}", aside.display())
            })?;
            Some(aside)
        }
    };
    match write_vks_file(&target, &keys.spend_vk, &keys.mint_vk, &keys.agg_vk) {
        Ok(_) => Ok(match set_aside {
            Some(aside) => VksSave::SetAsideAndWritten(aside),
            None => VksSave::Written,
        }),
        Err(e) => Err(match set_aside {
            Some(aside) => format!(
                "{e} (the file that stood there did not match the genesis pins and is now {})",
                aside.display()
            ),
            None => e.to_string(),
        }),
    }
}

/// Whether a save put the keys of this start into the home (`VksSave::Written`,
/// `VksSave::SetAsideAndWritten`): `start` says such a save at INFO, and every outcome that
/// left the keys unsaved at WARN, with the step to take.
#[cfg(feature = "sp1-verify")]
fn vks_save_is_made(outcome: &Result<VksSave, String>) -> bool {
    matches!(outcome, Ok(VksSave::Written) | Ok(VksSave::SetAsideAndWritten(_)))
}

/// The one line `start` logs about a save, with the step to take where there is one.
#[cfg(feature = "sp1-verify")]
fn vks_save_text(home: &std::path::Path, keys: &VksToSave, outcome: &Result<VksSave, String>) -> String {
    let path = home.join("vks.json");
    let (source, file) = (&keys.source, path.display());
    let later = if matches!(keys.source, VkSource::Prover(_)) {
        "later starts read that file and need no prover (HK_PROVER_URL can be removed from the unit file)"
    } else {
        "later starts read that file"
    };
    let goes_on = "This start goes on with these keys.";
    match outcome {
        Ok(VksSave::Written) => format!(
            "verifying keys from {source} matched the genesis pins and were saved to {file}: {later}"
        ),
        Ok(VksSave::SetAsideAndWritten(aside)) => format!(
            "verifying keys from {source} matched the genesis pins and were saved to {file}: {later}. \
             The file that stood there did not match the pins and is kept as {}",
            aside.display()
        ),
        Ok(VksSave::NamedByOperator) => format!(
            "verifying keys from {source} matched the genesis pins and were not saved: HK_VKS_FILE \
             names {file}, and the node never writes a file the operator named. {goes_on} To have \
             later starts read matching keys from that file: cp networks/<net>/vks.json {file}"
        ),
        Ok(VksSave::NotARegularFile(what)) => format!(
            "verifying keys from {source} matched the genesis pins and were not saved: {file} is \
             {what}, and the node leaves it as it is. {goes_on} To let the next start save them, \
             move it away: mv {file} {file}.unmatched"
        ),
        Ok(VksSave::NotAsked) => format!(
            "verifying keys from {source} matched the genesis pins and were not saved: a file \
             stands at {file} that this start did not read, and the node leaves it as it is. \
             {goes_on} The next start reads that file."
        ),
        Err(e) => format!(
            "verifying keys from {source} matched the genesis pins but could not be saved to \
             {file}: {e}. {goes_on} To have later starts read the file: \
             cp networks/<net>/vks.json {file}"
        ),
    }
}

/// The files earlier starts set aside in this home (`vks.json.unmatched-<unix seconds>`),
/// in the order of their names.
#[cfg(feature = "sp1-verify")]
fn set_aside_vks(home: &std::path::Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(dir) = std::fs::read_dir(home) {
        for entry in dir {
            let Ok(entry) = entry else { continue };
            if entry.file_name().to_string_lossy().starts_with("vks.json.unmatched-") {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// The refusal of a start on a pinned network that found no verifying keys: the sources
/// that were asked, what stands in the way at `<HOME>/vks.json` when that is not a regular
/// file, a file an earlier start set aside when there is one, and the one copy to run.
#[cfg(feature = "sp1-verify")]
fn vks_refusal(
    home: &std::path::Path,
    skipped: &[(VkSource, String)],
    in_the_way: Option<&'static str>,
    set_aside: &[PathBuf],
) -> String {
    let path = home.join("vks.json");
    let file = path.display();
    let asked = if skipped.is_empty() {
        "no source was set".to_string()
    } else {
        format!(
            "asked, each with its reason in the WARN lines above: {}",
            skipped.iter().map(|(source, _)| source.to_string()).collect::<Vec<_>>().join("; ")
        )
    };
    let in_the_way = match in_the_way {
        Some(what) => format!(" {file} is {what}: move it away first (mv {file} {file}.unmatched)."),
        None => String::new(),
    };
    let set_aside = if set_aside.is_empty() {
        String::new()
    } else {
        format!(
            " A file of this home that did not match the pins was set aside by an earlier start and is kept as {}.",
            set_aside.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
        )
    };
    format!(
        "this network pins its proof system (genesis.vk_pins) and no verifying keys that match \
         the pins were found ({asked}). Copy networks/<net>/vks.json from the release kit, or \
         from any operator of this network, into the home and start again: \
         cp networks/<net>/vks.json {file}. The node checks the file against the genesis pins, \
         so its source needs no trust, and no prover is needed.{in_the_way}{set_aside} \
         HK_ALLOW_UNVERIFIED=1 overrides for experiments."
    )
}

/// The engine's log in a home: the file the engine opens when it starts
/// (`malachitebft_app::spawn::spawn_wal_actor`).
fn engine_log_path(home: &std::path::Path) -> PathBuf {
    home.join("wal").join("consensus.wal")
}

/// What `start` found at the engine's log before the engine starts (`settle_engine_log`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum LogAtStart {
    /// No log in the home: the engine creates one.
    NoLog,
    /// A file of no bytes stands where the log is kept: the engine writes a new log into it.
    Empty,
    /// The file's header could not be read and the file was moved to this path: the engine
    /// creates a new log.
    SetAside(PathBuf),
    /// A log with a header that reads, as the engine's own read-only check describes it
    /// (`malachitebft_engine::wal::LogCheck::Holds`).
    Holds {
        /// The height the log belongs to.
        sequence: u64,
        /// The whole entries in the file.
        entries: usize,
        /// The entries the engine can read, from the first one on, before one it cannot.
        readable: usize,
        /// Why the read ended before the last entry, when it did.
        stopped: Option<String>,
        /// The bytes after the last whole entry: the engine cuts them when it opens the log.
        cut_bytes: u64,
    },
}

/// The engine's log is looked at before the engine starts, because what it holds decides
/// what this seat may sign, and that must be settled before a signature can be asked. The
/// look changes nothing in the log (`malachitebft_engine::wal::check_log`: the file is
/// opened for reading only); the home lock keeps every other process away meanwhile.
///
/// The sign record is what holds a seat to one message per round and step, whatever its log
/// has lost, and it does so for a height when it was live for every signature of that
/// height: the file kept and this seat's, written before each signature, one process per
/// home, and not created at this start. `record_from_file` says whether this start read the
/// record from its file. From that follows what is done with a log whose header cannot be
/// read, a file the engine does not open:
///
/// - The record was read from its file: the log is moved aside as `consensus.wal.unreadable`
///   (one such file is kept, the newest) and the engine starts a new log. The seat goes on
///   under its record.
/// - The record was not read from a file (the first start of a home on a release that keeps
///   one, or a home whose record file is gone): nothing vouches for what this seat signed at
///   the height it was in, so the node does not start, and the error says what to do. Whether
///   the node holds a seat is not known this early in a start, so the same error has one
///   sentence for a node that holds none: it signs nothing, and its operator moves the file
///   out and starts it again at once.
///
/// A path that cannot be opened or read for a reason outside the file's content stops the
/// start in both cases, as the engine's own open would. Every other finding is returned and
/// judged once the height the node starts at is known (`close_height_for_log`).
fn settle_engine_log(home: &std::path::Path, record_from_file: bool) -> eyre::Result<LogAtStart> {
    use malachitebft_app_channel::app::engine::wal::{check_log, set_log_aside, LogCheck};

    let path = engine_log_path(home);
    let check = check_log::<HkContext, HkCodec>(&path, &HkCodec).map_err(|e| {
        eyre::eyre!(
            "the engine log {} cannot be opened for reading: {e}. The node does not start. Make \
             the file readable and writable for the user this node runs as, and leave it and \
             sign_record.bin in place",
            path.display()
        )
    })?;
    match check {
        LogCheck::NoFile => Ok(LogAtStart::NoLog),
        LogCheck::Empty => Ok(LogAtStart::Empty),
        LogCheck::Holds { sequence, entries, readable, stopped, cut_bytes } => {
            Ok(LogAtStart::Holds { sequence, entries, readable, stopped, cut_bytes })
        }
        LogCheck::HeaderUnreadable(why) if record_from_file => {
            let aside = set_log_aside(&path).map_err(|e| {
                eyre::eyre!(
                    "the engine log {} cannot be read ({why}) and could not be moved aside: {e}. \
                     The node does not start. Make the folder {} writable for the user this node \
                     runs as, and leave the log and sign_record.bin in place",
                    path.display(),
                    path.parent().unwrap_or(home).display()
                )
            })?;
            error!(
                "the engine log {} cannot be read ({why}): it is kept as {} and a new log is \
                 started. The node starts and follows the chain; this seat may sign nothing new at \
                 the height it was in and signs again at the next one. Leave sign_record.bin in \
                 place: the sign record covers the safety part of a log fault when it was live for \
                 every signature of the height",
                path.display(),
                aside.display()
            );
            Ok(LogAtStart::SetAside(aside))
        }
        LogCheck::HeaderUnreadable(why) => eyre::bail!(
            "the engine log {} cannot be read ({why}), and this home held no sign record at this \
             start, so nothing here says what this seat signed at the height it was in. The node \
             does not start. Keep the file as it is. Start this seat again only when the chain \
             has moved past the height at which this node last ran, and then with the file moved \
             out of the folder {}: the node begins a new log. A node that holds no seat signs \
             nothing and has nothing to wait for: move the file out of that folder and start it \
             again at once",
            path.display(),
            path.parent().unwrap_or(home).display()
        ),
    }
}

/// The faults of a log that stays in place, each in words, for a node that starts at
/// `start_height`: entries the engine cannot read, bytes the engine cuts when it opens the
/// log, a file of no bytes where a log is kept, and a log that belongs to a later height
/// than the one that starts. Empty for a log that reads whole and for a home without one.
fn log_faults_at_start(log: &LogAtStart, start_height: u64) -> Vec<String> {
    let mut faults = Vec::new();
    match log {
        LogAtStart::NoLog | LogAtStart::SetAside(_) => {}
        LogAtStart::Empty => faults.push("the file holds no bytes".to_string()),
        LogAtStart::Holds { sequence, entries, readable, stopped, cut_bytes } => {
            if readable < entries {
                faults.push(format!(
                    "{readable} of its {entries} entries can be read ({})",
                    stopped.as_deref().unwrap_or("the read ended early")
                ));
            }
            if *cut_bytes > 0 {
                faults.push(format!(
                    "its last {cut_bytes} bytes hold no whole entry and are cut when the log is opened"
                ));
            }
            if *sequence > start_height {
                faults.push(format!(
                    "it holds height {sequence}, above the height {start_height} this node starts at"
                ));
            }
        }
    }
    faults
}

/// What a fault of the engine's log means for the seat, once the height the node starts at
/// is known and before the engine is told that height, so before any signature is asked.
///
/// With a record that was read from its file the fault is said and nothing more is done:
/// the record refuses every signature the lost part of the log could otherwise let through.
/// With a record that was not read from a file nothing vouches for the height the log was
/// in, so that height is closed in the record this process holds: the higher of the height
/// the node starts at and the height the log belongs to. The seat signs nothing up to and
/// including it and signs again one height above, while the node follows the chain. The
/// close is written to the record's file before this returns
/// (`SignRecord::close_height_durably`), although the seat signed nothing at that height in
/// this process: a start that comes again inside the height reads the record from its file
/// and finds the height closed, whatever the engine has made of its log meanwhile. Answers
/// the height that was closed.
///
/// Two findings END THE START here, each with an error that says what to do, and both only
/// without a record read from its file:
///
/// - The record's file cannot be written. The height is then closed for this process alone,
///   and a start that came again would not find it closed, so this start does not go on. A
///   seat whose record cannot be written signs nothing in that process in any case.
/// - The log names a height more than `LOG_HEIGHT_MARGIN` above the height the node starts
///   at, and the record does not stand above that height already. A node is never that far
///   above its own chain, so the number is not taken for a height this seat was in, and
///   nothing is closed up to it: a record cannot be lowered again. The error names the
///   command that closes the record at a height read on a live seat
///   (`hk-node close-sign-record`).
fn close_height_for_log(
    record: &hk_consensus::SignRecord,
    log: &LogAtStart,
    start_height: u64,
    record_from_file: bool,
) -> eyre::Result<Option<u64>> {
    let faults = log_faults_at_start(log, start_height);
    if faults.is_empty() {
        return Ok(None);
    }
    let found = faults.join("; ");
    if record_from_file {
        tracing::warn!(
            "the engine log has a fault at this start ({found}). The sign record was read from its \
             file and holds this seat to what it signed: the node starts and follows the chain, \
             and this seat may sign nothing new at the height it was in and signs again at the \
             next one. Leave the log and sign_record.bin in place"
        );
        return Ok(None);
    }
    let log_height = match log {
        LogAtStart::Holds { sequence, .. } => *sequence,
        _ => start_height,
    };
    // A record that already stands above the log's height has that height closed (the rule
    // for a lower start closes it while the chain is restored): there is nothing to refuse.
    if log_height > start_height.saturating_add(LOG_HEIGHT_MARGIN) && record.stands_at().0 <= log_height {
        eyre::bail!(
            "the engine log names height {log_height}, more than {LOG_HEIGHT_MARGIN} heights above the \
             height {start_height} this node starts at, and this home held no sign record at this \
             start. A node does not stand that far above its own chain, so this number is not taken \
             for a height this seat was in, and the sign record is not closed up to it: a record \
             cannot be lowered again. The node does not start, and nothing was written. Leave the \
             log in place. If this seat may have signed on this home: read the decided height on a \
             live seat of this network (hk_chainInfo.height) and run `hk-node close-sign-record \
             <HOME> <DECIDED-HEIGHT>` while no node runs on this home, then start the node again. \
             Where the command answers that the engine log names a height above the one you gave, \
             follow what it says: it names the one case in which the log of a seat is moved out. \
             A node that holds no seat signs nothing: move the log out of its folder and start it \
             again at once"
        );
    }
    // One below the highest number: the record moves one above the height it closes.
    let height = start_height.max(log_height).min(u64::MAX - 1);
    if let Err(e) = record.close_height_durably(height) {
        eyre::bail!(
            "the engine log has a fault at this start ({found}) and this home held no sign record, so \
             height {height} has to be closed in the sign record before this seat signs anything, and \
             the sign record could not be written ({e}). The height is closed for this process only, \
             and a new start would not find it closed, so the node does not start. Make the home \
             writable for the user this node runs as and start it again. Leave the log in place"
        );
    }
    error!(
        "the engine log has a fault at this start ({found}) and this home held no sign record, so \
         nothing here says what this seat signed at the height it was in: this seat signs nothing \
         up to and including height {height} and signs again from height {}. The node starts and \
         follows the chain meanwhile. Leave the log and sign_record.bin in place, and let the node \
         run until the chain has passed height {height}",
        height + 1
    );
    Ok(Some(height))
}

/// How far above the height a node starts at its engine log's height may stand for a start
/// without a sign record file to close the record up to it (`close_height_for_log`), and how
/// far above what a home shows `hk-node close-sign-record` closes a record without being
/// told twice: 20,000 heights.
pub(crate) const LOG_HEIGHT_MARGIN: u64 = 20_000;

/// What the engine's log of a home names, for a command that looks at a home while no node
/// runs on it (`engine_log_names`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EngineLogNames {
    /// No log, a file of no bytes, or a log the engine made and never started a height with.
    NoHeight,
    /// The height the log belongs to, 1 or above.
    Height(u64),
    /// A file whose header cannot be read, with the reason: it names no height.
    HeaderUnreadable(String),
}

/// Look at the engine's log of `home` and answer what it names. The look changes nothing:
/// the file is opened for reading only (`malachitebft_engine::wal::check_log`), nothing is
/// moved, cut or written. An `Err` is a path that cannot be opened or read for a reason
/// outside the file's content.
pub(crate) fn engine_log_names(home: &std::path::Path) -> eyre::Result<EngineLogNames> {
    use malachitebft_app_channel::app::engine::wal::{check_log, LogCheck};

    let path = engine_log_path(home);
    let check = check_log::<HkContext, HkCodec>(&path, &HkCodec)
        .map_err(|e| eyre::eyre!("the engine log {} cannot be opened for reading: {e}", path.display()))?;
    Ok(match check {
        LogCheck::NoFile | LogCheck::Empty => EngineLogNames::NoHeight,
        LogCheck::HeaderUnreadable(why) => EngineLogNames::HeaderUnreadable(why),
        LogCheck::Holds { sequence, .. } if sequence >= 1 => EngineLogNames::Height(sequence),
        LogCheck::Holds { .. } => EngineLogNames::NoHeight,
    })
}

/// The height the engine's log names, for the guards of a start (state.rs `StartGuard`):
/// the sequence of a log whose header reads, when it is 1 or above. A log the engine made
/// and never started a height with names height 0, which is no height of the chain; such a
/// log, a file of no bytes, a log that was set aside and a home without a log name none.
fn engine_log_height(log: &LogAtStart) -> Option<u64> {
    match log {
        LogAtStart::Holds { sequence, .. } if *sequence >= 1 => Some(*sequence),
        _ => None,
    }
}

/// Where the engine's log is kept when a lower start is about to empty it: beside the log,
/// as `consensus.wal.kept`.
fn kept_engine_log_path(home: &std::path::Path) -> PathBuf {
    home.join("wal").join("consensus.wal.kept")
}

/// A LOWER START EMPTIES THE ENGINE'S LOG: the engine starts its log again whenever the
/// height that starts is not the height the log names, so a node that starts below its
/// log's height loses what the log held of that height. Before the application answers
/// the engine's first question the log is therefore copied beside itself, as
/// `consensus.wal.kept` (one copy is kept, the newest: it replaces an earlier one), whole
/// and synced, for a person who wants to look at it.
///
/// The price is said in the same line (`lower_start_price`): at the height its sign record
/// stands at, this seat signs nothing new. The record holds every place the seat signed
/// there, and a lock it carried is rebuilt only from the log.
///
/// Nothing is copied for a log that names the height that starts or a lower one (the
/// engine replays it, or it is of a height that is decided), and nothing for a log without
/// entries. A copy that cannot be made is said and stops nothing. Answers the path of the
/// copy when one was made.
fn keep_engine_log_before_a_lower_start(
    home: &std::path::Path,
    log: &LogAtStart,
    start_height: u64,
    record_height: u64,
    record_from_file: bool,
) -> Option<PathBuf> {
    let LogAtStart::Holds { sequence, entries, .. } = log else {
        return None;
    };
    if *sequence <= start_height || *entries == 0 {
        return None;
    }
    let path = engine_log_path(home);
    let kept = kept_engine_log_path(home);
    let tmp = home.join("wal").join("consensus.wal.kept.tmp");
    let copied = std::fs::copy(&path, &tmp)
        .and_then(|_| std::fs::OpenOptions::new().write(true).open(&tmp))
        .and_then(|copy| copy.sync_all())
        .and_then(|()| std::fs::rename(&tmp, &kept))
        .and_then(|()| hk_crypto::fsutil::sync_parent_dir(&kept));
    let price = lower_start_price(record_height, record_from_file);
    match copied {
        Ok(()) => {
            error!(
                "the engine log holds {entries} entries of height {sequence}, and this node starts lower, at \
                 height {start_height}: the engine starts its log again at that height, so those entries are \
                 not replayed. They are kept in {} (one copy is kept, the newest). {price}. Leave \
                 sign_record.bin in place",
                kept.display()
            );
            Some(kept)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            error!(
                "the engine log holds {entries} entries of height {sequence}, and this node starts lower, at \
                 height {start_height}: the engine starts its log again at that height, so those entries are \
                 not replayed. They could not be kept in {} ({e}); the start goes on. {price}. Leave \
                 sign_record.bin in place",
                kept.display()
            );
            None
        }
    }
}

/// What a lower start that empties the engine's log costs the seat, in plain words.
/// `record_height` is the height the sign record stands at once the start has closed what
/// it closes. With a record that was read from its file that is the height the seat last
/// signed at: nothing new is signed there. Without one, the record was moved above every
/// height the seat can have signed at, and the seat signs again at the height it stands at.
fn lower_start_price(record_height: u64, record_from_file: bool) -> String {
    if record_from_file {
        format!(
            "The price: at the height its sign record stands at (height {record_height}) this seat signs \
             nothing new, and it signs again from the next height"
        )
    } else {
        format!(
            "The price: this seat signs nothing below height {record_height}, where its sign record stands \
             after this start, and signs again from that height"
        )
    }
}

/// The name of every thread of the RPC's own runtime, async workers and blocking threads
/// alike: what a thread listing of the process shows for the RPC.
pub(crate) const RPC_THREAD_NAME: &str = "hk-rpc";

/// The stack of every thread of the RPC's runtime, async workers and blocking threads alike:
/// the stack main.rs gives the threads of the node's main runtime. The RPC's handlers verify
/// root signatures and pool proofs, which need it.
const RPC_THREAD_STACK_BYTES: usize = 32 * 1024 * 1024;

/// The most blocking threads the RPC's runtime starts beside its async workers. The handlers
/// that verify, walk the state, read blocks or take the chain lock run on them (rpc.rs
/// `BLOCKING_METHODS`). The slots of the handlers that verify, walk or read blocks let nine of
/// them work at a time (rpc.rs: one pool proof, two certificates, one bundle admission, one
/// asset walk, two block reads, two path builds); the other threads serve the reads that wait
/// for the chain lock, which hold no slot, and the calls that are answered "busy" at once. A
/// call past the bound waits for a thread, with its connection, and holds no async worker
/// while it waits.
const RPC_BLOCKING_THREADS: usize = 16;

/// The RPC's own runtime: the RPC server and the gossip worker run on it, so no request
/// occupies a thread of the runtime consensus runs on. Multi-thread, with the async workers
/// config.toml names (`HkRpcConfig::rpc_worker_threads`: 2 unless `hk_rpc.worker_threads`
/// says otherwise, always within its range), at most `RPC_BLOCKING_THREADS` blocking threads
/// beside them, every thread named `RPC_THREAD_NAME` and given `RPC_THREAD_STACK_BYTES` of
/// stack. An `Err` is a runtime that could not be built; the caller serves the RPC from the
/// runtime it runs on (`rpc_threads_at_start`).
pub(crate) fn build_rpc_runtime(cfg: &crate::config::HkRpcConfig) -> std::io::Result<tokio::runtime::Runtime> {
    let workers = cfg.rpc_worker_threads();
    // The runtime starts its worker threads while it is built, and a thread the system does
    // not give ends the build with a panic of the runtime's own. It is taken here and
    // answered as an error, so the node goes on without this runtime.
    std::panic::catch_unwind(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .max_blocking_threads(RPC_BLOCKING_THREADS)
            .thread_name(RPC_THREAD_NAME)
            .thread_stack_size(RPC_THREAD_STACK_BYTES)
            .enable_all()
            .build()
    })
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(std::io::ErrorKind::Other, "the threads of the RPC's runtime could not be started"))
    })
}

/// The threads the node's RPC server and its gossip worker run on: the RPC's own runtime
/// (`build_rpc_runtime`), kept for the life of the process, or, when that runtime cannot be
/// built, the runtime this is called from (the node's main one): the node then starts and
/// serves all the same. One line says which, and names the threads.
fn rpc_threads_at_start(cfg: &crate::config::HkRpcConfig) -> tokio::runtime::Handle {
    match build_rpc_runtime(cfg) {
        Ok(runtime) => {
            info!(
                threads = RPC_THREAD_NAME,
                workers = cfg.rpc_worker_threads(),
                blocking_threads = RPC_BLOCKING_THREADS,
                stack_bytes = RPC_THREAD_STACK_BYTES,
                "the RPC server and the gossip worker run on their own threads, apart from the threads consensus runs on (hk_rpc.worker_threads in config.toml sets the number of workers)"
            );
            // Kept for the life of the process: the RPC serves until the process ends, and a
            // runtime is never dropped from async code.
            let runtime: &'static tokio::runtime::Runtime = Box::leak(Box::new(runtime));
            runtime.handle().clone()
        }
        Err(e) => {
            tracing::warn!(
                %e,
                "the RPC runs on the node's main threads: free memory or lower hk_rpc.worker_threads and start again when convenient"
            );
            tokio::runtime::Handle::current()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The p2p settings of this node: the connection limits, the switches and the budgets of the
// optional `[hk_p2p]` section of config.toml. `Node::start` hands every one of them to the
// network crate and to the sync crate in ONE block, before the engine starts the network: each
// is settled for the life of the process when it is first read, so each is set before anything
// reads it. What is in effect is then read back from the crates and written in one start line.
// Nothing here is asked at commit or at replay of a block: the settings decide which
// connections and messages this node takes, never what a block may carry.
// ---------------------------------------------------------------------------------------------

/// What `Node::start` sets in the network crate and the sync crate before the engine starts
/// (`apply_p2p_settings`): the mapping of the `[hk_p2p]` section (`p2p_settings`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct P2pSettings {
    /// The connection numbers.
    pub(crate) limits: malachitebft_network::HkP2pLimits,
    /// The gossip gate.
    pub(crate) gossip_gate: bool,
    /// Whether the long identify deadline closes a connection.
    pub(crate) identify_deadline_closes: bool,
    /// The listed peer ids: the entries of `trusted_peer_ids` that are peer ids.
    pub(crate) listed_peer_ids: Vec<String>,
    /// The entries of `trusted_peer_ids` that are no peer id, each fit for one log line.
    pub(crate) entries_left_out: Vec<String>,
    /// The check before relay.
    pub(crate) relay_check: bool,
    /// The large gossip frames taken from all public peers together per window.
    pub(crate) large_frames_total: usize,
    /// Whether the stall rule closes the connections of a peer this node dials.
    pub(crate) stall_close: bool,
    /// The status rules of sync.
    pub(crate) sync_status_rules: bool,
    /// The numbers of the sync server's budget.
    pub(crate) sync_budget: malachitebft_network::HkSyncBudget,
    /// The number of persistent peers of this node's config, for the sync crate's line that
    /// counts them after the start: `Some` only with the status rules on. With the rules off
    /// no class of a peer is given to sync, and that line would count no peer as connected.
    pub(crate) persistent_peers_for_sync: Option<usize>,
}

/// THE MAPPING from the `[hk_p2p]` section to the settings: a pure function of the section as
/// config.toml wrote it and of the number of persistent peers of the config. A key that is
/// written is the setting; a key that is absent is the default of the crate that holds the
/// rule, read from that crate here (`HkP2pLimits::default`, `HkSwitches::default`,
/// `HkNumbers::default`): no default is repeated in this file. A config.toml without the
/// section maps to every default. A number below its floor is passed on as written: the
/// crate's setter raises it and says so.
pub(crate) fn p2p_settings(section: &crate::config::HkP2pConfig, persistent_peers: usize) -> P2pSettings {
    let limits = malachitebft_network::HkP2pLimits::default();
    let switches = malachitebft_network::HkSwitches::default();
    let numbers = malachitebft_network::HkNumbers::default();
    let (listed_peer_ids, entries_left_out) = section.listed_peer_ids();
    let sync_status_rules = section.sync_status_rules.unwrap_or(numbers.sync_status_rules);
    P2pSettings {
        limits: malachitebft_network::HkP2pLimits {
            public_peers: section.public_peers.unwrap_or(limits.public_peers),
            inbound_connections: section.inbound_connections.unwrap_or(limits.inbound_connections),
            inbound_per_address: section.inbound_per_address.unwrap_or(limits.inbound_per_address),
            new_per_address: section.new_per_address.unwrap_or(limits.new_per_address),
            cooldown_secs: section.cooldown.unwrap_or(limits.cooldown_secs),
            ..limits
        },
        gossip_gate: section.gossip_gate.unwrap_or(switches.gate),
        identify_deadline_closes: section.identify_deadline_closes.unwrap_or(switches.close_at_long_deadline),
        listed_peer_ids,
        entries_left_out,
        relay_check: section.relay_check.unwrap_or(numbers.relay_check),
        large_frames_total: section.large_frames_total.unwrap_or(numbers.large_frames_total),
        stall_close: section.stall_close.unwrap_or(numbers.stall_close),
        sync_status_rules,
        sync_budget: malachitebft_network::HkSyncBudget {
            public_in_service: section.sync_public_in_service.unwrap_or(numbers.sync.public_in_service),
            listed_in_service: section.sync_listed_in_service.unwrap_or(numbers.sync.listed_in_service),
            public_bytes: section.sync_public_bytes.unwrap_or(numbers.sync.public_bytes),
            listed_bytes: section.sync_listed_bytes.unwrap_or(numbers.sync.listed_bytes),
            peer_bytes: section.sync_peer_bytes.unwrap_or(numbers.sync.peer_bytes),
            ..numbers.sync
        },
        persistent_peers_for_sync: sync_status_rules.then_some(persistent_peers),
    }
}

/// The p2p switches and numbers IN EFFECT, as the network crate answers them (`p2p_in_effect`).
/// The start line and the operator's view (rpc.rs `hk_p2pInfo`) show these, never what
/// config.toml wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct P2pInEffect {
    pub(crate) limits: malachitebft_network::HkP2pLimits,
    pub(crate) gossip_gate: bool,
    pub(crate) identify_deadline_closes: bool,
    /// The listed peer ids, as text, sorted.
    pub(crate) listed_peer_ids: Vec<String>,
    pub(crate) relay_check: bool,
    /// Whether the shape check of the check before relay is installed.
    pub(crate) relay_shape_installed: bool,
    pub(crate) large_frames_total: usize,
    pub(crate) stall_close: bool,
    pub(crate) sync_status_rules: bool,
    pub(crate) sync_budget: malachitebft_network::HkSyncBudget,
}

/// Reads every p2p switch and number in effect from the network crate. A switch or number
/// that nothing has read before is settled by this read, at what was set or, when nothing was
/// set, at the crate's default: `Node::start` calls this only after its setters.
pub(crate) fn p2p_in_effect() -> P2pInEffect {
    P2pInEffect {
        limits: malachitebft_network::hk_p2p_limits(),
        gossip_gate: malachitebft_network::hk_gossip_gate(),
        identify_deadline_closes: malachitebft_network::hk_identify_deadline_closes(),
        listed_peer_ids: malachitebft_network::hk_listed_peer_ids(),
        relay_check: malachitebft_network::hk_relay_check(),
        relay_shape_installed: malachitebft_network::hk_relay_shape_installed(),
        large_frames_total: malachitebft_network::hk_large_frames_total(),
        stall_close: malachitebft_network::hk_stall_close(),
        sync_status_rules: malachitebft_network::hk_sync_status_rules(),
        sync_budget: malachitebft_network::hk_sync_budget(),
    }
}

/// The shape check this node installs for the check before relay: whether the bytes of one
/// gossip message on `channel` decode as a message of that channel (codec.rs `relay_shape`,
/// the engine's own decode of the channel).
fn relay_shape_passes(channel: malachitebft_network::Channel, bytes: &[u8]) -> bool {
    crate::codec::relay_shape(channel, bytes).is_ok()
}

/// The switches that are not in effect as `asked`: each by its key in `[hk_p2p]`. A switch is
/// settled by its first read, so one that was read before it was set stays as it was read.
pub(crate) fn p2p_switches_not_in_effect(asked: &P2pSettings, in_effect: &P2pInEffect) -> Vec<&'static str> {
    [
        ("gossip_gate", asked.gossip_gate, in_effect.gossip_gate),
        ("identify_deadline_closes", asked.identify_deadline_closes, in_effect.identify_deadline_closes),
        ("relay_check", asked.relay_check, in_effect.relay_check),
        ("stall_close", asked.stall_close, in_effect.stall_close),
        ("sync_status_rules", asked.sync_status_rules, in_effect.sync_status_rules),
    ]
    .into_iter()
    .filter(|(_, asked, in_effect)| asked != in_effect)
    .map(|(key, _, _)| key)
    .collect()
}

/// THE ONE BLOCK of setters: hands every setting to the network crate, installs the shape
/// check, and hands the number of persistent peers to the sync crate when the status rules
/// are in effect. Returns what is in effect, read back from the crates; the limits are those
/// the limits' setter answered. `Node::start` calls this once, before it starts the engine.
///   * A number below its floor is raised by its setter, which writes one ERROR line that
///     names it.
///   * An entry of `trusted_peer_ids` that is no peer id is left out and named in one ERROR
///     line; the other entries stand.
///   * A switch that is not in effect as written is named in one WARN line.
/// Nothing here refuses a start.
fn apply_p2p_settings(settings: &P2pSettings) -> P2pInEffect {
    let limits = malachitebft_network::hk_set_p2p_limits(settings.limits);
    malachitebft_network::hk_set_gossip_gate(settings.gossip_gate);
    malachitebft_network::hk_set_identify_deadline_closes(settings.identify_deadline_closes);
    let not_listed = malachitebft_network::hk_set_listed_peer_ids(settings.listed_peer_ids.as_slice());
    for entry in settings.entries_left_out.iter().chain(not_listed.iter()) {
        error!(
            entry = %entry,
            "hk_p2p.trusted_peer_ids: this entry is no peer id and is left out; the other entries stand and the node starts. Write the id as the peer's own start line shows it (peer_id), or remove the entry"
        );
    }
    malachitebft_network::hk_set_relay_check(settings.relay_check);
    malachitebft_network::hk_set_relay_shape(relay_shape_passes);
    malachitebft_network::hk_set_large_frames_total(settings.large_frames_total);
    malachitebft_network::hk_set_stall_close(settings.stall_close);
    malachitebft_network::hk_set_sync_status_rules(settings.sync_status_rules);
    malachitebft_network::hk_set_sync_budget(settings.sync_budget);

    // Every setter has run: what is in effect is read back, which also settles each value.
    let in_effect = P2pInEffect { limits, ..p2p_in_effect() };
    for key in p2p_switches_not_in_effect(settings, &in_effect) {
        tracing::warn!(
            key,
            "this switch of [hk_p2p] is not in effect as config.toml writes it: it was read in this process before this start set it. The start line shows what is in effect"
        );
    }
    // The sync crate's line that counts the persistent peers after the start: only with the
    // status rules in effect (`P2pSettings::persistent_peers_for_sync`).
    if in_effect.sync_status_rules {
        if let Some(configured) = settings.persistent_peers_for_sync {
            malachitebft_sync::handle::hk_set_persistent_peers_configured(configured);
        }
    }
    in_effect
}

/// THE START LINE of the p2p settings: every number and switch in effect, by its key in
/// `[hk_p2p]`, and whether the shape check is installed. A switch that is off says in plain
/// words what this node then does. Two values act only while another switch is on, and the
/// line says so where that switch is off: the close at the long identify deadline does
/// nothing while the gossip gate is off, and the shape check does not run while the check
/// before relay is off. A pure function of the values in effect.
pub(crate) fn p2p_start_line(v: &P2pInEffect) -> String {
    fn switch(on: bool, off_means: &str) -> String {
        if on {
            "on".to_string()
        } else {
            format!("off ({off_means})")
        }
    }
    let shape = if !v.relay_shape_installed {
        "no shape check is installed: every gossip message passes it"
    } else if v.relay_check {
        "the shape check of this node is installed"
    } else {
        "the shape check of this node is installed and does not run while relay_check is off"
    };
    let identify_deadline_closes = if v.identify_deadline_closes && !v.gossip_gate {
        "on, without effect while gossip_gate is off".to_string()
    } else {
        switch(
            v.identify_deadline_closes,
            "a connection of a peer this node does not dial that has not identified in time is counted and stays open",
        )
    };
    format!(
        "hk_p2p in effect: public_peers = {}, inbound_connections = {}, inbound_per_address = {}, new_per_address = {}, cooldown = {} s, trusted_peer_ids = {} listed; \
         gossip_gate {}; identify_deadline_closes {}; relay_check {}; {shape}; large_frames_total = {}; stall_close {}; sync_status_rules {}; \
         sync_public_in_service = {}, sync_listed_in_service = {}, sync_public_bytes = {}, sync_listed_bytes = {}, sync_peer_bytes = {}",
        v.limits.public_peers,
        v.limits.inbound_connections,
        v.limits.inbound_per_address,
        v.limits.new_per_address,
        v.limits.cooldown_secs,
        v.listed_peer_ids.len(),
        switch(v.gossip_gate, "every peer is served from its first connection, and nothing is dropped or closed for the gate"),
        identify_deadline_closes,
        switch(v.relay_check, "a gossip message is relayed when it arrives; no shape check runs and no budget is kept"),
        v.large_frames_total,
        switch(v.stall_close, "a peer this node dials that takes no gossip message is counted and its connections stay"),
        switch(v.sync_status_rules, "sync follows the status of every peer"),
        v.sync_budget.public_in_service,
        v.sync_budget.listed_in_service,
        v.sync_budget.public_bytes,
        v.sync_budget.listed_bytes,
        v.sync_budget.peer_bytes,
    )
}

/// THE START LINE as the node writes it: `p2p_start_line`, and behind it one clause that
/// names each of the four switches the environment of the process set
/// (`config::p2p_switches_by_environment`) and that is in effect as the environment set it,
/// with the environment value. A switch that is not in effect that way is left out: the WARN
/// line of `apply_p2p_settings` names it. With no such switch the line is `p2p_start_line`
/// alone. A pure function of the values in effect and of the list.
pub(crate) fn p2p_start_line_with_environment(
    v: &P2pInEffect,
    by_environment: &[crate::config::P2pSwitchByEnvironment],
) -> String {
    let set: Vec<String> = by_environment
        .iter()
        .filter(|switch| {
            let in_effect = match switch.key {
                "gossip_gate" => v.gossip_gate,
                "relay_check" => v.relay_check,
                "stall_close" => v.stall_close,
                "sync_status_rules" => v.sync_status_rules,
                _ => return false,
            };
            in_effect == switch.on
        })
        .map(|switch| format!("{} by {}={}", switch.key, switch.name, if switch.on { 1 } else { 0 }))
        .collect();
    let line = p2p_start_line(v);
    if set.is_empty() {
        line
    } else {
        format!("{line}; set by the environment, which wins over config.toml: {}", set.join(", "))
    }
}

/// How often the listed peer ids are looked at, and how long after the start the first look
/// is (`spawn_listed_watch`).
const LISTED_LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The seconds after which the line that names the listed ids without an admitted connection
/// is written again while one is still without.
const LISTED_LINE_AGAIN_SECS: u64 = 600;

/// The most peer ids one such line names, in the list's sorted order; the line gives the
/// number of all of them.
const LISTED_NAMED_MAX: usize = 64;

/// The listed peer ids to name in a line now: those of `listed` that have no admitted
/// connection (`admitted` holds the ids of the peers that stand admitted), when a line is
/// due. A line is due from the first look on, `LISTED_LOOK_EVERY` after the start, and then
/// at most once per `LISTED_LINE_AGAIN_SECS` while an id is without. `secs` is the time since
/// the start and `told_at` the time of the last line, both in seconds. Empty: no line now. A
/// pure function: it reads no clock and no table.
pub(crate) fn listed_ids_to_name(listed: &[String], admitted: &[String], secs: u64, told_at: Option<u64>) -> Vec<String> {
    if secs < LISTED_LOOK_EVERY.as_secs() {
        return Vec::new();
    }
    if told_at.is_some_and(|told| secs.saturating_sub(told) < LISTED_LINE_AGAIN_SECS) {
        return Vec::new();
    }
    listed.iter().filter(|id| !admitted.contains(id)).cloned().collect()
}

/// Watches the listed peer ids for the life of the process: one look every
/// `LISTED_LOOK_EVERY`, the first one that long after the start, and one WARN line that names
/// the ids without an admitted connection when `listed_ids_to_name` says one is due. An entry
/// of the list that is out of date is seen here. The line is behind the network crate's
/// limiter as well. A node that lists no id starts no watch.
fn spawn_listed_watch(listed: Vec<String>) {
    if listed.is_empty() {
        return;
    }
    tokio::spawn(async move {
        static LINE: malachitebft_network::hk_log::LogLimit = malachitebft_network::hk_log::LogLimit::new();
        let start = std::time::Instant::now();
        let mut told_at: Option<u64> = None;
        loop {
            tokio::time::sleep(LISTED_LOOK_EVERY).await;
            let secs = start.elapsed().as_secs();
            let admitted: Vec<String> = malachitebft_network::hk_peers()
                .into_iter()
                .filter(|peer| peer.admitted)
                .map(|peer| peer.peer_id)
                .collect();
            let without = listed_ids_to_name(&listed, &admitted, secs, told_at);
            if without.is_empty() {
                continue;
            }
            if let Some(held_back) = LINE.admit() {
                told_at = Some(secs);
                let named = without.iter().take(LISTED_NAMED_MAX).cloned().collect::<Vec<_>>().join(", ");
                tracing::warn!(
                    without = without.len(),
                    listed = listed.len(),
                    held_back,
                    peer_ids = %named,
                    "peer ids listed in hk_p2p.trusted_peer_ids have no admitted connection to this node. A listed id that never connects changes nothing. Compare each id with the peer's own start line (peer_id), check that the peer's node runs and reaches this node, and take an entry that is out of date off the list"
                );
            }
        }
    });
}

#[derive(Clone)]
pub struct App {
    pub home_dir: PathBuf,
    pub start_height: Option<HkHeight>,
    /// Filled by `start` before it starts the engine; `get_signing_provider` hands the engine
    /// this same signer, and HkApp holds it for live key rotation. Shared across clones (Arc),
    /// so the clone the engine uses reads what `start` wrote.
    rotation_slot: Arc<Mutex<Option<HkPriv>>>,
    /// v0.19.14: this seat's sign record, opened by `start` before it starts the engine and
    /// handed to the engine's provider beside the signer (`get_signing_provider`); HkApp holds
    /// the same record and closes a height in it when the height is decided.
    record_slot: Arc<Mutex<Option<hk_consensus::SignRecord>>>,
    /// THE MARKS of this process (`hk_consensus::OwnMarks`): ONE set, made here. The engine's
    /// provider is built with a clone (`get_signing_provider`) and reads it; `start` hands
    /// another clone to HkApp, which writes it. Clones share the set.
    own_marks: hk_consensus::OwnMarks,
    /// THE STALL CLOCK of this process (`hk_consensus::StallClock`): ONE clock, made here,
    /// shared the same way. `start` sets its stall time once from the configured step
    /// timeouts (`stall_time_of`); HkApp feeds it.
    stall_clock: hk_consensus::StallClock,
}

/// THE STALL TIME of a node whose engine runs with the step timeouts `timeouts`, as its
/// config.toml names them: how long the node must have decided nothing before its seat signs
/// the votes of a standing chain from its reserve (`hk_consensus::stall_time`: the higher of
/// 12 s and twice the sum of the three step timeouts). The values are the SAME configured
/// ones the engine's own interval for a vote it holds without a signature is made of (the
/// engine's `rebroadcast_duration` for a seat that owes a vote: their sum), so the stall time
/// is two such intervals wherever those pass 12 s.
pub(crate) fn stall_time_of(timeouts: &malachitebft_app_channel::app::config::TimeoutConfig) -> std::time::Duration {
    hk_consensus::stall_time(timeouts.timeout_propose, timeouts.timeout_prevote, timeouts.timeout_precommit)
}

impl App {
    pub fn new(home_dir: PathBuf, start_height: Option<HkHeight>) -> Self {
        Self {
            home_dir,
            start_height,
            rotation_slot: Arc::new(Mutex::new(None)),
            record_slot: Arc::new(Mutex::new(None)),
            own_marks: hk_consensus::OwnMarks::new(),
            stall_clock: hk_consensus::StallClock::new(),
        }
    }

    fn config_path(&self) -> PathBuf {
        self.home_dir.join("config.toml")
    }

    fn genesis_path(&self) -> PathBuf {
        self.home_dir.join("genesis.json")
    }

    fn key_path(&self) -> PathBuf {
        self.home_dir.join("priv_validator_key.json")
    }
}

pub struct Handle {
    pub app: JoinHandle<()>,
    pub engine: EngineHandle,
    pub tx_event: TxEvent<HkContext>,
}

#[async_trait]
impl NodeHandle<HkContext> for Handle {
    fn subscribe(&self) -> RxEvent<HkContext> {
        self.tx_event.subscribe()
    }

    async fn kill(&self, _reason: Option<String>) -> eyre::Result<()> {
        self.engine.actor.kill_and_wait(None).await?;
        self.app.abort();
        self.engine.handle.abort();
        Ok(())
    }
}

#[async_trait]
impl Node for App {
    type Context = HkContext;
    type Config = Config;
    type Genesis = HkGenesis;
    /// The key file is the validator's 32-byte master seed. Both keys derive from it:
    /// consensus = LMS/HSS (HkPriv), network identity = libp2p Ed25519.
    type PrivateKeyFile = [u8; 32];
    type SigningProvider = HkSigningProvider;
    type NodeHandle = Handle;

    fn get_home_dir(&self) -> PathBuf {
        self.home_dir.to_owned()
    }

    fn load_config(&self) -> eyre::Result<Self::Config> {
        load_config(self.config_path())
    }

    fn get_address(&self, pk: &HkPub) -> HkAddress {
        HkAddress::from_public_key(pk)
    }

    fn get_public_key(&self, pk: &HkPriv) -> HkPub {
        pk.public()
    }

    /// Network/transport identity: libp2p Ed25519 (peer auth, NOT ledger
    /// security — the consensus votes are hash-based), derived from the master
    /// seed through a tagged SHAKE-256 (v0.19.10, I-1). Until then the transport
    /// secret WAS the 32-byte master seed, the same bytes that derive the HSS
    /// operational keys and the SLH-DSA root that certifies rotations: a leak of
    /// the transport key would have been a full seat takeover. Key separation
    /// costs one derivation; every seat's peer ID changes once at the upgrade
    /// (`persistent_peers` are plain multiaddrs, so dialing is unaffected).
    fn get_keypair(&self, pk: HkPriv) -> Keypair {
        let transport_seed = hk_crypto::hash::shake256_32("hk/v1/transport-identity", &[&pk.seed]);
        Keypair::ed25519_from_bytes(transport_seed).unwrap()
    }

    /// The key handle for the seed in the key file, WITHOUT a tree: it answers the public key
    /// of the seed's own tree and carries the seed, and it signs nothing. `start` makes its
    /// handle here and hands it to the engine's provider and to `HkApp`; a tree is attached
    /// to it only by the one attach, once the seat's epoch is known from the restored chain
    /// (`HkApp::adopt_epoch_signer`). The engine calls this too, for the public key, the
    /// address and the network identity: that handle holds no tree either.
    fn load_private_key(&self, file: Self::PrivateKeyFile) -> HkPriv {
        HkPriv::from_seed_unattached(file)
    }

    /// K2 (v0.16.0): `priv_validator_key.json` may be sealed (`hk-node key-seal HOME`);
    /// the passphrase comes from `HK_KEY_PASSPHRASE`, `HK_KEY_PASSPHRASE_FILE`, a systemd
    /// `LoadCredential=hk-key-passphrase:…`, or a prompt when started on a terminal.
    fn load_private_key_file(&self) -> eyre::Result<Self::PrivateKeyFile> {
        let raw = crate::keys::read_secret(&self.key_path(), crate::keys::Secret::ValidatorKey)?;
        serde_json::from_str(&raw).map_err(Into::into)
    }

    fn get_signing_provider(&self, _private_key: HkPriv) -> Self::SigningProvider {
        // The operational signer `start` built and stashed — a shared handle, so the engine's
        // provider and HkApp advance the SAME tree (single writer + live rotation), and the
        // signer owns the durable state file (reserve-then-sign). v0.19.14: the provider is
        // always the handle `start` stashed before it starts the engine, its only caller: one
        // tree, one signer, one writer of the state file.
        let sk = self
            .rotation_slot
            .lock()
            .unwrap()
            .clone()
            .expect("`start` stashes the operational signer before the engine asks for its provider");
        // v0.19.14: and on this seat's sign record, which `start` opened from the home: the
        // engine never signs a vote or a proposal the record does not allow.
        let record = self
            .record_slot
            .lock()
            .unwrap()
            .clone()
            .expect("`start` opens the sign record before the engine asks for its provider");
        // And with the two inputs of the reserve's rules: this process's ONE set of marks and
        // its ONE stall clock, which HkApp holds clones of and writes. The provider only
        // reads them. Without them a seat that signs from its reserve would sign repeats of
        // its newest round and nothing else.
        HkSigningProvider::with_reserve_inputs(sk, record, self.own_marks.clone(), self.stall_clock.clone())
    }

    fn load_genesis(&self) -> eyre::Result<Self::Genesis> {
        let raw = std::fs::read_to_string(self.genesis_path())?;
        serde_json::from_str(&raw).map_err(Into::into)
    }

    async fn start(&self) -> eyre::Result<Handle> {
        // The owner guard, before anything is written, the home lock included: a node runs
        // as the user that owns the home's key file (`ensure_home_owner`).
        ensure_home_owner(&self.home_dir)?;
        // v0.19.14: one process per home, before anything of the signer is read (`lock_home`).
        lock_home(&self.home_dir)?;
        let config = self.load_config()?;
        let span = tracing::error_span!("node", moniker = %config.moniker);
        let _enter = span.enter();
        // v0.19.13: the value-sync response budget in effect (`config::load_config` holds the
        // configured number to the request-response frame).
        tracing::info!(
            sync_response_bytes = config.value_sync.max_response_size.0,
            rpc_frame_bytes = config.consensus.p2p.rpc_max_size.0,
            "Value-sync response budget in effect"
        );

        // v0.19.14: the genesis is read here, before the key and the signer, so that a start
        // which is refused for its switches (below) has touched nothing of either.
        let genesis = self.load_genesis()?;
        // v0.19.14: which `HK_*` variables this process was started with, by name only (a
        // value can be a secret), so the node's log shows what was set.
        let mut overrides: Vec<String> = std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .filter(|k| k.starts_with("HK_"))
            .collect();
        overrides.sort();
        info!(?overrides, "HK_ environment variables set for this process (names only)");
        // v0.19.14: the throwaway-run switches are refused on a pinned network
        // (`devnet_switches_set`).
        let switches = devnet_switches_set(|k| std::env::var(k).ok());
        if !switches.is_empty() && genesis.vk_pins.is_some() {
            let meant = std::env::var("HK_ALLOW_DEVNET_SWITCHES").map(|v| v == "1").unwrap_or(false);
            if !meant {
                eyre::bail!(
                    "this network pins its proof system (genesis.vk_pins) and {} set: these \
                     switches are for throwaway runs and benches, not for a node of a real \
                     network. Remove {} from the environment (the unit file) and start again. \
                     HK_ALLOW_DEVNET_SWITCHES=1 overrides for a deliberate experiment.",
                    if switches.len() == 1 { format!("{} is", switches[0]) } else { format!("{} are", switches.join(", ")) },
                    if switches.len() == 1 { "it" } else { "them" },
                );
            }
            tracing::warn!(?switches, "throwaway-run switches are in effect on a pinned network (HK_ALLOW_DEVNET_SWITCHES=1)");
        }

        // The verifying keys are settled here: after the home lock, the genesis and the
        // switches check, and before the key is read. A start that is refused for its keys
        // has then read no key, attached no signer state file, opened no sign record and
        // started no engine. The sources are asked in a fixed order (`vk_sources`) and the
        // first set that passes the check against the genesis pins is used (`choose_vks`);
        // nothing is written here: keys found outside the home are saved to it further
        // down, once the sign record has opened (`save_vks`). Without a verifier the chain
        // keeps hk-state's RejectAll default: shielded txs are refused, never trusted.
        let allow_unverified = std::env::var("HK_ALLOW_UNVERIFIED").map(|v| v == "1").unwrap_or(false);
        #[cfg(feature = "sp1-verify")]
        let (pool_verifier, vks_to_save, no_verifier): (
            Option<crate::state::PoolVerifiers>,
            Option<VksToSave>,
            String,
        ) = {
            let named_file = std::env::var("HK_VKS_FILE").ok().filter(|p| !p.is_empty()).map(PathBuf::from);
            let prover_url = std::env::var("HK_PROVER_URL").ok().filter(|u| !u.is_empty());
            let pins = genesis.vk_pins.as_ref();
            let sources = vk_sources(&self.home_dir, named_file, prover_url, pins.is_some());
            let choice = choose_vks(&sources, pins, load_vks);
            let to_save = vks_save_for(&choice, pins.is_some());
            match choice.used {
                Some((source, keys)) => {
                    let verifiers = crate::verifier::build_verifiers(keys).await;
                    match &source {
                        VkSource::NamedFile(path) | VkSource::HomeFile(path) => {
                            info!(path = %path.display(), "SP1 pool verifier wired from the vks file (no prover needed to verify; in-node STARK verification live, incl. aggregates)");
                        }
                        VkSource::BuiltIn => {
                            info!("SP1 pool verifier wired from the set built into this binary (no prover needed to verify; in-node STARK verification live, incl. aggregates)");
                        }
                        VkSource::Prover(url) => {
                            info!(%url, "SP1 pool verifier wired (in-node STARK verification live, incl. aggregates)");
                        }
                    }
                    (Some(verifiers), to_save, String::new())
                }
                None => {
                    if sources.is_empty() {
                        info!("neither a vks file nor HK_PROVER_URL — shielded txs will be rejected (RejectAll default)");
                    } else if pins.is_none() || allow_unverified {
                        error!("no source gave verifying keys this node can use — shielded txs will be rejected");
                    }
                    let home_file = self.home_dir.join("vks.json");
                    let in_the_way = match what_stands_at(&home_file) {
                        Ok(StandsAt::Other(what)) => Some(what),
                        _ => None,
                    };
                    (None, None, vks_refusal(&self.home_dir, &choice.skipped, in_the_way, &set_aside_vks(&self.home_dir)))
                }
            }
        };
        #[cfg(not(feature = "sp1-verify"))]
        let (pool_verifier, no_verifier): (Option<crate::state::PoolVerifiers>, String) = (
            None,
            "this network pins its proof system (genesis.vk_pins) and this binary was built without \
             the STARK verifier (the sp1-verify feature), so it cannot check this network's proofs. \
             Run a release binary. HK_ALLOW_UNVERIFIED=1 overrides for experiments."
                .to_string(),
        );

        // On a network that pins its proof system (genesis.vk_pins) a node without the
        // verifier would refuse a valid proof and hold another state than the network's from
        // the first shielded block on. Such a node does not start, and the refusal carries
        // the step to take. Devnets built without pins are unaffected;
        // `HK_ALLOW_UNVERIFIED=1` overrides for deliberate experiments.
        if pool_verifier.is_none() && genesis.vk_pins.is_some() && !allow_unverified {
            eyre::bail!("{no_verifier}");
        }

        let private_key_file = self.load_private_key_file()?;
        let private_key = self.load_private_key(private_key_file);
        let public_key = self.get_public_key(&private_key);
        let address = self.get_address(&public_key);
        // Source names an earlier process left in the home are removed here: after the owner
        // guard and the home lock, and before any state file is made or attached in this run
        // (`remove_left_over_source_names`).
        remove_left_over_source_names(&self.home_dir);
        // The ONE operational signer handle is the one `load_private_key` built: WITHOUT a
        // tree. A shared clone is stashed for the engine's provider (via
        // get_signing_provider), so the provider and HkApp hold the SAME handle — single
        // writer. No state file of any tree is opened or made here: which tree is this seat's
        // is known only from the restored chain, and the one attach is made then
        // (`HkApp::adopt_epoch_signer`, below). Until then the handle signs nothing: the
        // engine exists before that call, and a request that reached the provider meanwhile
        // is refused by it. HkApp signs no consensus messages itself; it attaches the tree of
        // the seat's registered key when the seat's epoch is known or changes.
        let op_handle = private_key;
        *self.rotation_slot.lock().unwrap() = Some(op_handle.clone());
        // HK-R6: shared validator-set history. HkApp maintains it (genesis seed,
        // snapshot reseed, append per committed rotation); the engine reads it via
        // `HkContext::validator_set_at` so commit certificates are verified against
        // the set AS OF their height — sync/replay now crosses rotation boundaries.
        let set_history: hk_consensus::SetHistory = Default::default();
        let ctx = HkContext::with_history(set_history.clone());

        // Genesis-gate: our genesis digest IS our network identity. Hash the EXACT
        // genesis bytes (SHA-256 == the published `sha256sum genesis.json` fingerprint)
        // and hand it to the network layer BEFORE the engine spawns, so identify
        // advertises it and any peer on a different genesis (an "island" chain) is
        // refused at connect time. Also bound into chain_id + surfaced by hk_chainInfo.
        let genesis_digest: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let bytes = std::fs::read(self.genesis_path())?;
            let mut d = [0u8; 32];
            d.copy_from_slice(Sha256::digest(&bytes).as_slice());
            d
        };
        malachitebft_network::hk_set_genesis_digest(genesis_digest);
        // v0.19.14: this seat's sign record (`hk_consensus::sign_record`), from
        // `<HOME>/sign_record.bin`. It belongs to this seat on this network; a file that is
        // damaged, cannot be read or belongs elsewhere stops the start here, before the engine
        // exists. The engine's provider asks it before every vote and proposal signature. A
        // run that keeps nothing (`HK_NO_PERSIST`: no store, the chain starts at its first
        // height again) keeps its record in memory too.
        let record_path = self.home_dir.join("sign_record.bin");
        // `record_from_file`: whether this start read the record from its file; `None` for a
        // run that keeps nothing.
        let (sign_record, record_from_file) = if std::env::var("HK_NO_PERSIST").is_ok() {
            info!("HK_NO_PERSIST set: the sign record is kept in memory for this run");
            (hk_consensus::SignRecord::in_memory(), None)
        } else {
            let found = std::fs::symlink_metadata(&record_path).is_ok();
            let record = hk_consensus::SignRecord::open(
                record_path.clone(),
                hk_consensus::sign_record::seat_id(&genesis_digest, address.as_bytes()),
            )
            .map_err(|e| eyre::eyre!("{e}"))?;
            let (height, places) = record.stands_at();
            if found {
                info!(
                    file = %record_path.display(),
                    height,
                    places,
                    "sign record read: this seat signs nothing below this height, and each round and step of it for one message only"
                );
            } else {
                info!(
                    file = %record_path.display(),
                    "no sign record in this home yet: it is written with this seat's first signature"
                );
            }
            (record, Some(found))
        };
        *self.record_slot.lock().unwrap() = Some(sign_record.clone());
        // The engine's log is looked at here: after the sign record has opened, because what
        // is done about a log fault depends on whether the record was read from its file, and
        // before the engine exists, because the engine opens the log (and cuts what it cannot
        // use) when it starts. A log whose header cannot be read is moved aside or stops the
        // start here (`settle_engine_log`); every other finding is judged below, once the
        // height the node starts at is known (`close_height_for_log`). A run that keeps
        // nothing has no record file to judge by and is left to the engine alone.
        let log_at_start = match record_from_file {
            Some(from_file) => Some((settle_engine_log(&self.home_dir, from_file)?, from_file)),
            None => None,
        };
        // The same record the engine's provider asks: a height closed through this handle is
        // closed for the provider.
        let record_for_log = sign_record.clone();
        // N1 (v0.15.2): advertise our version to peers too (identify agent tag), and
        // remember our own libp2p id so `hk_getPeers` can name it.
        malachitebft_network::hk_set_node_version(crate::NODE_VERSION);
        let self_peer_id = self.get_keypair(op_handle.clone()).public().to_peer_id().to_string();
        info!(
            genesis_digest = %hex::encode(genesis_digest),
            peer_id = %self_peer_id,
            version = crate::NODE_VERSION,
            "genesis fingerprint pinned — network identity (island peers refused)"
        );

        // The p2p settings of `[hk_p2p]`: every one is handed to the network crate and to the
        // sync crate HERE, in one block (`apply_p2p_settings`), before the engine starts the
        // network further down and before anything reads one of them. A key that config.toml
        // does not write takes the default of the crate that holds the rule (`p2p_settings`),
        // so a file without the section starts with every default. The one line that follows
        // shows what is in effect, as the crates answer it.
        let persistent_peers = config.consensus.p2p.persistent_peers.len();
        let p2p = apply_p2p_settings(&p2p_settings(&config.hk_p2p, persistent_peers));
        // The line also names the switches the environment set: `load_config` applied them to
        // the section, and the same environment is read here by the same rule.
        let by_environment = crate::config::p2p_switches_by_environment(|name| std::env::var(name).ok());
        info!(persistent_peers, "{}", p2p_start_line_with_environment(&p2p, &by_environment));
        // A listed id that is this node's own names no peer: the entry does nothing.
        if p2p.listed_peer_ids.iter().any(|id| *id == self_peer_id) {
            tracing::warn!(
                peer_id = %self_peer_id,
                "hk_p2p.trusted_peer_ids names this node's own peer id: that entry does nothing. Name the ids of the peers that connect to this node"
            );
        }
        // Two nodes that each ask the other for more ranges at a time than half the streams
        // one connection takes can pass that bound together; the requests above it then wait
        // for their timeout.
        if !malachitebft_sync::Behaviour::hk_parallel_requests_fit(config.value_sync.parallel_requests as u64) {
            tracing::warn!(
                parallel_requests = config.value_sync.parallel_requests,
                streams_per_connection = malachitebft_sync::Behaviour::HK_MAX_CONCURRENT_STREAMS,
                "value_sync.parallel_requests is above half the sync streams one connection takes: two such nodes can ask each other for more at a time than the connection carries, and the requests above it wait for their timeout. Set value_sync.parallel_requests to half that number or less in config.toml"
            );
        }
        // From the first look on, the listed ids that have no admitted connection are named,
        // this node's own id apart (`spawn_listed_watch`).
        spawn_listed_watch(p2p.listed_peer_ids.iter().filter(|id| **id != self_peer_id).cloned().collect());

        let initial_validator_set = genesis.validator_set()?;

        info!(%address, validators = initial_validator_set.len(), "Starting HashKinetics node");

        // Verifying keys that matched the genesis pins and came from outside the home are
        // saved to `<HOME>/vks.json` here: after the sign record has opened, so a start that
        // was refused above has written nothing of them into the home, and before the
        // engine exists. The save never replaces what stands in the home (`save_vks`), and
        // a save that cannot be made is a WARN: the start goes on with the keys it holds. A
        // save that was made is an INFO line (`vks_save_is_made`).
        #[cfg(feature = "sp1-verify")]
        {
            if let Some(keys) = &vks_to_save {
                let now_unix_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let outcome = save_vks(&self.home_dir, keys, now_unix_secs);
                let text = vks_save_text(&self.home_dir, keys, &outcome);
                if vks_save_is_made(&outcome) {
                    info!("{text}");
                } else {
                    tracing::warn!("{text}");
                }
            }
        }

        let (mut channels, engine_handle) = malachitebft_app_channel::start_engine(
            ctx.clone(),
            self.clone(),
            config.clone(),
            HkCodec, // WAL codec
            HkCodec, // network codec
            self.start_height,
            initial_validator_set,
        )
        .await?;

        let tx_event = channels.events.clone();

        // `op_handle` (built above, shared with the engine's provider) lets HkApp rotate the
        // live operational key when a RotationCert commits.
        let mut state = HkApp::new(
            address,
            &genesis,
            private_key_file,
            op_handle,
            // v0.19.14: the same sign record the engine's provider asks; `commit` closes a
            // decided height in it.
            sign_record,
            self.home_dir.clone(),
            set_history,
            pool_verifier,
        )?;
        // Genesis-gate: bind identity to genesis — sets the digest + derives chain_id
        // from it, so hk_chainInfo distinguishes the canonical chain from any island.
        state.set_genesis_digest(genesis_digest);
        // How long a retry of a block write watches the sign record, after it lifted its
        // silence itself, before it ends the process (state.rs `retry_until_written`). The
        // engine asks again for a vote it holds without a signature once per interval, and
        // that interval is the sum of the three step timeouts as this config.toml names them:
        // the wait is three of them (state.rs `wait_for_asks`). It is set here, before the
        // application answers the engine's first question, so before any block is committed.
        let step_timeouts = &config.consensus.timeouts;
        state.set_wait_for_asks(crate::state::wait_for_asks(
            step_timeouts.timeout_propose,
            step_timeouts.timeout_prevote,
            step_timeouts.timeout_precommit,
        ));
        // The two inputs of the reserve's rules: HkApp takes clones of this process's ONE set
        // of marks and ONE stall clock (the engine's provider was built with the others,
        // `get_signing_provider`), and the stall time is set here, once, from the same
        // configured step timeouts (`stall_time_of`). The clock itself is not started here:
        // the application starts it at the first round the engine tells it of, after the
        // chain is restored.
        state.set_reserve_inputs(self.own_marks.clone(), self.stall_clock.clone());
        self.stall_clock.set_stall_time(stall_time_of(step_timeouts));

        // P3.0/WS-B: durable node. Restore Σ + history + mempool from the home dir,
        // then attach the store so every commit persists. The engine's start height
        // comes from the rehydrated decided log via `start_height()` — a restarted
        // node RESUMES (replay-or-sync), it never silently restarts from genesis.
        // HK_NO_PERSIST=1 keeps the old in-memory behavior (throwaway runs).
        if std::env::var("HK_NO_PERSIST").is_err() {
            let store = Arc::new(crate::store::NodeStore::open(&self.home_dir)?);
            // The free-space floor of the block disk (state.rs `BlockDiskGauge`): what the
            // operator named, read here once, judged against the size of the block disk's
            // file system, and set BEFORE the stored blocks are replayed, so that the
            // packing pass of the start already keeps the floor free. While the disk reads
            // low the node builds its blocks without transactions and votes only for such
            // blocks; `0` switches the floor off, and a value that is not used is said in
            // one ERROR line and the default stands.
            let named_floor = std::env::var(crate::state::BLOCK_DISK_FLOOR_ENV).ok();
            state.start_block_disk_floor(
                &store,
                named_floor.as_deref(),
                crate::state::fs_size_bytes(store.blocks_dir()),
            );
            // What this start knows of its guards (state.rs `StartGuard`): whether the sign
            // record was read from its file, and the height the engine's log named when
            // this start looked at it (above, before the engine opened it). The restore
            // asks them where the node would start below the height its home ran at: an
            // older state image, or a block above the image that it does not hold. A seat
            // then starts under its record, or with the heights closed in the record
            // before this call returns, or not at all.
            let guard = match &log_at_start {
                Some((log, from_file)) => crate::state::StartGuard {
                    record_from_file: *from_file,
                    engine_log_height: engine_log_height(log),
                },
                None => crate::state::StartGuard { record_from_file: false, engine_log_height: None },
            };
            state.restore_from_store_guarded(&store, &guard)?;
            state.attach_store(store);
            // Blocks a run before this one kept on the home disk because the block directory
            // did not take them (state.rs `start_held_blocks`): the lowest is moved now, and
            // a seat whose block directory still takes no write signs nothing until a block
            // is written. This stands before the application answers the engine's first
            // question, so before anything is signed.
            state.start_held_blocks();
            // The image writer's thread (state.rs `Persister`): from here on the state
            // image, the reset of the pool log and the search index are written off the
            // commit. Started after the restore and the held blocks, so nothing of the
            // start is written beside it.
            state.start_persist_writer();
        } else {
            info!("HK_NO_PERSIST set — running in-memory (no block log, no snapshots)");
        }
        // What the engine's log held when this start looked at it (above), judged against
        // the height the node starts at, which the restored chain has just settled. This
        // stands before the application answers the engine's first question (the task that
        // does is spawned at the end of this function), and the engine asks for no signature
        // before that answer: a height closed here is closed before anything is signed. A
        // close that cannot be written, and a log whose height stands far above the height
        // that starts, end the start here (`close_height_for_log`).
        if let Some((log, from_file)) = &log_at_start {
            close_height_for_log(&record_for_log, log, state.start_height().as_u64(), *from_file)?;
            // A node that starts below the height its engine log names: the engine starts
            // the log again at the lower height when the application answers its first
            // question, so the log is copied beside itself first
            // (`keep_engine_log_before_a_lower_start`).
            keep_engine_log_before_a_lower_start(
                &self.home_dir,
                log,
                state.start_height().as_u64(),
                record_for_log.stands_at().0,
                *from_file,
            );
        }
        // R2/WS-F: the start's ONE attach. The restored chain says which epoch this seat's
        // key is on and which key the set registers for it; the tree of that epoch becomes
        // the handle's live tree here, only when its key is the registered one, BEFORE the
        // application answers the engine's first question (the engine holds a clone of the
        // same handle; per-epoch state files resume their counters). A node that holds no
        // seat attaches nothing.
        state.adopt_epoch_signer();

        // 0.7: spawn the RPC server sharing the chain/mempool/receipts handles.
        if config.hk_rpc.enabled {
            // The RPC server and the gossip worker run on threads of their own
            // (`rpc_threads_at_start`): a request, however long it takes, occupies no thread
            // of the runtime the engine and the application run on. Both are spawned through
            // this handle below.
            let rpc_threads = rpc_threads_at_start(&config.hk_rpc);
            let mut handles = state.handles();
            handles.self_peer_id = self_peer_id.clone();
            // HR-1 (v0.19.11): the P2.3 aggregation door — closed unless config.toml opens it
            // (`hk_rpc.accept_bundles`; rpc.rs `bundle_door`).
            handles.accept_bundles = config.hk_rpc.accept_bundles;
            // A node that holds a seat keeps the door closed although it was opened, by
            // config.toml or by HK_RPC_ACCEPT_BUNDLES=1, unless the second switch stands
            // beside the opening (rpc.rs `BUNDLES_ON_A_SEAT_ENV`). The start goes on and says
            // so once, here, with the sentence the door answers. The handles hold the set of
            // the restored chain and this node's root; the door looks at the set again at
            // every call, so a node that takes a seat later closes its door without this line.
            if crate::rpc::bundle_door(&handles, crate::rpc::BundleSwitches::of_this_process())
                == crate::rpc::BundleDoor::ClosedOnASeat
            {
                error!("{}", crate::rpc::BUNDLES_CLOSED_ON_A_SEAT);
            }
            // C2.3: single-hop tx gossip — locally admitted txs push to peer RPCs. The worker
            // runs on the RPC's threads.
            if !config.hk_rpc.gossip_peers.is_empty() {
                handles.gossip =
                    Some(crate::gossip::spawn(&rpc_threads, config.hk_rpc.gossip_peers.clone()));
            }
            // The operator gate: whose calls of the operator methods this node's RPC serves,
            // by the socket peer's address (rpc.rs `operator_call_verdict`). The list is built
            // here, once, from config.toml as it was loaded (`hk_rpc.operator_allow`, or by
            // default this machine and the gossip peers), and handed to the server. This line
            // says how many entries the list has and which kind it is, and no address: it
            // can be shown to anyone. The addresses are a DEBUG line of the builder.
            let operators = crate::rpc::operator_gate_at_start(&config.hk_rpc).await;
            {
                let list = operators.list();
                info!(
                    entries = list.entries(),
                    list = list.kind().as_str(),
                    "operator methods (hk_submitRotation, hk_submitSetChange, hk_gossipTxs, hk_submitBundle) are served to the addresses of this node's operator list and to no other caller (default: this machine and the gossip peers; configured: this machine and hk_rpc.operator_allow)"
                );
            }
            match config.hk_rpc.listen_addr.parse() {
                Ok(addr) => {
                    rpc_threads.spawn(async move {
                        if let Err(e) = crate::rpc::serve(addr, handles, operators).await {
                            error!(%e, "RPC server exited");
                        }
                    });
                }
                Err(e) => error!(%e, addr = %config.hk_rpc.listen_addr, "bad hk_rpc.listen_addr — RPC disabled"),
            }
        }

        // R1.b: tick-based rotation-threshold check — the commit-path R1 check
        // is blind when this node isn't committing (parked / wedged / minority),
        // which is exactly when a validator historically burned its tree to zero.
        // The tick and the pushes of its certificates are started here, from the node's main
        // runtime, and stay on it: the tick renews this seat's own signing key, so it runs
        // whatever the RPC's threads are busy with. Nothing of it is handed to the RPC's
        // runtime; a push opens its own socket from the tick's task.
        state.spawn_rotation_tick(config.hk_rpc.gossip_peers.clone());

        let span = tracing::error_span!("node", moniker = %config.moniker);
        let app_handle = tokio::spawn(
            async move {
                if let Err(e) = crate::app::run(&mut state, &mut channels).await {
                    error!(%e, "Application error");
                }
            }
            .instrument(span),
        );

        Ok(Handle { app: app_handle, engine: engine_handle, tx_event })
    }

    async fn run(self) -> eyre::Result<()> {
        let handles = self.start().await?;
        handles.app.await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v0.19.14: the first lock of a home is taken and held; a second one on the same home is
    /// refused while it is held; another home is free.
    /// Caught mutant: drop the `try_lock` (answer `Ok` after the open) and the `expect_err` fails.
    #[test]
    fn a_home_is_locked_once_and_another_home_is_free() {
        let base = std::env::temp_dir().join(format!("hk_home_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        lock_home(&a).expect("the first lock of a home is taken");
        assert!(a.join("signer.lock").exists(), "the lock is a file in the home");
        let refused = lock_home(&a).expect_err("a second lock of the same home is refused");
        assert!(refused.to_string().contains("another hk-node process"), "{refused}");
        lock_home(&b).expect("another home is free");

        // A home that does not exist cannot be opened: an error, not a start without a lock.
        assert!(lock_home(&base.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A command holds the home lock from its call until its answer is dropped. While it
    /// holds it, a second command and a node's start on that home are refused, and the
    /// refusal carries what the command names to do instead; once it is dropped the home is
    /// free again. Where no lock file stands, a command that only takes a standing lock
    /// takes none and makes no file, and a command that makes the file leaves it there.
    /// Caught mutant: answer a held lock with `Ok` and both refusals fail; keep the lock
    /// after the answer is dropped and the last lock fails; make the lock file where the
    /// command asked for none and the first assertion fails.
    #[test]
    fn a_command_holds_the_home_lock_until_it_ends_and_is_refused_while_a_node_holds_it() {
        let base = std::env::temp_dir().join(format!("hk_home_lock_command_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        // No lock file: nothing is taken and nothing is made.
        let none = lock_home_for_command(&a, LockFile::OnlyWhereItStands, "").expect("a home without a lock file is free");
        assert!(!a.join("signer.lock").exists(), "no lock file is made where the command asked for none");
        drop(none);
        // A home that is not there: the same for a command that makes no file, and an error
        // for one that makes it.
        lock_home_for_command(&base.join("missing"), LockFile::OnlyWhereItStands, "").expect("nothing to lock");
        assert!(lock_home_for_command(&base.join("missing"), LockFile::Make, "").is_err());
        assert!(!base.join("missing").exists());

        // The lock file is made and the lock is held.
        let held = lock_home_for_command(&a, LockFile::Make, "Create the request file instead").expect("the lock is taken");
        assert!(a.join("signer.lock").exists(), "the lock is a file in the home");
        for lock_file in [LockFile::Make, LockFile::OnlyWhereItStands] {
            let refused = lock_home_for_command(&a, lock_file, "Create the request file instead")
                .expect_err("a second command on the same home is refused")
                .to_string();
            assert!(refused.contains("another hk-node process holds the lock of this home"), "{refused}");
            assert!(refused.contains("nothing was written"), "{refused}");
            assert!(refused.ends_with("Create the request file instead"), "{refused}");
        }
        let refused = lock_home(&a).expect_err("a node's start is refused while a command holds the lock");
        assert!(refused.to_string().contains("another hk-node process"), "{refused}");

        // Dropped: the home is free again, for a command and then for a node.
        drop(held);
        let again = lock_home_for_command(&a, LockFile::OnlyWhereItStands, "").expect("the home is free again");
        drop(again);
        lock_home(&a).expect("a node's start takes the lock after the command ended");
        // And a command is refused while a node holds it, in both forms.
        for lock_file in [LockFile::Make, LockFile::OnlyWhereItStands] {
            let refused = lock_home_for_command(&a, lock_file, "Stop the node first")
                .expect_err("a command is refused while a node runs on the home")
                .to_string();
            assert!(refused.contains("a node runs on it"), "{refused}");
            assert!(refused.ends_with("Stop the node first"), "{refused}");
        }
        // Another home is free meanwhile.
        drop(lock_home_for_command(&b, LockFile::Make, "").expect("another home is free"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// v0.19.14: a home lock this node's user may not open is named with what keeps a user
    /// out (the file, or the home, belongs to another user, or the file's mode) and with what
    /// to do; any other failure of the open keeps the plain message.
    /// Caught mutant: give the plain message for every failure and the second assertion fails.
    #[test]
    fn a_home_lock_of_another_user_is_named_with_what_to_do() {
        let path = std::path::Path::new("home/signer.lock");
        let denied = lock_open_error(path, &std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(denied.starts_with("cannot open the home lock home/signer.lock: "), "{denied}");
        assert!(denied.contains("belongs to another user"), "{denied}");
        assert!(denied.contains("or its mode keeps this user out"), "{denied}");
        assert!(denied.contains("Run the node as the user that owns the home"), "{denied}");
        assert!(denied.contains("Never delete the lock file while a node runs on the home"), "{denied}");
        let missing = lock_open_error(path, &std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(missing.starts_with("cannot open the home lock home/signer.lock: "), "{missing}");
        assert!(!missing.contains("another user"), "{missing}");

        // Through `lock_home`, on a lock file whose mode lets nobody open it. (A user that
        // may open any file is not refused, and takes the lock.)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let home = std::env::temp_dir().join(format!("hk_home_lock_owner_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&home);
            std::fs::create_dir_all(&home).unwrap();
            let lock = home.join("signer.lock");
            std::fs::write(&lock, b"").unwrap();
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
            if let Err(refused) = lock_home(&home) {
                assert!(refused.to_string().contains("belongs to another user"), "{refused}");
                assert!(lock.exists(), "the lock file is left as it is");
            }
            let _ = std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    /// v0.19.14: `HK_NO_PERSIST` and `HK_DEVNET_FAIL_COMMIT_AT` are named when they are set at
    /// all, `HK_WAL_FSYNC` and `HK_DECIDED_WINDOW` only at the value `0`, `HK_ROTATE_EVERY`
    /// only at a number above 0, and `HK_MIN_BLOCK_INTERVAL_MS` at no value.
    /// Caught mutant: read `HK_WAL_FSYNC` or `HK_DECIDED_WINDOW` as "set" and the two
    /// assertions on their other values fail; leave `HK_ROTATE_EVERY` out and its first
    /// assertion fails.
    #[test]
    fn the_throwaway_switches_are_named_as_the_node_reads_them() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert!(devnet_switches_set(env(&[])).is_empty());
        assert_eq!(devnet_switches_set(env(&[("HK_NO_PERSIST", "")])), vec!["HK_NO_PERSIST"]);
        assert_eq!(
            devnet_switches_set(env(&[("HK_NO_PERSIST", "1"), ("HK_WAL_FSYNC", "0"), ("HK_DECIDED_WINDOW", "0")])),
            vec!["HK_NO_PERSIST", "HK_WAL_FSYNC=0", "HK_DECIDED_WINDOW=0"]
        );
        // The gate's failing commit is named whatever its value.
        assert_eq!(devnet_switches_set(env(&[("HK_DEVNET_FAIL_COMMIT_AT", "12")])), vec!["HK_DEVNET_FAIL_COMMIT_AT"]);
        assert_eq!(devnet_switches_set(env(&[("HK_DEVNET_FAIL_COMMIT_AT", "")])), vec!["HK_DEVNET_FAIL_COMMIT_AT"]);
        // Values the node does not act on: the mempool log stays synced, the window bounded.
        assert!(devnet_switches_set(env(&[("HK_WAL_FSYNC", "1"), ("HK_DECIDED_WINDOW", "512")])).is_empty());
        assert!(devnet_switches_set(env(&[("HK_WAL_FSYNC", ""), ("HK_DECIDED_WINDOW", "none")])).is_empty());
        // The rotation demo's trigger is named at a number above 0, where the node acts on it,
        // and stands last in the list.
        assert_eq!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "30")])), vec!["HK_ROTATE_EVERY"]);
        assert_eq!(
            devnet_switches_set(env(&[("HK_ROTATE_EVERY", "1"), ("HK_NO_PERSIST", "1")])),
            vec!["HK_NO_PERSIST", "HK_ROTATE_EVERY"]
        );
        assert!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "0")])).is_empty());
        assert!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "often")])).is_empty());
        // The block-time floor is not on the list, at the bench value either.
        assert!(devnet_switches_set(env(&[("HK_MIN_BLOCK_INTERVAL_MS", "0")])).is_empty());
        // The switches of [hk_p2p] that the environment can set are settings of a node of a
        // real network: none is on the list, at either of its values.
        for value in ["0", "1"] {
            for name in ["HK_P2P_GOSSIP_GATE", "HK_P2P_RELAY_CHECK", "HK_P2P_STALL_CLOSE", "HK_P2P_SYNC_STATUS_RULES"] {
                let set = devnet_switches_set(|k: &str| (k == name).then(|| value.to_string()));
                assert!(set.is_empty(), "{name}={value} is no throwaway-run switch: {set:?}");
            }
        }
    }

    /// v0.19.14: the provider the engine is given asks the very record `start` opened: what
    /// one handle admits, the provider's record holds, and a height closed through the
    /// node's handle is closed for the provider.
    /// Caught mutant: build the provider with `HkSigningProvider::new` and the second
    /// assertion fails.
    #[test]
    fn the_engines_provider_asks_the_record_start_opened() {
        use hk_consensus::sign_record::{Allowed, Refusal, Step};
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let app = App::new(std::env::temp_dir(), None);
                let record = hk_consensus::SignRecord::in_memory();
                *app.rotation_slot.lock().unwrap() = Some(HkPriv::from_seed([0x61u8; 32]));
                *app.record_slot.lock().unwrap() = Some(record.clone());
                // A clone of the app, as the engine holds one.
                let provider = app.clone().get_signing_provider(HkPriv::from_seed([0x62u8; 32]));
                assert_eq!(record.admit(5, 0, Step::Prevote, false, [1u8; 32]), Ok(Allowed::New));
                assert_eq!(provider.record().stands_at(), (5, 1));
                record.close_height(5);
                assert_eq!(
                    provider.record().admit(5, 0, Step::Prevote, false, [1u8; 32]),
                    Err(Refusal::BelowHeight { record_height: 6 })
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// The writer gives the kit file byte for byte: the three keys in the order agg, mint,
    /// spend, lower-case hex, two-space pretty JSON, one final newline. A file written
    /// through it holds those bytes, and no temp file stays beside it.
    /// Caught mutant: write the keys in another order, or the hex in upper case, and the
    /// first assertion fails.
    #[test]
    fn the_vks_writer_gives_the_kit_file_byte_for_byte() {
        let kit: &[u8] = include_bytes!("../../../../networks/testnet-1/vks.json");
        let set: serde_json::Value = serde_json::from_slice(kit).expect("the kit vks file is JSON");
        // The hex is read in upper case here: the case of the file is the writer's own.
        let key = |name: &str| {
            hex::decode(set[name].as_str().expect("a key is a string").to_uppercase()).expect("a key is hex")
        };
        let (spend, mint, agg) = (key("spend_vk"), key("mint_vk"), key("agg_vk"));
        assert_eq!(vks_file_bytes(&spend, &mint, &agg).as_slice(), kit);

        let home = std::env::temp_dir().join(format!("hk_vks_writer_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let path = home.join("vks.json");
        assert_eq!(write_vks_file(&path, &spend, &mint, &agg).unwrap(), kit.len());
        assert_eq!(std::fs::read(&path).unwrap().as_slice(), kit);
        let names: Vec<_> = std::fs::read_dir(&home).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("vks.json")]);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The RPC's runtime is built with the async workers config.toml names, held to their
    /// range, whatever number the file holds: 2 without the key, 2 for a number below the
    /// range, 8 for one above it. Every thread of it, an async worker or a blocking thread,
    /// carries the RPC's name, and both kinds run what they are given. (That the threads have
    /// the stack signatures need is shown in rpc.rs `rpc_threads_tests`: a root key is made
    /// there and a certificate signed and verified, on this runtime's blocking threads.)
    /// Caught mutant: hand the runtime the number as written (no runtime is built with 0
    /// workers), leave the clamp's upper end out, or build the runtime without its thread name.
    #[test]
    fn the_rpc_runtime_has_the_configured_workers_within_their_range_and_named_threads() {
        use crate::config::HkRpcConfig;
        let name = || std::thread::current().name().map(str::to_string);
        for (written, workers) in [(None, 2usize), (Some(0usize), 2), (Some(1), 2), (Some(2), 2), (Some(5), 5), (Some(9), 8)] {
            let cfg = HkRpcConfig { worker_threads: written, ..HkRpcConfig::default() };
            let rt = build_rpc_runtime(&cfg).expect("the RPC's runtime builds");
            assert_eq!(rt.metrics().num_workers(), workers, "hk_rpc.worker_threads = {written:?}");
            let (on_a_worker, on_a_blocking_thread) = rt.block_on(async {
                let on_a_worker = tokio::spawn(async move { name() }).await.expect("a task runs on a worker");
                let on_a_blocking_thread =
                    tokio::task::spawn_blocking(name).await.expect("a task runs on a blocking thread");
                (on_a_worker, on_a_blocking_thread)
            });
            assert_eq!(on_a_worker.as_deref(), Some(RPC_THREAD_NAME), "hk_rpc.worker_threads = {written:?}");
            assert_eq!(on_a_blocking_thread.as_deref(), Some(RPC_THREAD_NAME), "hk_rpc.worker_threads = {written:?}");
        }
        assert_eq!(RPC_THREAD_NAME, "hk-rpc");
    }
}

/// The engine's log at a start: what the engine's reader returns of a log, what its
/// read-only check answers, and what `start` does about a fault, with and without a sign
/// record read from its file. No engine runs here: a log is a file written through the
/// engine's own log crate into a home under the OS temp dir, and the record is the seat's.
#[cfg(test)]
mod engine_log_tests {
    use super::*;
    use hk_consensus::sign_record::{Allowed, Refusal, Step};
    use hk_consensus::SignRecord;
    use malachitebft_app_channel::app::engine::wal as engine_wal;
    use malachitebft_app_channel::app::engine::wal::LogCheck;
    use malachitebft_app_channel::app::wal::Log as EngineLog;
    use std::io;

    /// An entry every reader of the log decodes: a propose timeout of round 0 (the tag, the
    /// step, the round).
    const TIMEOUT: &[u8] = &[0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    /// An entry with a tag no reader knows: the log stores it whole and it cannot be decoded.
    const UNKNOWN_TAG: &[u8] = &[0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    /// The bytes of the file's header: the version and the sequence.
    const HEADER: usize = 12;
    /// The bytes before an entry's data: the flag, the length field, the checksum.
    const ENTRY_HEAD: usize = 13;
    const SEAT: [u8; 32] = [7u8; 32];

    /// Where entry `i` begins in a log whose entries are all `TIMEOUT`.
    fn entry_at(i: usize) -> usize {
        HEADER + i * (ENTRY_HEAD + TIMEOUT.len())
    }

    fn d(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_engine_log_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("wal")).unwrap();
        dir
    }

    /// A log of height `sequence` with `entries`, written into `home` through the engine's
    /// log crate and closed.
    fn write_log(home: &std::path::Path, sequence: u64, entries: &[&[u8]]) -> PathBuf {
        let path = engine_log_path(home);
        let _ = std::fs::remove_file(&path);
        let mut log = EngineLog::open(&path).expect("a new log opens");
        log.restart(sequence).expect("the sequence is written");
        for entry in entries {
            log.append(*entry).expect("an entry is written");
        }
        log.flush().expect("the log is flushed");
        path
    }

    /// Writes `with` over the file's bytes from `at` on.
    fn patch(path: &std::path::Path, at: usize, with: &[u8]) {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[at..at + with.len()].copy_from_slice(with);
        std::fs::write(path, bytes).unwrap();
    }

    /// Changes one bit of the file's byte `at`.
    fn flip(path: &std::path::Path, at: usize) {
        let byte = std::fs::read(path).unwrap()[at];
        patch(path, at, &[byte ^ 0x01]);
    }

    fn check(home: &std::path::Path) -> LogCheck {
        engine_wal::check_log::<HkContext, HkCodec>(&engine_log_path(home), &HkCodec)
            .expect("the path of the log can be read")
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A record as `start` opens it in a home that holds no record file, and what `start`
    /// does about the log in that home for a node that starts at `start_height`: the height
    /// it closed, with the record. A height that is closed is in the record's file when the
    /// close returns; a start that closes nothing writes no file.
    fn start_without_a_record_file(home: &std::path::Path, start_height: u64) -> (Option<u64>, SignRecord) {
        let record_path = home.join("sign_record.bin");
        let record = SignRecord::open(record_path.clone(), SEAT).expect("no file: an empty record");
        let log = settle_engine_log(home, false).expect("the start goes on");
        let closed = close_height_for_log(&record, &log, start_height, false).expect("the close is written");
        assert_eq!(
            record_path.exists(),
            closed.is_some(),
            "the record's file is written with a height that is closed, and only then"
        );
        (closed, record)
    }

    /// A second start in a home whose first start closed `closed` for a log fault, for a
    /// node that starts at `start_height` again: the record is read from the file the close
    /// wrote, stands one above the closed height, and signs nothing up to it. With a record
    /// read from its file the start closes nothing more.
    fn a_second_start_reads_the_closed_height(home: &std::path::Path, start_height: u64, closed: u64, what: &str) {
        let record_path = home.join("sign_record.bin");
        assert!(record_path.exists(), "{what}: the close is in the record's file");
        let record = SignRecord::open(record_path, SEAT).expect("the record is read from its file");
        assert_eq!(record.stands_at(), (closed + 1, 0), "{what}");
        let log = settle_engine_log(home, true).expect("the second start goes on");
        assert_eq!(close_height_for_log(&record, &log, start_height, true).expect("the start goes on"), None, "{what}");
        for height in [start_height, closed] {
            assert_eq!(
                record.admit(height, 0, Step::Prevote, false, d(1)),
                Err(Refusal::BelowHeight { record_height: closed + 1 }),
                "{what}"
            );
        }
    }

    /// The reader returns the entries before the first one that cannot be read or decoded,
    /// with the counts and the reason, and nothing after it: the entry behind it is neither
    /// asked from the log nor decoded. A read error, a decode error and a decoder that
    /// panics all end the read at the same place. The same holds through a log file.
    /// Caught mutant: leave the entry out and read on (a filter in the place of the stop)
    /// and the first assertion of each case fails; answer an error in the place of the
    /// entries read so far and it fails too.
    #[test]
    fn the_log_is_read_up_to_the_first_entry_that_cannot_be_read() {
        use std::cell::Cell;

        // The third entry cannot be read from the log.
        let (asked, decoded) = (Cell::new(0usize), Cell::new(0usize));
        let raw: Vec<io::Result<Vec<u8>>> = vec![
            Ok(vec![1]),
            Ok(vec![2]),
            Err(io::Error::new(io::ErrorKind::InvalidData, "CRC mismatch")),
            Ok(vec![4]),
        ];
        let read = engine_wal::readable_prefix(4, raw.into_iter().inspect(|_| asked.set(asked.get() + 1)), |bytes| {
            decoded.set(decoded.get() + 1);
            Ok(bytes[0])
        });
        assert_eq!(read.entries, vec![1u8, 2]);
        assert_eq!((read.read(), read.total, read.is_whole()), (2, 4, false));
        let why = read.stopped.clone().expect("the read says why it ended");
        assert!(why.contains("entry 3 cannot be read") && why.contains("CRC mismatch"), "{why}");
        assert_eq!((asked.get(), decoded.get()), (3, 2), "nothing behind the third entry is asked for or decoded");

        // The third entry is read and cannot be decoded.
        let (asked, decoded) = (Cell::new(0usize), Cell::new(0usize));
        let raw: Vec<io::Result<Vec<u8>>> = (1u8..=4).map(|n| Ok(vec![n])).collect();
        let read = engine_wal::readable_prefix(4, raw.into_iter().inspect(|_| asked.set(asked.get() + 1)), |bytes| {
            decoded.set(decoded.get() + 1);
            if bytes[0] == 3 {
                Err(io::Error::new(io::ErrorKind::InvalidData, "invalid tag"))
            } else {
                Ok(bytes[0])
            }
        });
        assert_eq!(read.entries, vec![1u8, 2]);
        assert_eq!((read.read(), read.total, read.is_whole()), (2, 4, false));
        let why = read.stopped.clone().expect("the read says why it ended");
        assert!(why.contains("entry 3 cannot be decoded") && why.contains("invalid tag"), "{why}");
        assert_eq!((asked.get(), decoded.get()), (3, 3));

        // The decoder panics on the third entry: the read returns, with the same two entries.
        let raw: Vec<io::Result<Vec<u8>>> = (1u8..=4).map(|n| Ok(vec![n])).collect();
        let read = engine_wal::readable_prefix(4, raw, |bytes| {
            if bytes[0] == 3 {
                panic!("a decoder that gives up on an entry");
            }
            Ok(bytes[0])
        });
        assert_eq!(read.entries, vec![1u8, 2]);
        assert_eq!((read.read(), read.total), (2, 4));
        let why = read.stopped.clone().expect("the read says why it ended");
        assert!(why.contains("entry 3 cannot be decoded"), "{why}");

        // A log that gives fewer entries than it counts is not taken for a whole one.
        let raw: Vec<io::Result<Vec<u8>>> = (1u8..=2).map(|n| Ok(vec![n])).collect();
        let read = engine_wal::readable_prefix(4, raw, |bytes| Ok(bytes[0]));
        assert_eq!((read.entries.clone(), read.total, read.is_whole()), (vec![1u8, 2], 4, false));

        // Through a log file: a changed data byte fails the third entry's checksum.
        let home = home("upto");
        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        flip(&path, entry_at(2) + ENTRY_HEAD);
        let as_it_stands = std::fs::read(&path).unwrap();
        let LogCheck::Holds { sequence, entries, readable, stopped, cut_bytes } = check(&home) else {
            panic!("the log has a header that reads");
        };
        assert_eq!((sequence, entries, readable, cut_bytes), (7, 4, 2, 0));
        let why = stopped.expect("the check says why the read ended");
        assert!(why.contains("entry 3 cannot be read"), "{why}");
        assert_eq!(std::fs::read(&path).unwrap(), as_it_stands, "the check changes nothing in the file");

        // And an entry that is stored whole and cannot be decoded.
        write_log(&home, 7, &[TIMEOUT, TIMEOUT, UNKNOWN_TAG, TIMEOUT]);
        let LogCheck::Holds { entries, readable, stopped, .. } = check(&home) else {
            panic!("the log has a header that reads");
        };
        assert_eq!((entries, readable), (4, 2));
        let why = stopped.expect("the check says why the read ended");
        assert!(why.contains("entry 3 cannot be decoded"), "{why}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A log whose entries all read is returned whole, in order, with no reason and no
    /// fault; a home without a log has none either, and the seat signs at the height the
    /// node starts at.
    #[test]
    fn a_log_that_reads_whole_is_returned_whole() {
        let raw: Vec<io::Result<Vec<u8>>> = (1u8..=3).map(|n| Ok(vec![n])).collect();
        let read = engine_wal::readable_prefix(3, raw, |bytes| Ok(bytes[0]));
        assert_eq!(read.entries, vec![1u8, 2, 3]);
        assert_eq!((read.read(), read.total, read.is_whole(), read.stopped.clone()), (3, 3, true, None));

        let home = home("whole");
        assert_eq!(check(&home), LogCheck::NoFile);
        assert_eq!(settle_engine_log(&home, false).unwrap(), LogAtStart::NoLog);
        assert!(log_faults_at_start(&LogAtStart::NoLog, 7).is_empty());

        write_log(&home, 7, &[TIMEOUT; 3]);
        assert_eq!(
            check(&home),
            LogCheck::Holds { sequence: 7, entries: 3, readable: 3, stopped: None, cut_bytes: 0 }
        );
        let log = settle_engine_log(&home, false).unwrap();
        assert_eq!(
            log,
            LogAtStart::Holds { sequence: 7, entries: 3, readable: 3, stopped: None, cut_bytes: 0 }
        );
        assert!(log_faults_at_start(&log, 7).is_empty());
        let (closed, record) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, None);
        assert_eq!(record.admit(7, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));

        // A home without the folder of the log holds no log.
        std::fs::remove_dir_all(home.join("wal")).unwrap();
        assert_eq!(check(&home), LogCheck::NoFile);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The length an entry names for its message is held to the bytes the entry holds: a
    /// length above them, above the largest buffer there can be, or the largest number is
    /// an error for that entry and no panic, and the reader returns the entries before it.
    /// Caught mutant: take a buffer of the named length before the bytes are read and the
    /// second and third lengths panic.
    #[test]
    fn a_message_length_above_the_bytes_an_entry_holds_is_an_error() {
        for tag in [0x01u8, 0x04] {
            for len in [1000u64, isize::MAX as u64 + 1, u64::MAX] {
                let mut entry = vec![tag];
                entry.extend_from_slice(&len.to_be_bytes());
                entry.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
                let decoded =
                    engine_wal::decode_entry::<HkContext, HkCodec, _>(&HkCodec, io::Cursor::new(&entry[..]));
                let Err(e) = decoded else {
                    panic!("an entry that names {len} bytes and holds 3 is not decoded");
                };
                assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}");
                let said = e.to_string();
                assert!(said.contains(&format!("names a message of {len} bytes and holds 3 of them")), "{said}");
            }
        }

        // Through a log file: the entry is stored whole with its checksum, and the read
        // ends at it.
        let mut names_too_much = vec![0x01u8];
        names_too_much.extend_from_slice(&u64::MAX.to_be_bytes());
        names_too_much.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let home = home("length");
        write_log(&home, 7, &[TIMEOUT, TIMEOUT, &names_too_much[..], TIMEOUT]);
        let LogCheck::Holds { entries, readable, stopped, cut_bytes, .. } = check(&home) else {
            panic!("the log has a header that reads");
        };
        assert_eq!((entries, readable, cut_bytes), (4, 2, 0));
        let why = stopped.expect("the check says why the read ended");
        assert!(why.contains("entry 3 cannot be decoded"), "{why}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The open keeps a log up to its last whole entry and says how many bytes it cut: a
    /// length field in the middle that names more bytes than the file holds ends the log
    /// there, and the entries behind it go with it. The read-only check says the same
    /// number before the open and changes nothing; a log that was cut opens whole after.
    /// Caught mutant: report no cut (0) and the second assertion on the open fails.
    #[test]
    fn the_open_says_how_many_bytes_it_cut_where_a_length_field_does_not_fit() {
        let home = home("cut");
        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        let whole = std::fs::read(&path).unwrap();
        assert_eq!(whole.len(), entry_at(4));
        {
            let log = EngineLog::open(&path).unwrap();
            assert_eq!((log.len(), log.bytes_cut_at_open()), (4, 0), "nothing is cut from a whole log");
        }

        // The length field of the third entry.
        patch(&path, entry_at(2) + 1, &0xFFFFu64.to_be_bytes());
        let damaged = std::fs::read(&path).unwrap();
        let cut = (entry_at(4) - entry_at(2)) as u64;

        assert_eq!(
            check(&home),
            LogCheck::Holds { sequence: 7, entries: 2, readable: 2, stopped: None, cut_bytes: cut }
        );
        assert_eq!(std::fs::read(&path).unwrap(), damaged, "the check changes nothing in the file");

        {
            let log = EngineLog::open(&path).unwrap();
            assert_eq!(log.len(), 2);
            assert_eq!(log.bytes_cut_at_open(), cut);
        }
        assert_eq!(std::fs::read(&path).unwrap(), &whole[..entry_at(2)]);

        let log = EngineLog::open(&path).unwrap();
        assert_eq!((log.len(), log.bytes_cut_at_open()), (2, 0));
        drop(log);
        assert_eq!(
            check(&home),
            LogCheck::Holds { sequence: 7, entries: 2, readable: 2, stopped: None, cut_bytes: 0 }
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// With a sign record that was read from its file, a log whose header cannot be read (a
    /// version no reader knows, a header that ends early) is moved aside with its bytes and
    /// the engine's open starts a new log; a second such file takes the place of the first,
    /// so one is kept. Each counts as a fault of the log.
    /// Caught mutant: empty the file in its place and the assertion on the kept bytes
    /// fails; keep the first file set aside and the assertion after the second one fails.
    #[test]
    fn a_log_whose_header_cannot_be_read_is_set_aside_and_a_new_one_is_started() {
        let home = home("header");
        let path = engine_log_path(&home);
        let aside = home.join("wal").join("consensus.wal.unreadable");
        let faults_before = engine_wal::log_faults();

        let wrong_version: Vec<u8> = [&[0xFFu8; 4][..], &[0u8; 8][..]].concat();
        std::fs::write(&path, &wrong_version).unwrap();
        assert!(matches!(check(&home), LogCheck::HeaderUnreadable(_)));
        assert_eq!(settle_engine_log(&home, true).unwrap(), LogAtStart::SetAside(aside.clone()));
        assert_eq!(std::fs::read(&aside).unwrap(), wrong_version);
        assert!(!path.exists(), "nothing stands where the engine opens its log");
        assert!(log_faults_at_start(&LogAtStart::SetAside(aside.clone()), 7).is_empty());
        {
            let log = EngineLog::open(&path).expect("the engine's open starts a new log");
            assert_eq!((log.sequence(), log.len()), (0, 0));
        }

        // The right version and a sequence that ends after one byte.
        let ends_early: Vec<u8> = vec![0, 0, 0, 1, 0];
        std::fs::write(&path, &ends_early).unwrap();
        assert!(matches!(check(&home), LogCheck::HeaderUnreadable(_)));
        assert_eq!(settle_engine_log(&home, true).unwrap(), LogAtStart::SetAside(aside.clone()));
        assert_eq!(std::fs::read(&aside).unwrap(), ends_early);
        assert_eq!(names(&home.join("wal")), vec!["consensus.wal.unreadable".to_string()]);

        assert!(engine_wal::log_faults() >= faults_before + 2);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A path of the log that cannot be read for a reason outside a log's content (here a
    /// directory stands in its place) stops the start, with or without a record file, and
    /// nothing is renamed.
    /// Caught mutant: move aside whatever cannot be opened and the last two assertions fail.
    #[test]
    fn a_log_that_cannot_be_opened_for_reading_stops_the_start_and_nothing_is_renamed() {
        let home = home("notafile");
        let path = engine_log_path(&home);
        std::fs::create_dir_all(&path).unwrap();
        for record_from_file in [true, false] {
            let stopped = settle_engine_log(&home, record_from_file)
                .expect_err("a start does not go on past a log it cannot open")
                .to_string();
            assert!(stopped.contains("cannot be opened for reading"), "{stopped}");
            assert!(stopped.contains("The node does not start"), "{stopped}");
            assert!(path.is_dir(), "what stands at the path is left as it is");
            assert_eq!(names(&home.join("wal")), vec!["consensus.wal".to_string()]);
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Without a sign record read from a file, a log whose header cannot be read stops the
    /// start: the file stays where it is with its bytes, nothing is set aside, and the
    /// error says what to do.
    /// Caught mutant: set the log aside whatever the record and the `expect_err` fails.
    #[test]
    fn without_a_sign_record_file_a_log_whose_header_cannot_be_read_stops_the_start() {
        let home = home("header_norecord");
        let path = engine_log_path(&home);
        let wrong_version: Vec<u8> = [&[0xFFu8; 4][..], &[0u8; 8][..]].concat();
        let ends_early: Vec<u8> = vec![0, 0, 0, 1, 0];
        for bytes in [wrong_version, ends_early] {
            std::fs::write(&path, &bytes).unwrap();
            let stopped = settle_engine_log(&home, false)
                .expect_err("no record vouches for the height the log was in")
                .to_string();
            assert!(stopped.contains("this home held no sign record at this start"), "{stopped}");
            assert!(stopped.contains("The node does not start"), "{stopped}");
            assert!(stopped.contains("Keep the file as it is"), "{stopped}");
            assert!(stopped.contains("only when the chain has moved past the height"), "{stopped}");
            // One sentence is for a node that holds no seat: it has nothing to wait for.
            assert!(
                stopped.contains("A node that holds no seat signs nothing and has nothing to wait for")
                    && stopped.ends_with("move the file out of that folder and start it again at once"),
                "{stopped}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(names(&home.join("wal")), vec!["consensus.wal".to_string()]);
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Without a sign record read from a file, every other fault of the log closes a height
    /// in the record the process holds: the higher of the height the node starts at and the
    /// height the log belongs to. Nothing is signed up to it, and the height above it is
    /// signed. The close is in the record's file: a second start inside the height reads
    /// the record from it and finds the height closed. A log that reads whole, of the
    /// starting height or of an earlier one, closes nothing and writes no file.
    /// Caught mutant: close nothing and the first assertion of each fault fails; close the
    /// starting height where the log holds a later one and the assertion on height 9 fails;
    /// close the height in memory only and the assertion on the record's file fails.
    #[test]
    fn without_a_sign_record_file_a_log_fault_closes_the_height_and_the_next_one_signs() {
        let home = home("norecord");
        let closed_at_seven = |what: &str| {
            let (closed, record) = start_without_a_record_file(&home, 7);
            assert_eq!(closed, Some(7), "{what}");
            assert_eq!(
                record.admit(7, 0, Step::Prevote, false, d(1)),
                Err(Refusal::BelowHeight { record_height: 8 }),
                "{what}"
            );
            a_second_start_reads_the_closed_height(&home, 7, 7, what);
            assert_eq!(record.admit(8, 0, Step::Prevote, false, d(1)), Ok(Allowed::New), "{what}");
            // The next case starts in a home without a record file again.
            std::fs::remove_file(home.join("sign_record.bin")).unwrap();
        };

        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        flip(&path, entry_at(2) + ENTRY_HEAD);
        closed_at_seven("an entry that cannot be read");

        write_log(&home, 7, &[TIMEOUT, TIMEOUT, UNKNOWN_TAG, TIMEOUT]);
        closed_at_seven("an entry that cannot be decoded");

        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        patch(&path, entry_at(2) + 1, &0xFFFFu64.to_be_bytes());
        closed_at_seven("a length field the open would cut at");

        let path = write_log(&home, 7, &[TIMEOUT; 2]);
        let mut with_a_tail = std::fs::read(&path).unwrap();
        with_a_tail.extend_from_slice(&[0, 0, 0, 0, 0]);
        std::fs::write(&path, with_a_tail).unwrap();
        closed_at_seven("bytes of an entry that was not written to its end");

        // A tail of zeros as long as the heads of two entries holds no entry: the entries
        // end in front of it, and the open cuts it.
        let path = write_log(&home, 7, &[TIMEOUT; 2]);
        let mut with_zeros = std::fs::read(&path).unwrap();
        with_zeros.resize(with_zeros.len() + 2 * ENTRY_HEAD, 0);
        std::fs::write(&path, with_zeros).unwrap();
        assert_eq!(
            check(&home),
            LogCheck::Holds { sequence: 7, entries: 2, readable: 2, stopped: None, cut_bytes: 2 * ENTRY_HEAD as u64 }
        );
        closed_at_seven("a tail of zeros behind the last entry");

        std::fs::write(engine_log_path(&home), b"").unwrap();
        closed_at_seven("a file of no bytes");

        // A log of a later height than the one that starts: that height is closed.
        write_log(&home, 9, &[TIMEOUT; 2]);
        let (closed, record) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, Some(9));
        assert_eq!(record.admit(7, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 10 }));
        assert_eq!(record.admit(9, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 10 }));
        a_second_start_reads_the_closed_height(&home, 7, 9, "a log of a later height");
        assert_eq!(record.admit(10, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        std::fs::remove_file(home.join("sign_record.bin")).unwrap();

        // Logs that read whole: of the starting height, and of an earlier one.
        for sequence in [7, 5] {
            write_log(&home, sequence, &[TIMEOUT; 2]);
            let (closed, record) = start_without_a_record_file(&home, 7);
            assert_eq!(closed, None);
            assert_eq!(record.admit(7, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
            std::fs::remove_file(home.join("sign_record.bin")).unwrap();
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// With a sign record read from its file, the same faults close nothing: the node
    /// starts, and the record decides as it does at every start inside a height. It holds
    /// its places, refuses another message at a taken place and a new place while a
    /// precommit of the earlier run is not signed again, and gives the new place after.
    /// Caught mutant: close the height whatever the record and the assertions on the
    /// record's places fail.
    #[test]
    fn with_a_sign_record_read_from_its_file_a_log_fault_closes_nothing_and_the_record_decides() {
        let home = home("fromfile");
        let record_path = home.join("sign_record.bin");
        {
            let earlier_run = SignRecord::open(record_path.clone(), SEAT).unwrap();
            assert_eq!(earlier_run.admit(7, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
            assert_eq!(earlier_run.admit(7, 0, Step::Precommit, true, d(2)), Ok(Allowed::New));
        }
        assert!(record_path.exists());

        // An entry that cannot be read, in a log the open would also cut.
        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        flip(&path, entry_at(2) + ENTRY_HEAD);
        let mut with_a_tail = std::fs::read(&path).unwrap();
        with_a_tail.extend_from_slice(&[0, 0, 0, 0, 0]);
        std::fs::write(&path, with_a_tail).unwrap();

        let record = SignRecord::open(record_path.clone(), SEAT).expect("the record is read from its file");
        let log = settle_engine_log(&home, true).expect("the node starts");
        assert!(matches!(log, LogAtStart::Holds { sequence: 7, entries: 4, readable: 2, cut_bytes: 5, .. }), "{log:?}");
        assert_eq!(log_faults_at_start(&log, 7).len(), 2);
        assert_eq!(close_height_for_log(&record, &log, 7, true).expect("the node starts"), None);
        assert_eq!(record.stands_at(), (7, 2));
        assert_eq!(record.admit(7, 0, Step::Prevote, false, d(9)), Err(Refusal::PlaceTaken));
        assert_eq!(record.admit(7, 1, Step::Prevote, false, d(3)), Err(Refusal::LockNotRebuilt));
        assert_eq!(record.admit(7, 0, Step::Precommit, true, d(2)), Ok(Allowed::Again));
        assert_eq!(record.admit(7, 1, Step::Prevote, false, d(3)), Ok(Allowed::New));

        // A header that cannot be read: set aside, and nothing is closed either.
        std::fs::write(&path, [0xFFu8; 12]).unwrap();
        let record = SignRecord::open(record_path.clone(), SEAT).expect("the record is read from its file");
        let log = settle_engine_log(&home, true).expect("the node starts");
        assert_eq!(log, LogAtStart::SetAside(home.join("wal").join("consensus.wal.unreadable")));
        assert_eq!(close_height_for_log(&record, &log, 7, true).expect("the node starts"), None);
        assert_eq!(record.stands_at(), (7, 3));
        assert_eq!(record.admit(7, 1, Step::Prevote, false, d(9)), Err(Refusal::PlaceTaken));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Without a sign record read from a file, a height that has to be closed for a log
    /// fault and cannot be written to the record's file ends the start: the answer is an
    /// error that says the node does not start, and no file was made. The height is closed
    /// for the process all the same. With a record read from its file the same log ends no
    /// start, and a home whose record can be written closes the height and goes on.
    /// Caught mutant: log the failed write and answer the closed height, and the
    /// `expect_err` fails.
    #[test]
    fn without_a_sign_record_file_a_close_that_cannot_be_written_ends_the_start() {
        let home = home("nowrite");
        let path = write_log(&home, 7, &[TIMEOUT; 4]);
        flip(&path, entry_at(2) + ENTRY_HEAD);
        let log = settle_engine_log(&home, false).expect("the look at the log goes on");

        // The record's file would stand in a folder that is not there: nothing can be written.
        let record_path = home.join("no-such-folder").join("sign_record.bin");
        let record = SignRecord::open(record_path.clone(), SEAT).expect("no file: an empty record");
        let refused = close_height_for_log(&record, &log, 7, false)
            .expect_err("a close that is not on disk ends the start")
            .to_string();
        assert!(refused.contains("height 7 has to be closed in the sign record"), "{refused}");
        assert!(refused.contains("the sign record could not be written"), "{refused}");
        assert!(refused.contains("so the node does not start"), "{refused}");
        assert!(!record_path.exists(), "no record file was made");
        assert_eq!(
            record.admit(7, 0, Step::Prevote, false, d(1)),
            Err(Refusal::BelowHeight { record_height: 8 }),
            "the height is closed for this process"
        );

        // With a record read from its file the fault is said and nothing has to be written.
        assert_eq!(close_height_for_log(&record, &log, 7, true).expect("the node starts"), None);
        // A home whose record can be written: the height is closed and the start goes on.
        let (closed, _) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, Some(7));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Without a sign record read from a file, a log that names a height more than 20,000
    /// above the height the node starts at ends the start: the record is not closed up to
    /// that number, no record file is written, and the error names the command that closes
    /// the record at a height read on a live seat. A log exactly that far above is taken as
    /// every later height is: its height is closed. With a record read from its file the
    /// far height is said like every other fault and the node starts.
    /// Caught mutant: close up to whatever height the log names and the `expect_err`
    /// fails; refuse at the margin itself and the first assertion fails.
    #[test]
    fn without_a_sign_record_file_a_log_height_far_above_the_start_ends_the_start_and_closes_nothing() {
        assert_eq!(LOG_HEIGHT_MARGIN, 20_000);
        let home = home("farabove");
        let no_entries: &[&[u8]] = &[];

        // Exactly the margin above the start: closed, as any later height is.
        write_log(&home, 7 + LOG_HEIGHT_MARGIN, no_entries);
        let (closed, record) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, Some(7 + LOG_HEIGHT_MARGIN));
        assert_eq!(record.stands_at(), (7 + LOG_HEIGHT_MARGIN + 1, 0));
        std::fs::remove_file(home.join("sign_record.bin")).unwrap();

        // One height further, and a number no chain reaches: the start ends, nothing is closed.
        for sequence in [7 + LOG_HEIGHT_MARGIN + 1, 1u64 << 62] {
            write_log(&home, sequence, no_entries);
            let record_path = home.join("sign_record.bin");
            let record = SignRecord::open(record_path.clone(), SEAT).expect("no file: an empty record");
            let log = settle_engine_log(&home, false).expect("the look at the log goes on");
            let refused = close_height_for_log(&record, &log, 7, false)
                .expect_err("a height that far above the start is not closed up to")
                .to_string();
            assert!(refused.contains(&format!("the engine log names height {sequence}")), "{refused}");
            assert!(refused.contains("more than 20000 heights above the height 7 this node starts at"), "{refused}");
            assert!(refused.contains("The node does not start, and nothing was written"), "{refused}");
            assert!(refused.contains("`hk-node close-sign-record <HOME> <DECIDED-HEIGHT>`"), "{refused}");
            assert!(!record_path.exists(), "{sequence}: no record file is written");
            assert_eq!(record.stands_at(), (0, 0), "{sequence}: nothing is closed");

            // With a record read from its file the node starts and nothing is closed.
            assert_eq!(close_height_for_log(&record, &log, 7, true).expect("the node starts"), None);
            assert_eq!(record.stands_at(), (0, 0));
        }

        // A record that stands above the log's height already (the heights were closed while
        // the chain was restored): nothing is refused, and the record is written as it stands.
        let sequence = 7 + LOG_HEIGHT_MARGIN + 1;
        write_log(&home, sequence, no_entries);
        let record_path = home.join("sign_record.bin");
        let record = SignRecord::open(record_path.clone(), SEAT).expect("no file: an empty record");
        record.close_height(sequence + 5);
        let log = settle_engine_log(&home, false).expect("the look at the log goes on");
        assert_eq!(close_height_for_log(&record, &log, 7, false).expect("the height is closed already"), Some(sequence));
        assert_eq!(record.stands_at(), (sequence + 6, 0), "the record is not lowered");
        let read_again = SignRecord::open(record_path, SEAT).expect("the record is in its file");
        assert_eq!(read_again.stands_at(), (sequence + 6, 0));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A command reads what the engine's log of a home names without changing it: the
    /// height of a log that was started for one, none for a home without a log, a file of
    /// no bytes and a log that was never started for a height, and the reason for a header
    /// that cannot be read. The file keeps its bytes and its name in every case. A path
    /// that cannot be read as a file is an error.
    /// Caught mutant: move a log aside whose header cannot be read, and the assertion on
    /// the names in the folder fails; answer the sequence 0 as a height.
    #[test]
    fn a_command_reads_the_height_the_engine_log_names_and_changes_nothing() {
        let home = home("command");
        let path = engine_log_path(&home);
        assert_eq!(engine_log_names(&home).unwrap(), EngineLogNames::NoHeight, "no log");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(engine_log_names(&home).unwrap(), EngineLogNames::NoHeight, "a file of no bytes");
        std::fs::remove_file(&path).unwrap();
        drop(EngineLog::open(&path).expect("a new log opens"));
        assert_eq!(engine_log_names(&home).unwrap(), EngineLogNames::NoHeight, "a log never started for a height");

        write_log(&home, 9, &[TIMEOUT; 2]);
        let as_it_stands = std::fs::read(&path).unwrap();
        assert_eq!(engine_log_names(&home).unwrap(), EngineLogNames::Height(9));
        assert_eq!(std::fs::read(&path).unwrap(), as_it_stands, "the look changes nothing in the file");

        std::fs::write(&path, [0xFFu8; 12]).unwrap();
        assert!(matches!(engine_log_names(&home).unwrap(), EngineLogNames::HeaderUnreadable(_)));
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xFFu8; 12]);
        assert_eq!(names(&home.join("wal")), vec!["consensus.wal".to_string()], "nothing is moved aside");

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        assert!(engine_log_names(&home).is_err(), "a folder at the path of the log is not read as a log");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Faults of the log are counted by episode: the first failed call after a success (or
    /// after the start) counts and is the one reported, the failed calls behind it do not,
    /// and a success ends the episode. A call that gets no answer is neither: the log is
    /// gone, and the process ends with the status of a failed actor.
    /// Caught mutant: count every failed call and the first assertion on the count fails;
    /// take a call without an answer for a failed write and the assertion on it fails.
    #[test]
    fn log_faults_are_counted_by_episode_and_a_call_without_an_answer_is_a_log_that_is_gone() {
        use engine_wal::{log_call, FaultEpisodes, LogCall};
        type Answer = Result<Result<(), &'static str>, &'static str>;
        let failed = || -> Answer { Ok(Err("no space left on device")) };
        let done = || -> Answer { Ok(Ok(())) };
        let no_answer = || -> Answer { Err("the actor is gone") };
        let fault = |first: bool| LogCall::Fault { why: "no space left on device".to_string(), first };

        let episodes = FaultEpisodes::new();
        assert_eq!(log_call(failed(), &episodes), fault(true));
        assert_eq!(log_call(failed(), &episodes), fault(false));
        assert_eq!(log_call(failed(), &episodes), fault(false));
        assert_eq!(episodes.count(), 1);
        assert_eq!(log_call(done(), &episodes), LogCall::Done(()));
        assert_eq!(episodes.count(), 1);
        assert_eq!(log_call(failed(), &episodes), fault(true));
        assert_eq!(episodes.count(), 2);

        // No answer: not a fault of the file, and it neither opens nor ends an episode.
        assert_eq!(log_call(no_answer(), &episodes), LogCall::Gone("the actor is gone".to_string()));
        assert_eq!(episodes.count(), 2);
        assert_eq!(log_call(failed(), &episodes), fault(false));
        assert_eq!(engine_wal::LOG_GONE_EXIT_STATUS, 70);

        // The number the node shows counts the appends of this process the same way.
        let _ = log_call(done(), &engine_wal::APPEND_FAULTS);
        let (appends, shown) = (engine_wal::APPEND_FAULTS.count(), engine_wal::log_faults());
        assert_eq!(log_call(failed(), &engine_wal::APPEND_FAULTS), fault(true));
        assert_eq!(log_call(failed(), &engine_wal::APPEND_FAULTS), fault(false));
        assert_eq!(engine_wal::APPEND_FAULTS.count(), appends + 1);
        assert!(engine_wal::log_faults() >= shown + 1);
        assert_eq!(log_call(done(), &engine_wal::APPEND_FAULTS), LogCall::Done(()));
    }

    /// A log that names one height and holds entries of another is a fault of the log at a
    /// start: the entries of the other height, and the ones that stand among them, are not
    /// among the entries a replay uses, and the fault is said once, with that reason. Without
    /// a sign record read from a file the height is closed, as for every other fault of the
    /// log: nothing is signed up to it, the close is in the record's file, and the next
    /// height signs. With a record read from its file nothing is closed. A log whose entries
    /// are all of the height it names has no fault and closes nothing.
    /// Caught mutant: count every entry that decodes as one a replay uses and no fault is
    /// found and no height is closed; say the entries of another height as a second fault
    /// beside the count and the assertion on the one fault fails.
    #[test]
    fn a_log_that_holds_entries_of_another_height_is_a_fault_and_closes_the_height_without_a_record_file() {
        use hk_consensus::{HkSig, HkVote};
        use malachitebft_app_channel::app::types::core::{NilOrVal, Round, SignedVote};
        use malachitebft_codec::Codec;
        use malachitebft_core_consensus::SignedConsensusMsg;

        // An entry that holds a prevote of `height`, as the engine writes it: the tag, the
        // length of the message, the message. The signature has the length of one and is
        // checked by no reader of the log.
        let vote_of = |height: u64| -> Vec<u8> {
            let vote = HkVote::new_prevote(
                HkHeight::new(height),
                Round::new(0),
                NilOrVal::Nil,
                HkAddress::new([7u8; HkAddress::LENGTH]),
            );
            let msg = SignedConsensusMsg::<HkContext>::Vote(SignedVote {
                message: vote,
                signature: HkSig(vec![0xAB; hk_crypto::hashsig::CONSENSUS_SIG_LEN]),
            });
            let message = <HkCodec as Codec<SignedConsensusMsg<HkContext>>>::encode(&HkCodec, &msg)
                .expect("a vote encodes");
            let mut entry = vec![0x01u8];
            entry.extend_from_slice(&(message.len() as u64).to_be_bytes());
            entry.extend_from_slice(&message);
            entry
        };
        let (vote6, vote7) = (vote_of(6), vote_of(7));

        // A log of height 6, made by hand to name height 7 in its header, which then takes
        // entries of height 7.
        let home = home("mixed");
        let path = write_log(&home, 6, &[&vote6[..], TIMEOUT]);
        patch(&path, 4, &7u64.to_be_bytes());
        {
            let mut log = EngineLog::open(&path).expect("the file opens as a log");
            assert_eq!((log.sequence(), log.len()), (7, 2));
            for entry in [&vote7[..], TIMEOUT] {
                log.append(entry).expect("an entry is written");
            }
            log.flush().expect("the log is flushed");
        }
        let as_it_stands = std::fs::read(&path).unwrap();

        // What a start finds: four entries, two of them for a replay, and one fault that says
        // why.
        let log = settle_engine_log(&home, false).expect("the start goes on");
        let LogAtStart::Holds { sequence, entries, readable, stopped, cut_bytes } = &log else {
            panic!("the log has a header that reads: {log:?}");
        };
        assert_eq!((*sequence, *entries, *readable, *cut_bytes), (7, 4, 2, 0));
        let why = stopped.clone().expect("the start is told why fewer entries are used than the file holds");
        assert!(why.contains("another height"), "{why}");
        let faults = log_faults_at_start(&log, 7);
        assert_eq!(faults.len(), 1, "the finding is said once: {faults:?}");
        assert!(
            faults[0].contains("2 of its 4 entries can be read") && faults[0].contains("another height"),
            "{faults:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), as_it_stands, "the look changes nothing in the file");

        // A seat whose sign record was not read from a file: the height is closed, the close
        // is in the record's file, and the next height signs.
        let (closed, record) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, Some(7));
        assert_eq!(record.admit(7, 0, Step::Prevote, false, d(1)), Err(Refusal::BelowHeight { record_height: 8 }));
        a_second_start_reads_the_closed_height(&home, 7, 7, "a log that holds entries of another height");
        assert_eq!(record.admit(8, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        std::fs::remove_file(home.join("sign_record.bin")).unwrap();

        // A log whose entries are all of the height it names: no fault, nothing is closed.
        write_log(&home, 7, &[&vote7[..], TIMEOUT, &vote7[..]]);
        let log = settle_engine_log(&home, false).expect("the start goes on");
        assert_eq!(
            log,
            LogAtStart::Holds { sequence: 7, entries: 3, readable: 3, stopped: None, cut_bytes: 0 }
        );
        assert!(log_faults_at_start(&log, 7).is_empty());
        let (closed, record) = start_without_a_record_file(&home, 7);
        assert_eq!(closed, None);
        assert_eq!(record.admit(7, 0, Step::Prevote, false, d(1)), Ok(Allowed::New));
        let _ = std::fs::remove_dir_all(&home);
    }
}

/// The choice of the verifying keys and their save to the home, without an SP1 client, an
/// engine or the network: the sets are the kit's own (`networks/testnet-1`), a prover is a
/// closure, and every home is a directory of its own under the OS temp dir.
#[cfg(all(test, feature = "sp1-verify"))]
mod vks_tests {
    use super::*;
    use crate::verifier::VkSet;

    const KIT_VKS: &[u8] = include_bytes!("../../../../networks/testnet-1/vks.json");
    const KIT_GENESIS: &str = include_str!("../../../../networks/testnet-1/genesis.json");
    /// Reads as a vks file and holds no key of the kit genesis.
    const OTHER_FILE: &[u8] = b"{\"spend_vk\": \"00\", \"mint_vk\": \"00\", \"agg_vk\": \"00\"}\n";

    fn kit_pins() -> crate::genesis::VkPins {
        let genesis: serde_json::Value = serde_json::from_str(KIT_GENESIS).expect("the kit genesis is JSON");
        serde_json::from_value(genesis["vk_pins"].clone()).expect("the kit genesis pins its proof system")
    }

    fn kit_set() -> VkSet {
        crate::verifier::built_in_vks().expect("the built-in set reads as a vks file")
    }

    /// Keys that decode and match no pin of the kit genesis: the kit's own, two of them in
    /// each other's place.
    fn other_set() -> VkSet {
        let kit = kit_set();
        VkSet { spend_vk: kit.mint_vk, mint_vk: kit.spend_vk, agg_vk: kit.agg_vk }
    }

    fn home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_vks_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn bytes(path: &std::path::Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    fn used(choice: &VksChoice) -> Option<&VkSource> {
        choice.used.as_ref().map(|(source, _)| source)
    }

    fn skipped(choice: &VksChoice) -> Vec<&VkSource> {
        choice.skipped.iter().map(|(source, _)| source).collect()
    }

    fn prover() -> VkSource {
        VkSource::Prover("prover.test".to_string())
    }

    /// The first source whose set matches the pins is used. A source that cannot be read and
    /// a source whose set does not match are passed over, each with its reason, and the
    /// search goes on; no source after the one that is used is asked. A file that matches
    /// is used at once, and its keys are not written again.
    /// Caught mutant: end the search at the first source that gives no usable set, and
    /// `used` is `None` in the first case.
    #[test]
    fn the_first_source_that_matches_the_pins_is_used() {
        let named = VkSource::NamedFile(PathBuf::from("named.json"));
        let in_home = VkSource::HomeFile(PathBuf::from("home").join("vks.json"));
        let sources = [named.clone(), in_home.clone(), VkSource::BuiltIn, prover()];
        let mut asked = Vec::new();
        let choice = choose_vks(&sources, Some(&kit_pins()), |source: &VkSource| {
            asked.push(source.clone());
            match source {
                VkSource::NamedFile(_) => Err(eyre::eyre!("cannot be read")),
                VkSource::HomeFile(_) => Ok(other_set()),
                VkSource::BuiltIn => crate::verifier::built_in_vks(),
                VkSource::Prover(_) => Ok(kit_set()),
            }
        });
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        assert_eq!(asked, vec![named.clone(), in_home.clone(), VkSource::BuiltIn], "no source after the one used is asked");
        assert_eq!(skipped(&choice), vec![&named, &in_home]);
        assert_eq!(choice.skipped[0].1, "cannot be read");
        assert!(choice.skipped[1].1.starts_with("spend vk PIN MISMATCH"), "{}", choice.skipped[1].1);

        // A file in the home that matches: used at once, nothing after it asked, nothing saved.
        let mut asked = Vec::new();
        let choice = choose_vks(&sources[1..], Some(&kit_pins()), |source: &VkSource| {
            asked.push(source.clone());
            Ok(kit_set())
        });
        assert_eq!(used(&choice), Some(&in_home));
        assert_eq!(asked, vec![in_home.clone()]);
        assert!(choice.skipped.is_empty());
        assert!(vks_save_for(&choice, true).is_none(), "keys read from a file are not written again");
    }

    /// With one pin of the genesis changed the built-in set is passed over like any set that
    /// does not match, the search goes on to the next source, and nothing is saved. Under
    /// the kit's own pins the same list ends at the built-in set.
    /// Caught mutant: take the built-in set without the check, and `used` is the built-in
    /// set under the changed pin.
    #[test]
    fn the_built_in_set_is_used_only_where_it_matches_the_pins() {
        let dir = home("pin");
        let sources = vk_sources(&dir, None, Some("prover.test".to_string()), true);
        assert_eq!(sources, vec![VkSource::BuiltIn, prover()]);

        let mut pins = kit_pins();
        pins.agg = format!("{}{}", if pins.agg.starts_with('0') { '1' } else { '0' }, &pins.agg[1..]);
        let mut asked = Vec::new();
        let choice = choose_vks(&sources, Some(&pins), |source: &VkSource| {
            asked.push(source.clone());
            match source {
                VkSource::Prover(_) => Ok(other_set()),
                other => load_vks(other),
            }
        });
        assert!(choice.used.is_none());
        assert_eq!(asked, sources, "the search goes on after the built-in set");
        assert_eq!(skipped(&choice), vec![&sources[0], &sources[1]]);
        assert!(choice.skipped[0].1.starts_with("agg vk PIN MISMATCH"), "{}", choice.skipped[0].1);
        assert!(vks_save_for(&choice, true).is_none());
        assert!(names(&dir).is_empty(), "nothing is written into the home");

        let choice = choose_vks(&sources, Some(&kit_pins()), |source: &VkSource| match source {
            VkSource::Prover(_) => panic!("no source after the one used is asked"),
            other => load_vks(other),
        });
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On a genesis without pins the built-in set is no source, it is not asked even from a
    /// list that names it, and keys taken without pins are not saved, wherever they came from.
    /// Caught mutants: list the built-in set without pins, and the first assertion fails;
    /// save without pins, and `vks_save_for` gives a save.
    #[test]
    fn without_pins_the_built_in_set_is_no_source_and_nothing_is_saved() {
        let dir = home("nopins");
        assert_eq!(vk_sources(&dir, None, Some("prover.test".to_string()), false), vec![prover()]);
        assert!(vk_sources(&dir, None, None, false).is_empty());

        let forced = [VkSource::BuiltIn, prover()];
        let mut asked = Vec::new();
        let choice = choose_vks(&forced, None, |source: &VkSource| {
            asked.push(source.clone());
            Ok(kit_set())
        });
        assert_eq!(asked, vec![prover()], "the built-in set is not asked without pins");
        assert_eq!(skipped(&choice), vec![&VkSource::BuiltIn]);
        assert_eq!(used(&choice), Some(&prover()));
        assert!(vks_save_for(&choice, false).is_none(), "keys taken without pins are not saved");
        assert!(names(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Keys that matched the pins and came from outside the home are saved where no file
    /// stands: the file is the kit file byte for byte and nothing else appears in the home.
    /// The next start asks that file first, uses it, asks nothing else and writes nothing.
    /// Caught mutant: save keys read from the home's file, and the second `vks_save_for`
    /// gives a save.
    #[test]
    fn keys_from_outside_the_home_are_saved_and_a_file_that_passed_is_not_written_again() {
        let dir = home("absent");
        let pins = kit_pins();
        let sources = vk_sources(&dir, None, None, true);
        assert_eq!(sources, vec![VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&pins), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(save_vks(&dir, &keys, 1_700_000_000), Ok(VksSave::Written));
        assert_eq!(bytes(&dir.join("vks.json")).as_slice(), KIT_VKS);
        assert_eq!(names(&dir), vec!["vks.json"]);

        let sources = vk_sources(&dir, None, Some("prover.test".to_string()), true);
        assert_eq!(sources, vec![VkSource::HomeFile(dir.join("vks.json")), VkSource::BuiltIn, prover()]);
        let mut asked = Vec::new();
        let choice = choose_vks(&sources, Some(&pins), |source: &VkSource| {
            asked.push(source.clone());
            match source {
                VkSource::Prover(_) => panic!("no source after the one used is asked"),
                other => load_vks(other),
            }
        });
        assert_eq!(asked, vec![sources[0].clone()]);
        assert_eq!(used(&choice), Some(&sources[0]));
        assert!(vks_save_for(&choice, true).is_none(), "a file that passed is not written again");
        assert_eq!(bytes(&dir.join("vks.json")).as_slice(), KIT_VKS);
        assert_eq!(names(&dir), vec!["vks.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A regular file in the home whose set did not match is set aside under
    /// `vks.json.unmatched-<unix seconds>` with its bytes, and the matching keys are written
    /// in its place. A name that is taken is not reused, and a regular file this start did
    /// not ask is left as it is.
    /// Caught mutant: write over the file that stands there, and its bytes are found nowhere.
    #[test]
    fn a_regular_file_that_did_not_match_is_set_aside_and_replaced() {
        let dir = home("aside");
        let file = dir.join("vks.json");
        std::fs::write(&file, OTHER_FILE).unwrap();
        let sources = vk_sources(&dir, None, None, true);
        assert_eq!(sources, vec![VkSource::HomeFile(file.clone()), VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        assert_eq!(skipped(&choice), vec![&sources[0]]);
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert!(keys.home_file_failed);

        let aside = dir.join("vks.json.unmatched-1700000000");
        let outcome = save_vks(&dir, &keys, 1_700_000_000);
        assert_eq!(outcome, Ok(VksSave::SetAsideAndWritten(aside.clone())));
        assert_eq!(bytes(&aside).as_slice(), OTHER_FILE, "the file that stood there keeps its bytes");
        assert_eq!(bytes(&file).as_slice(), KIT_VKS);
        assert_eq!(names(&dir), vec!["vks.json", "vks.json.unmatched-1700000000"]);
        assert_eq!(set_aside_vks(&dir), vec![aside.clone()]);
        let text = vks_save_text(&dir, &keys, &outcome);
        assert!(text.contains(&aside.display().to_string()), "{text}");

        // The name of that second is taken: nothing is moved and nothing is written.
        std::fs::write(&file, b"second").unwrap();
        let refused = save_vks(&dir, &keys, 1_700_000_000);
        assert!(matches!(&refused, Err(e) if e.contains("is taken")), "{refused:?}");
        assert_eq!(bytes(&file).as_slice(), b"second");
        assert_eq!(bytes(&aside).as_slice(), OTHER_FILE);
        assert_eq!(names(&dir), vec!["vks.json", "vks.json.unmatched-1700000000"]);

        // A regular file this start did not ask is left as it is.
        let not_asked = VksToSave { home_file_failed: false, ..keys };
        assert_eq!(save_vks(&dir, &not_asked, 1_700_000_001), Ok(VksSave::NotAsked));
        assert_eq!(bytes(&file).as_slice(), b"second");
        assert_eq!(names(&dir), vec!["vks.json", "vks.json.unmatched-1700000000"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file `HK_VKS_FILE` names is read and never written. Named outside the home with
    /// a set that does not match: the search goes on, the keys are saved to the home, and
    /// the named file keeps its bytes. Named as the home's own file: it is asked once and
    /// the save leaves the path alone, whether a file stands there or not.
    /// Caught mutant: drop the named-file rule from `save_vks`, and the home's own file is
    /// set aside or written.
    #[test]
    fn the_file_the_operator_named_is_never_written() {
        let dir = home("named");
        let kit_dir = home("named_kit");
        let named = kit_dir.join("vks.json");
        std::fs::write(&named, OTHER_FILE).unwrap();
        let sources = vk_sources(&dir, Some(named.clone()), None, true);
        assert_eq!(sources, vec![VkSource::NamedFile(named.clone()), VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn), "the search goes on after the named file");
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(keys.named_file.as_deref(), Some(named.as_path()));
        assert_eq!(save_vks(&dir, &keys, 1), Ok(VksSave::Written));
        assert_eq!(bytes(&dir.join("vks.json")).as_slice(), KIT_VKS);
        assert_eq!(bytes(&named).as_slice(), OTHER_FILE);
        assert_eq!(names(&kit_dir), vec!["vks.json"]);

        let dir2 = home("named_own");
        let own = dir2.join("vks.json");
        std::fs::write(&own, OTHER_FILE).unwrap();
        let sources = vk_sources(&dir2, Some(own.clone()), None, true);
        assert_eq!(sources, vec![VkSource::NamedFile(own.clone()), VkSource::BuiltIn], "the home's own file is asked once");
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(save_vks(&dir2, &keys, 1), Ok(VksSave::NamedByOperator));
        assert_eq!(bytes(&own).as_slice(), OTHER_FILE);
        assert_eq!(names(&dir2), vec!["vks.json"]);

        std::fs::remove_file(&own).unwrap();
        let sources = vk_sources(&dir2, Some(own.clone()), None, true);
        assert_eq!(sources, vec![VkSource::NamedFile(own.clone()), VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(save_vks(&dir2, &keys, 1), Ok(VksSave::NamedByOperator));
        assert!(names(&dir2).is_empty());
        for d in [dir, kit_dir, dir2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A link at `<HOME>/vks.json` is asked like a file and left as it is by the save: the
    /// link stays a link to the same place, the file it leads to keeps its bytes, and a
    /// link that leads nowhere is not written through. The start goes on from a later
    /// source, and the line about it names the one move to run.
    /// Caught mutant: decide "absent" by following the link, and the file is written
    /// through the link that leads nowhere.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_home_is_left_as_it_is() {
        let dir = home("link");
        let elsewhere = home("link_elsewhere");
        let target = elsewhere.join("kit.json");
        std::fs::write(&target, OTHER_FILE).unwrap();
        let link = dir.join("vks.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let sources = vk_sources(&dir, None, None, true);
        assert_eq!(sources, vec![VkSource::HomeFile(link.clone()), VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn), "the start goes on from a later source");
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        let outcome = save_vks(&dir, &keys, 1);
        assert_eq!(outcome, Ok(VksSave::NotARegularFile("a link")));
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
        assert_eq!(bytes(&target).as_slice(), OTHER_FILE);
        assert_eq!(names(&dir), vec!["vks.json"]);
        assert_eq!(names(&elsewhere), vec!["kit.json"]);
        let text = vks_save_text(&dir, &keys, &outcome);
        assert!(text.contains(&format!("mv {0} {0}.unmatched", link.display())), "{text}");

        // A link that leads nowhere: asked, passed over, and not written through.
        let dir2 = home("link_nowhere");
        let elsewhere2 = home("link_nowhere_elsewhere");
        let nowhere = elsewhere2.join("kit.json");
        let link2 = dir2.join("vks.json");
        std::os::unix::fs::symlink(&nowhere, &link2).unwrap();
        let sources = vk_sources(&dir2, None, None, true);
        assert_eq!(sources, vec![VkSource::HomeFile(link2.clone()), VkSource::BuiltIn], "what stands there is asked, whatever it is");
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(save_vks(&dir2, &keys, 1), Ok(VksSave::NotARegularFile("a link that leads nowhere")));
        assert!(std::fs::symlink_metadata(&link2).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_link(&link2).unwrap(), nowhere);
        assert_eq!(names(&dir2), vec!["vks.json"]);
        assert!(names(&elsewhere2).is_empty(), "nothing is written through the link");
        for d in [dir, elsewhere, dir2, elsewhere2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A directory at `<HOME>/vks.json` is asked, gives no keys, and is left as it is with
    /// what it holds; the start goes on from a later source.
    #[test]
    fn a_directory_in_the_home_is_left_as_it_is() {
        let dir = home("directory");
        let inner = dir.join("vks.json");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("note"), b"kept").unwrap();

        let sources = vk_sources(&dir, None, None, true);
        assert_eq!(sources, vec![VkSource::HomeFile(inner.clone()), VkSource::BuiltIn]);
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn), "the start goes on from a later source");
        let keys = vks_save_for(&choice, true).expect("keys from the built-in set are saved on a genesis with pins");
        assert_eq!(save_vks(&dir, &keys, 1), Ok(VksSave::NotARegularFile("a directory")));
        assert!(inner.is_dir());
        assert_eq!(names(&inner), vec!["note"]);
        assert_eq!(bytes(&inner.join("note")).as_slice(), b"kept");
        assert_eq!(names(&dir), vec!["vks.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file of verifying keys is read only when it is a regular file of at most 64 KiB,
    /// in the home and where `HK_VKS_FILE` names it: a file at the bound is read and gives
    /// its keys, a file one byte longer and a folder are not opened, each says why, and the
    /// search goes on to the next source.
    /// Caught mutant: read a file whatever its length, and the longer file gives the kit's
    /// keys; drop the look at the kind of entry, and the folder's reason is another.
    #[test]
    fn a_keys_file_is_read_only_when_it_is_a_regular_file_of_at_most_64_kib() {
        assert_eq!(VKS_FILE_MAX_BYTES, 64 * 1024);
        let dir = home("bound");
        let file = dir.join("vks.json");
        let not_read = |source: VkSource| -> String {
            match load_vks(&source) {
                Err(e) => e.to_string(),
                Ok(_) => panic!("{source} is not read"),
            }
        };

        // The kit's file with blanks behind it, up to the bound: read, with the kit's keys.
        let mut padded = KIT_VKS.to_vec();
        padded.resize(VKS_FILE_MAX_BYTES as usize, b' ');
        std::fs::write(&file, &padded).unwrap();
        let (read, kit) = (load_vks(&VkSource::HomeFile(file.clone())).expect("a file at the bound is read"), kit_set());
        assert_eq!((read.spend_vk, read.mint_vk, read.agg_vk), (kit.spend_vk, kit.mint_vk, kit.agg_vk));

        // One byte more: not read, in the home and as the named file.
        padded.push(b' ');
        std::fs::write(&file, &padded).unwrap();
        for source in [VkSource::HomeFile(file.clone()), VkSource::NamedFile(file.clone())] {
            let why = not_read(source);
            assert!(why.contains("holds 65537 bytes, more than the 65536 bytes"), "{why}");
            assert!(why.ends_with("it is not read"), "{why}");
        }
        // A folder at the path: not opened.
        let folder = dir.join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        let why = not_read(VkSource::NamedFile(folder));
        assert!(why.contains("is not a regular file"), "{why}");
        assert!(why.ends_with("it is not read"), "{why}");

        // The search goes on from the file that is not read.
        let sources = [VkSource::HomeFile(file.clone()), VkSource::BuiltIn];
        let choice = choose_vks(&sources, Some(&kit_pins()), load_vks);
        assert_eq!(used(&choice), Some(&VkSource::BuiltIn));
        assert!(choice.skipped[0].1.ends_with("it is not read"), "{}", choice.skipped[0].1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A save that put the keys into the home is said at INFO, and every outcome that left
    /// them unsaved at WARN.
    /// Caught mutant: say every outcome at one level.
    #[test]
    fn a_save_that_was_made_is_told_apart_from_one_that_was_not() {
        assert!(vks_save_is_made(&Ok(VksSave::Written)));
        assert!(vks_save_is_made(&Ok(VksSave::SetAsideAndWritten(PathBuf::from("vks.json.unmatched-1")))));
        assert!(!vks_save_is_made(&Ok(VksSave::NamedByOperator)));
        assert!(!vks_save_is_made(&Ok(VksSave::NotARegularFile("a link"))));
        assert!(!vks_save_is_made(&Ok(VksSave::NotAsked)));
        assert!(!vks_save_is_made(&Err("no space left on device".to_string())));
    }

    /// The refusal names every source that was asked, a file an earlier start set aside
    /// when there is one, what stands in the way when that is no regular file, and the one
    /// copy to run.
    #[test]
    fn the_refusal_names_the_sources_asked_a_file_set_aside_and_the_copy_to_run() {
        let dir = PathBuf::from("home");
        let file = dir.join("vks.json");
        let skipped = vec![
            (VkSource::NamedFile(PathBuf::from("named.json")), "cannot be read".to_string()),
            (VkSource::HomeFile(file.clone()), "spend vk PIN MISMATCH".to_string()),
            (VkSource::BuiltIn, "spend vk PIN MISMATCH".to_string()),
            (prover(), "no answer".to_string()),
        ];
        let aside = dir.join("vks.json.unmatched-1700000000");
        let text = vks_refusal(&dir, &skipped, None, &[aside.clone()]);
        for (source, _) in &skipped {
            assert!(text.contains(&source.to_string()), "{source}: {text}");
        }
        assert!(text.contains(&format!("cp networks/<net>/vks.json {}.", file.display())), "{text}");
        assert!(text.contains(&aside.display().to_string()), "{text}");
        assert!(!text.contains("move it away"), "{text}");
        assert!(text.ends_with("HK_ALLOW_UNVERIFIED=1 overrides for experiments."), "{text}");

        let text = vks_refusal(&dir, &skipped, Some("a directory"), &[]);
        assert!(!text.contains("unmatched-1"), "{text}");
        assert!(text.contains(&format!("{0} is a directory: move it away first (mv {0} {0}.unmatched).", file.display())), "{text}");
    }
}

/// The owner guard, the source names a start removes, and the key handle a start builds.
///
/// Run: `cargo test --release --offline --locked -p hk-node owner_guard -- --nocapture`
#[cfg(test)]
mod owner_guard_tests {
    use super::*;

    /// The names a directory holds, sorted.
    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The decision of the owner guard is a function of the two user ids alone. Equal ids
    /// pass, the administrator's id on both sides included; unequal ids are refused with both
    /// ids, whichever of the two is the administrator's; an owner that could not be read is
    /// not a refusal.
    /// Caught mutant: pass every pair of ids; let the administrator's id pass on either side;
    /// refuse when the owner could not be read.
    #[test]
    fn the_owner_guard_passes_equal_ids_refuses_unequal_ones_and_does_not_refuse_an_owner_it_could_not_read() {
        assert_eq!(owner_verdict(Some(1000), 1000), OwnerVerdict::Owner);
        assert_eq!(owner_verdict(Some(0), 0), OwnerVerdict::Owner);
        assert_eq!(owner_verdict(Some(1000), 1001), OwnerVerdict::AnotherUser { owner: 1000, running: 1001 });
        assert_eq!(owner_verdict(Some(1000), 0), OwnerVerdict::AnotherUser { owner: 1000, running: 0 });
        assert_eq!(owner_verdict(Some(0), 1000), OwnerVerdict::AnotherUser { owner: 0, running: 1000 });
        assert_eq!(owner_verdict(None, 1000), OwnerVerdict::OwnerNotRead);
        assert_eq!(owner_verdict(None, 0), OwnerVerdict::OwnerNotRead);
    }

    /// The refusal names the key file, both users and the two steps that end it (run as the
    /// owner, which for a node under a service unit is the unit's `User=` line; or give the
    /// home to the user that runs it, while no node runs on it), and says that nothing was
    /// written.
    #[test]
    fn the_refusal_of_another_user_names_both_users_and_the_step() {
        let key_file = std::path::Path::new("home").join("priv_validator_key.json");
        let text = another_user_refusal(&key_file, 1000, 0);
        assert!(text.contains(&key_file.display().to_string()), "{text}");
        assert!(text.contains("belongs to another user (uid 1000)"), "{text}");
        assert!(text.contains("than the one running this command (uid 0)"), "{text}");
        assert!(text.contains("Run it as the user that owns the home"), "{text}");
        assert!(text.contains("the User= line of the unit names that user"), "{text}");
        assert!(
            text.contains("while no node runs on the home, give the home and every file in it to the user that runs it (chown -R)"),
            "{text}"
        );
        assert!(text.ends_with("nothing was written"), "{text}");
    }

    /// On a real home: a key file this process made is its own, so the guard passes; a home
    /// without a key file has no owner to read, and that is not a refusal. The guard writes
    /// nothing in either home.
    /// Caught mutant: refuse where the key file's owner cannot be read; make the lock file, or
    /// any other file, inside the guard.
    #[test]
    fn the_owner_guard_passes_on_a_home_of_this_user_and_writes_nothing() {
        let base = std::env::temp_dir().join(format!("hk_owner_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (own, empty) = (base.join("own"), base.join("empty"));
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(own.join("priv_validator_key.json"), b"[]").unwrap();

        ensure_home_owner(&own).expect("the key file is this user's own");
        assert_eq!(names(&own), vec!["priv_validator_key.json"], "the guard writes nothing");
        ensure_home_owner(&empty).expect("an owner that cannot be read is not a refusal");
        assert!(names(&empty).is_empty(), "the guard writes nothing");
        ensure_home_owner(&base.join("missing")).expect("a home that is not there is not refused by the guard");
        assert!(!base.join("missing").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A start removes the source names an earlier process left in the home, and only those:
    /// a name that ends in the source ending is gone, also when it is a second name of a
    /// state file, which stays whole under its own name; every other file, a write temp
    /// included, and a folder of that ending stay as they are. A home with nothing to remove
    /// and a home that is not there are no error.
    /// Caught mutant: leave the call out (the source names stay); remove by another ending
    /// (the write temp goes, or the source names stay).
    #[test]
    fn a_start_removes_left_over_source_names_and_nothing_else() {
        let home = std::env::temp_dir().join(format!("hk_left_over_sources_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let ending = hk_crypto::fsutil::CREATE_SOURCE_ENDING;
        let state = home.join("consensus_state_e2.bin");
        std::fs::write(&state, b"the state file").unwrap();
        let second_name = home.join(format!("consensus_state_e2.bin{ending}"));
        if std::fs::hard_link(&state, &second_name).is_err() {
            // a file system without hard links: a file of its own under the source name
            std::fs::write(&second_name, b"the state file").unwrap();
        }
        std::fs::write(home.join(format!("signer_reserve_e2.bin{ending}")), b"a source that was never linked").unwrap();
        std::fs::write(home.join("consensus_state_e2.tmp"), b"a write temp").unwrap();
        std::fs::write(home.join("sign_record.bin"), b"another file").unwrap();
        std::fs::create_dir_all(home.join(format!("folder{ending}"))).unwrap();

        remove_left_over_source_names(&home);
        assert_eq!(
            names(&home),
            vec![
                "consensus_state_e2.bin".to_string(),
                "consensus_state_e2.tmp".to_string(),
                format!("folder{ending}"),
                "sign_record.bin".to_string(),
            ]
        );
        assert_eq!(std::fs::read(&state).unwrap(), b"the state file", "the file stays whole under its own name");

        // nothing to remove, and a home that is not there: no panic, nothing made
        remove_left_over_source_names(&home);
        assert_eq!(names(&home).len(), 4);
        remove_left_over_source_names(&home.join("missing"));
        assert!(!home.join("missing").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The key handle a start builds holds no tree: it answers the public key of the seed's
    /// own tree, it signs nothing, and making it opens and makes no file in the home, where a
    /// state file of the seed's tree stands at its first leaf.
    /// Caught mutant: build the handle around the seed's tree and it signs from leaf 0; attach
    /// the home's state file at the start and the handle holds a tree.
    #[test]
    fn the_key_handle_a_start_builds_holds_no_tree_and_signs_nothing() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let home = std::env::temp_dir().join(format!("hk_start_handle_{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&home);
                std::fs::create_dir_all(&home).unwrap();
                let seed = [0x63u8; 32];
                let state = home.join("consensus_state.bin");
                let writer = HkPriv::from_seed(seed).into_persistent(state.clone());
                writer.sign(b"the first signature of the tree").expect("the writer signs");
                let written = std::fs::read(&state).unwrap();

                let app = App::new(home.clone(), None);
                let handle = app.load_private_key(seed);
                assert_eq!(handle.public(), writer.public());
                assert!(!handle.tree_attached(), "no tree is attached at the start");
                assert!(handle.sign(b"h=1 vote").is_none(), "and nothing can be signed");
                assert_eq!((handle.used(), handle.remaining()), (0, 0));
                assert_eq!(std::fs::read(&state).unwrap(), written, "the state file is as it was");
                assert_eq!(names(&home), vec!["consensus_state.bin"], "no file is made");
                let _ = std::fs::remove_dir_all(&home);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// The p2p settings: the mapping from the `[hk_p2p]` section, the start line, and the rule of
/// the line that names listed peer ids without an admitted connection. Every test here works
/// on values: none sets or reads a switch of the process.
///
/// Run: `cargo test --release --offline --locked -p hk-node p2p_settings -- --nocapture`
#[cfg(test)]
mod p2p_settings_tests {
    use super::{
        listed_ids_to_name, p2p_settings, p2p_start_line, p2p_start_line_with_environment, p2p_switches_not_in_effect,
        relay_shape_passes, P2pInEffect, P2pSettings, LISTED_LINE_AGAIN_SECS, LISTED_LOOK_EVERY,
    };
    use crate::config::HkP2pConfig;
    use malachitebft_network::{HkP2pLimits, HkSyncBudget};

    /// A peer id as text, of the key made from the seed `[tag; 32]`.
    fn peer_id(tag: u8) -> String {
        malachitebft_network::Keypair::ed25519_from_bytes([tag; 32])
            .expect("a 32-byte seed makes a key")
            .public()
            .to_peer_id()
            .to_string()
    }

    /// The settings of a config.toml without the section, for a node with three persistent
    /// peers.
    fn defaults() -> P2pSettings {
        p2p_settings(&HkP2pConfig::default(), 3)
    }

    /// A config.toml without the section maps to the defaults of the crates that hold the
    /// rules: the gossip gate, the check before relay, the stall close and the status rules of
    /// sync are on, and the close at the long identify deadline is off. A written key is the
    /// setting, and no other setting moves with it. A number is passed on as written, below
    /// its floor too: the crate's setter raises it.
    /// Caught mutant: map one key to another setting; switch the close at the long identify
    /// deadline on by default; raise or drop a number in the mapping.
    #[test]
    fn a_section_maps_to_its_settings_and_an_absent_key_to_the_default_of_its_crate() {
        let d = defaults();
        assert_eq!(d.limits, HkP2pLimits::default());
        assert_eq!(d.sync_budget, HkSyncBudget::default());
        assert_eq!(d.large_frames_total, malachitebft_network::hk_gate::HK_LARGE_FRAMES_TOTAL);
        assert!(d.gossip_gate, "the gossip gate is on");
        assert!(!d.identify_deadline_closes, "the close at the long identify deadline is off");
        assert!(d.relay_check, "the check before relay is on");
        assert!(d.stall_close, "the stall close is on");
        assert!(d.sync_status_rules, "the status rules of sync are on");
        assert!(d.listed_peer_ids.is_empty() && d.entries_left_out.is_empty());
        assert_eq!(d.persistent_peers_for_sync, Some(3));

        // each switch, written against its default: that setting alone moves
        let off = |section: HkP2pConfig| p2p_settings(&section, 3);
        assert_eq!(
            off(HkP2pConfig { gossip_gate: Some(false), ..HkP2pConfig::default() }),
            P2pSettings { gossip_gate: false, ..defaults() }
        );
        assert_eq!(
            off(HkP2pConfig { identify_deadline_closes: Some(true), ..HkP2pConfig::default() }),
            P2pSettings { identify_deadline_closes: true, ..defaults() }
        );
        assert_eq!(
            off(HkP2pConfig { relay_check: Some(false), ..HkP2pConfig::default() }),
            P2pSettings { relay_check: false, ..defaults() }
        );
        assert_eq!(
            off(HkP2pConfig { stall_close: Some(false), ..HkP2pConfig::default() }),
            P2pSettings { stall_close: false, ..defaults() }
        );
        // a switch written at its default changes nothing
        assert_eq!(
            off(HkP2pConfig {
                gossip_gate: Some(true),
                identify_deadline_closes: Some(false),
                relay_check: Some(true),
                stall_close: Some(true),
                sync_status_rules: Some(true),
                ..HkP2pConfig::default()
            }),
            defaults()
        );

        // each number, as written; a number below its floor is not changed here
        let numbers = off(HkP2pConfig {
            public_peers: Some(0),
            inbound_connections: Some(1),
            inbound_per_address: Some(7),
            new_per_address: Some(0),
            cooldown: Some(5),
            large_frames_total: Some(1),
            sync_public_in_service: Some(0),
            sync_listed_in_service: Some(9),
            sync_public_bytes: Some(10),
            sync_listed_bytes: Some(11),
            sync_peer_bytes: Some(12),
            ..HkP2pConfig::default()
        });
        assert_eq!(
            numbers.limits,
            HkP2pLimits {
                public_peers: 0,
                inbound_connections: 1,
                inbound_per_address: 7,
                new_per_address: 0,
                cooldown_secs: 5,
                ..HkP2pLimits::default()
            }
        );
        assert_eq!(numbers.large_frames_total, 1);
        assert_eq!(
            numbers.sync_budget,
            HkSyncBudget {
                public_in_service: 0,
                listed_in_service: 9,
                public_bytes: 10,
                listed_bytes: 11,
                peer_bytes: 12,
                ..HkSyncBudget::default()
            }
        );
        assert_eq!(
            P2pSettings { limits: d.limits, large_frames_total: d.large_frames_total, sync_budget: d.sync_budget, ..numbers },
            defaults(),
            "no switch moved with the numbers"
        );
        // one number alone leaves the others at their defaults
        let one = off(HkP2pConfig { public_peers: Some(2), ..HkP2pConfig::default() });
        assert_eq!(one.limits, HkP2pLimits { public_peers: 2, ..HkP2pLimits::default() });

        // the list: the entries that are peer ids are listed, an entry that is none is left
        // out and kept by its text for the line that names it
        let (a, b) = (peer_id(1), peer_id(2));
        let listed = off(HkP2pConfig {
            trusted_peer_ids: vec![a.clone(), "no peer id".to_string(), b.clone()],
            ..HkP2pConfig::default()
        });
        let mut both = vec![a, b];
        both.sort();
        assert_eq!(listed.listed_peer_ids, both);
        assert_eq!(listed.entries_left_out, vec!["no peer id".to_string()]);
        assert_eq!(P2pSettings { listed_peer_ids: Vec::new(), entries_left_out: Vec::new(), ..listed }, defaults());
    }

    /// The number of persistent peers goes to the sync crate only with the status rules on:
    /// with them off, no class of a peer is given to sync, and nothing is handed in.
    /// Caught mutant: hand the number in whatever the switch says; hand in none when it is on.
    #[test]
    fn the_persistent_peers_are_counted_for_sync_only_with_the_status_rules_on() {
        for configured in [0usize, 1, 3, 40] {
            let on = p2p_settings(&HkP2pConfig::default(), configured);
            assert!(on.sync_status_rules);
            assert_eq!(on.persistent_peers_for_sync, Some(configured));
            let written_on = p2p_settings(&HkP2pConfig { sync_status_rules: Some(true), ..HkP2pConfig::default() }, configured);
            assert_eq!(written_on.persistent_peers_for_sync, Some(configured));
            let off = p2p_settings(&HkP2pConfig { sync_status_rules: Some(false), ..HkP2pConfig::default() }, configured);
            assert!(!off.sync_status_rules);
            assert_eq!(off.persistent_peers_for_sync, None);
            // the switch moves nothing else
            assert_eq!(P2pSettings { sync_status_rules: true, persistent_peers_for_sync: Some(configured), ..off }, on);
        }
    }

    /// What is in effect on a node that runs every default.
    fn in_effect() -> P2pInEffect {
        P2pInEffect {
            limits: HkP2pLimits::default(),
            gossip_gate: true,
            identify_deadline_closes: false,
            listed_peer_ids: Vec::new(),
            relay_check: true,
            relay_shape_installed: true,
            large_frames_total: 8,
            stall_close: true,
            sync_status_rules: true,
            sync_budget: HkSyncBudget::default(),
        }
    }

    /// The start line names every key of the section with the value in effect and says that
    /// the shape check is installed. A switch that is off says in plain words what the node
    /// then does; a switch that is on says only that.
    /// Caught mutant: print a value under another key; leave a switch or the shape check out
    /// of the line; print the words of an off switch for one that is on.
    #[test]
    fn the_start_line_shows_every_value_in_effect_and_says_what_an_off_switch_means() {
        let v = P2pInEffect {
            limits: HkP2pLimits {
                public_peers: 21,
                inbound_connections: 61,
                inbound_per_address: 5,
                new_per_address: 9,
                cooldown_secs: 77,
                ..HkP2pLimits::default()
            },
            listed_peer_ids: vec![peer_id(1), peer_id(2), peer_id(3)],
            large_frames_total: 13,
            sync_budget: HkSyncBudget {
                public_in_service: 3,
                listed_in_service: 4,
                public_bytes: 5_000_001,
                listed_bytes: 6_000_002,
                peer_bytes: 7_000_003,
                ..HkSyncBudget::default()
            },
            ..in_effect()
        };
        let line = p2p_start_line(&v);
        assert!(line.starts_with("hk_p2p in effect: "), "{line}");
        for shown in [
            "public_peers = 21,",
            "inbound_connections = 61,",
            "inbound_per_address = 5,",
            "new_per_address = 9,",
            "cooldown = 77 s,",
            "trusted_peer_ids = 3 listed;",
            "gossip_gate on;",
            "identify_deadline_closes off (a connection of a peer this node does not dial that has not identified in time is counted and stays open);",
            "relay_check on;",
            "the shape check of this node is installed;",
            "large_frames_total = 13;",
            "stall_close on;",
            "sync_status_rules on;",
            "sync_public_in_service = 3,",
            "sync_listed_in_service = 4,",
            "sync_public_bytes = 5000001,",
            "sync_listed_bytes = 6000002,",
            "sync_peer_bytes = 7000003",
        ] {
            assert!(line.contains(shown), "{shown:?} in {line}");
        }
        assert!(!line.contains('\n'), "one line: {line}");
        // every key of the section is in the line
        for key in HkP2pConfig::KEYS {
            assert!(line.contains(key), "{key} in {line}");
        }
        // the one switch that is off by default is the only one that says what off means
        assert_eq!(line.matches(" off (").count(), 1, "{line}");

        // every switch the other way round, and no shape check
        let turned = P2pInEffect {
            gossip_gate: false,
            identify_deadline_closes: true,
            relay_check: false,
            relay_shape_installed: false,
            stall_close: false,
            sync_status_rules: false,
            ..in_effect()
        };
        let line = p2p_start_line(&turned);
        for shown in [
            "gossip_gate off (every peer is served from its first connection, and nothing is dropped or closed for the gate);",
            "identify_deadline_closes on, without effect while gossip_gate is off;",
            "relay_check off (a gossip message is relayed when it arrives; no shape check runs and no budget is kept);",
            "no shape check is installed: every gossip message passes it;",
            "stall_close off (a peer this node dials that takes no gossip message is counted and its connections stay);",
            "sync_status_rules off (sync follows the status of every peer);",
        ] {
            assert!(line.contains(shown), "{shown:?} in {line}");
        }
        assert_eq!(line.matches(" off (").count(), 4, "{line}");
        assert!(!line.contains("the shape check of this node is installed"), "{line}");

        // A value that acts only while another switch is on says so where that switch is
        // off, and says only "on" or "installed" where it is on.
        let with_the_gate = p2p_start_line(&P2pInEffect { identify_deadline_closes: true, ..in_effect() });
        assert!(
            with_the_gate.contains("gossip_gate on; identify_deadline_closes on; relay_check on;"),
            "{with_the_gate}"
        );
        assert!(!with_the_gate.contains("without effect"), "{with_the_gate}");
        let without_the_check = p2p_start_line(&P2pInEffect { relay_check: false, ..in_effect() });
        assert!(
            without_the_check
                .contains("the shape check of this node is installed and does not run while relay_check is off;"),
            "{without_the_check}"
        );
        assert!(!p2p_start_line(&in_effect()).contains("does not run while"), "the check runs where relay_check is on");
        // the line is a function of the values alone
        assert_eq!(p2p_start_line(&turned), line);
        assert_ne!(p2p_start_line(&in_effect()), line);
    }

    /// The line the node writes names, behind the values, each switch the environment set and
    /// that is in effect that way, with the environment value that set it. A switch the
    /// environment did not set is not named, and neither is one that is in effect the other
    /// way; with none to name, the line is the line of the values alone.
    /// Caught mutant: name every switch of the list whatever is in effect; name none; write
    /// the digit of the other state.
    #[test]
    fn the_start_line_names_the_switches_the_environment_set() {
        use crate::config::P2pSwitchByEnvironment;
        let gate_off = P2pSwitchByEnvironment { key: "gossip_gate", name: "HK_P2P_GOSSIP_GATE", on: false };
        let relay_off = P2pSwitchByEnvironment { key: "relay_check", name: "HK_P2P_RELAY_CHECK", on: false };
        let stall_on = P2pSwitchByEnvironment { key: "stall_close", name: "HK_P2P_STALL_CLOSE", on: true };
        let rules_off = P2pSwitchByEnvironment { key: "sync_status_rules", name: "HK_P2P_SYNC_STATUS_RULES", on: false };

        // nothing set by the environment: the line of the values alone
        let plain = p2p_start_line(&in_effect());
        assert_eq!(p2p_start_line_with_environment(&in_effect(), &[]), plain);

        // the gate and the status rules are off as the environment set them and the stall
        // close is on as it set it; the check before relay is on although the environment
        // set it off, so it is not named
        let v = P2pInEffect { gossip_gate: false, sync_status_rules: false, ..in_effect() };
        let line = p2p_start_line_with_environment(&v, &[gate_off, relay_off, stall_on, rules_off]);
        let values = p2p_start_line(&v);
        assert_eq!(
            line,
            format!(
                "{values}; set by the environment, which wins over config.toml: gossip_gate by HK_P2P_GOSSIP_GATE=0, stall_close by HK_P2P_STALL_CLOSE=1, sync_status_rules by HK_P2P_SYNC_STATUS_RULES=0"
            )
        );
        assert!(!line.contains("HK_P2P_RELAY_CHECK"), "{line}");
        assert!(!line.contains('\n'), "one line: {line}");

        // no switch of the list is in effect as the environment set it: the values alone
        assert_eq!(p2p_start_line_with_environment(&in_effect(), &[gate_off, relay_off, rules_off]), plain);
    }

    /// A switch that is in effect as it was asked is not named; one that is not is named by
    /// its key.
    #[test]
    fn a_switch_that_is_not_in_effect_as_asked_is_named_by_its_key() {
        let asked = defaults();
        assert!(p2p_switches_not_in_effect(&asked, &in_effect()).is_empty());
        let other = P2pInEffect { gossip_gate: false, stall_close: false, ..in_effect() };
        assert_eq!(p2p_switches_not_in_effect(&asked, &other), vec!["gossip_gate", "stall_close"]);
        let all = P2pInEffect {
            gossip_gate: false,
            identify_deadline_closes: true,
            relay_check: false,
            stall_close: false,
            sync_status_rules: false,
            ..in_effect()
        };
        assert_eq!(
            p2p_switches_not_in_effect(&asked, &all),
            vec!["gossip_gate", "identify_deadline_closes", "relay_check", "stall_close", "sync_status_rules"]
        );
        // a number that its setter raised is no switch
        let raised = P2pInEffect { large_frames_total: 99, ..in_effect() };
        assert!(p2p_switches_not_in_effect(&asked, &raised).is_empty());
    }

    /// The listed ids without an admitted connection are named from the first look on, one
    /// minute after the start, and then at most once in ten minutes while one is without. An
    /// id with an admitted connection is never named, and a node whose listed ids all stand
    /// admitted writes no line. Every time is a number of seconds: no clock is read.
    /// Caught mutant: name an id before the first look; name an admitted id; write the line
    /// again inside the ten minutes; never write it again.
    #[test]
    fn listed_ids_without_an_admitted_connection_are_named_after_a_minute_and_then_at_most_every_ten() {
        let first = LISTED_LOOK_EVERY.as_secs();
        assert_eq!((first, LISTED_LINE_AGAIN_SECS), (60, 600));
        let (a, b, c) = (peer_id(1), peer_id(2), peer_id(3));
        let listed = vec![a.clone(), b.clone(), c.clone()];
        let nobody: Vec<String> = Vec::new();

        // before the first look nothing is named, whoever is connected
        for secs in [0, 1, 30, first - 1] {
            assert!(listed_ids_to_name(&listed, &nobody, secs, None).is_empty(), "{secs}");
        }
        // at the first look: every listed id without an admitted connection, in the list's order
        assert_eq!(listed_ids_to_name(&listed, &nobody, first, None), listed);
        assert_eq!(listed_ids_to_name(&listed, &[b.clone()], first, None), vec![a.clone(), c.clone()]);
        // an admitted peer that is not listed changes nothing
        assert_eq!(listed_ids_to_name(&listed, &[peer_id(9), b.clone()], first, None), vec![a.clone(), c.clone()]);
        // all admitted: no line, at any time
        for secs in [first, 600, 100_000] {
            assert!(listed_ids_to_name(&listed, &listed, secs, None).is_empty(), "{secs}");
            assert!(listed_ids_to_name(&listed, &listed, secs, Some(first)).is_empty(), "{secs}");
        }
        // after a line: none for ten minutes, then again while an id is without
        let told = Some(first);
        for secs in [first, first + 60, first + LISTED_LINE_AGAIN_SECS - 1] {
            assert!(listed_ids_to_name(&listed, &nobody, secs, told).is_empty(), "{secs}");
        }
        assert_eq!(listed_ids_to_name(&listed, &nobody, first + LISTED_LINE_AGAIN_SECS, told), listed);
        assert_eq!(listed_ids_to_name(&listed, &[a.clone(), b.clone()], first + LISTED_LINE_AGAIN_SECS + 60, told), vec![c.clone()]);
        // an id that loses its connection later is named at the next look, when no line was
        // written in the last ten minutes
        assert_eq!(listed_ids_to_name(&listed, &[a.clone(), b.clone()], 5_000, None), vec![c]);
        // no listed id: nothing to name
        assert!(listed_ids_to_name(&[], &nobody, 100_000, None).is_empty());
    }

    /// The shape check the node installs has the type the network crate's setter takes, and
    /// it answers false for bytes that are no message of a gossip channel.
    #[test]
    fn the_shape_check_of_the_node_answers_false_for_bytes_that_are_no_message() {
        let check: fn(malachitebft_network::Channel, &[u8]) -> bool = relay_shape_passes;
        for channel in [
            malachitebft_network::Channel::Consensus,
            malachitebft_network::Channel::Liveness,
            malachitebft_network::Channel::ProposalParts,
        ] {
            assert!(!check(channel, &[]), "{channel:?}: no bytes are no message");
            assert!(!check(channel, &[0xFF; 3]), "{channel:?}: three bytes are no message");
        }
    }
}

/// The stall time of a seat's reserve and the engine's interval for a vote it holds without
/// a signature are made of the same configured step timeouts: the stall time is twice that
/// interval, and never below 12 s. Both are pure functions of plain values; no engine runs.
///
/// Run: `cargo test --release --offline --locked -p hk-node stall_time_pin -- --nocapture`
#[cfg(test)]
mod stall_time_pin_tests {
    use std::time::Duration;

    use malachitebft_app_channel::app::config::TimeoutConfig;
    use malachitebft_app_channel::app::engine::consensus::{rebroadcast_duration, step_timeouts_sum};

    use super::stall_time_of;

    fn timeouts(propose_ms: u64, prevote_ms: u64, precommit_ms: u64) -> TimeoutConfig {
        let ms = Duration::from_millis;
        TimeoutConfig {
            timeout_propose: ms(propose_ms),
            timeout_propose_delta: ms(500),
            timeout_prevote: ms(prevote_ms),
            timeout_prevote_delta: ms(250),
            timeout_precommit: ms(precommit_ms),
            timeout_precommit_delta: ms(125),
            // A value that is no sum of the three: a time read from this field is another number.
            timeout_rebroadcast: ms(1),
        }
    }

    /// For every set of configured step timeouts the stall time is the higher of 12 s and
    /// twice the interval at which the engine asks a seat again for a vote it owes, whatever
    /// the running timeouts of the height have grown to. The config.toml the generator
    /// writes gives 6 s for the interval and 12 s for the stall time.
    /// Caught mutant: take the stall time from the running timeouts, from one step alone or
    /// from a constant, and the cases with other timeouts fail; drop the floor and the short
    /// ones fail.
    #[test]
    fn the_stall_time_is_twice_the_engines_interval_for_an_owed_vote_and_at_least_twelve_seconds() {
        let floor = hk_consensus::STALL_TIME_FLOOR;
        assert_eq!(floor, Duration::from_secs(12));
        for (propose, prevote, precommit) in [(2_000, 2_000, 2_000), (3_000, 1_000, 2_000), (4_000, 3_500, 2_750), (500, 500, 500), (0, 0, 0), (9_000, 100, 1)] {
            let configured = timeouts(propose, prevote, precommit);
            // The running step timeouts of a height in which timeouts elapsed: they have grown.
            let running = timeouts(propose + 5_000, prevote + 2_500, precommit + 1_250);
            let interval = rebroadcast_duration(&running, &configured, true);
            assert_eq!(interval, step_timeouts_sum(&configured), "the interval of a seat that owes a vote");
            assert_eq!(stall_time_of(&configured), (interval * 2).max(floor), "{propose} {prevote} {precommit}");
            assert!(stall_time_of(&configured) >= floor);
        }
        assert_eq!(stall_time_of(&timeouts(3_000, 1_000, 2_000)), Duration::from_secs(12));
        assert_eq!(stall_time_of(&timeouts(4_000, 3_500, 2_750)), Duration::from_millis(20_500));
        assert_eq!(stall_time_of(&timeouts(500, 500, 500)), Duration::from_secs(12), "the floor");

        // The config.toml the generator writes, read as the node reads it.
        let text = crate::config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false);
        let config: crate::config::Config = toml::from_str(&text).expect("the generated config.toml loads");
        let step = &config.consensus.timeouts;
        assert_eq!(rebroadcast_duration(step, step, true), Duration::from_secs(6));
        assert_eq!(stall_time_of(step), Duration::from_secs(12));
        // A clock that is given this stall time holds it.
        let clock = hk_consensus::StallClock::new();
        assert_eq!(clock.stall_time(), None);
        clock.set_stall_time(stall_time_of(step));
        assert_eq!(clock.stall_time(), Some(Duration::from_secs(12)));
    }
}

/// The engine's log at a start that is lower than the height the log names: the copy that
/// is kept beside the log before the engine starts it again, and the height a log names
/// for the guards of a start. No engine runs here: a log is a file written through the
/// engine's own log crate into a home under the OS temp dir.
///
/// Run: `cargo test --release --offline --locked -p hk-node lower_start_log -- --nocapture`
#[cfg(test)]
mod lower_start_log_tests {
    use super::*;
    use malachitebft_app_channel::app::wal::Log as EngineLog;

    /// An entry every reader of the log decodes: a propose timeout of round 0 (the tag, the
    /// step, the round).
    const TIMEOUT: &[u8] = &[0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];

    fn home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_lower_start_log_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("wal")).unwrap();
        dir
    }

    /// A log of height `sequence` with `entries`, written into `home` through the engine's
    /// log crate and closed.
    fn write_log(home: &std::path::Path, sequence: u64, entries: &[&[u8]]) -> PathBuf {
        let path = engine_log_path(home);
        let _ = std::fs::remove_file(&path);
        let mut log = EngineLog::open(&path).expect("a new log opens");
        log.restart(sequence).expect("the sequence is written");
        for entry in entries {
            log.append(*entry).expect("an entry is written");
        }
        log.flush().expect("the log is flushed");
        path
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A node that starts below the height its engine log names has the log copied beside
    /// itself, as `consensus.wal.kept`, before the engine starts the log again: the copy
    /// has the log's bytes, the log itself is not touched, and one copy is kept, the
    /// newest. A start at the log's height or above it copies nothing, and neither does a
    /// log without entries. The line of the copy says what the lower start costs the seat.
    /// Caught mutant: copy at every start and the first two assertions fail; keep the
    /// first copy and the bytes of the second lower start are not the kept ones.
    #[test]
    fn the_engine_log_is_kept_beside_itself_before_a_lower_start_empties_it_and_one_copy_is_kept() {
        let home = home("kept");
        let wal = home.join("wal");
        let path = write_log(&home, 9, &[TIMEOUT, TIMEOUT]);
        let first = std::fs::read(&path).unwrap();
        let log = settle_engine_log(&home, true).expect("the start goes on");
        assert_eq!(engine_log_height(&log), Some(9));

        // A start at the height the log names, and one above it: the engine replays the
        // log or the height is decided; nothing is copied.
        assert_eq!(keep_engine_log_before_a_lower_start(&home, &log, 9, 9, true), None);
        assert_eq!(keep_engine_log_before_a_lower_start(&home, &log, 10, 9, true), None);
        assert_eq!(names(&wal), vec!["consensus.wal".to_string()]);

        // A start below it: the log is kept, whole, and stays as it is.
        let kept = keep_engine_log_before_a_lower_start(&home, &log, 6, 9, true).expect("the log is kept");
        assert_eq!(kept, wal.join("consensus.wal.kept"));
        assert_eq!(std::fs::read(&kept).unwrap(), first);
        assert_eq!(std::fs::read(&path).unwrap(), first, "the log itself is as it was");
        assert_eq!(names(&wal), vec!["consensus.wal".to_string(), "consensus.wal.kept".to_string()]);

        // A later lower start, with another log: one copy is kept, the newest.
        let path = write_log(&home, 12, &[TIMEOUT, TIMEOUT, TIMEOUT]);
        let second = std::fs::read(&path).unwrap();
        assert_ne!(second, first);
        let log = settle_engine_log(&home, false).expect("the start goes on");
        assert_eq!(keep_engine_log_before_a_lower_start(&home, &log, 7, 13, false), Some(kept.clone()));
        assert_eq!(std::fs::read(&kept).unwrap(), second);
        assert_eq!(names(&wal), vec!["consensus.wal".to_string(), "consensus.wal.kept".to_string()]);

        // A log without entries holds nothing to keep: the copy that stands stays.
        let no_entries: &[&[u8]] = &[];
        write_log(&home, 15, no_entries);
        let log = settle_engine_log(&home, true).expect("the start goes on");
        assert_eq!(engine_log_height(&log), Some(15));
        assert_eq!(keep_engine_log_before_a_lower_start(&home, &log, 7, 15, true), None);
        assert_eq!(std::fs::read(&kept).unwrap(), second);

        // What a lower start costs the seat, in the line of the copy.
        let under_record = lower_start_price(9, true);
        assert!(
            under_record.contains("at the height its sign record stands at (height 9) this seat signs nothing new"),
            "{under_record}"
        );
        let closed = lower_start_price(13, false);
        assert!(
            closed.contains("signs nothing below height 13") && closed.contains("signs again from that height"),
            "{closed}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The height the engine's log names, for the guards of a start: the sequence of a log
    /// that was started for a height. A log the engine made and never started a height
    /// with names none, and neither do a home without a log, a file of no bytes and a log
    /// that was set aside.
    /// Caught mutant: answer the sequence of every log whose header reads, and a log made
    /// by a start that went no further would count as the log of a seat.
    #[test]
    fn a_log_that_was_never_started_for_a_height_names_no_height() {
        let home = home("names");
        assert_eq!(engine_log_height(&settle_engine_log(&home, false).unwrap()), None, "no log");
        // the log as the engine makes it when it finds none: its header names height 0
        drop(EngineLog::open(engine_log_path(&home)).expect("a new log opens"));
        let made = settle_engine_log(&home, false).expect("the start goes on");
        assert!(matches!(made, LogAtStart::Holds { sequence: 0, entries: 0, .. }), "{made:?}");
        assert_eq!(engine_log_height(&made), None);
        assert_eq!(engine_log_height(&LogAtStart::Empty), None);
        assert_eq!(engine_log_height(&LogAtStart::SetAside(home.join("wal").join("consensus.wal.unreadable"))), None);
        let no_entries: &[&[u8]] = &[];
        write_log(&home, 1, no_entries);
        assert_eq!(engine_log_height(&settle_engine_log(&home, false).unwrap()), Some(1));
        let _ = std::fs::remove_dir_all(&home);
    }
}
