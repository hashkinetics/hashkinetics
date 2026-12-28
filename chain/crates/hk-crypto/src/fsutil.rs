//! fsutil — durable atomic file writes: the ONE routine every state-bearing file goes
//! through (the consensus signer state, the node's key/account files, the block log and
//! snapshots, the wallets' reserve-then-advance counters).
//!
//! `write_atomic` = tmp → write → fsync(file) → rename → **fsync(directory)**. Rename
//! replaces the destination on both Unix and Windows, so a crash leaves either the old or
//! the new file — never a torn one; the two fsyncs are what make the NEW file the one that
//! survives.
//!
//! R16 (external report, 2026-09-22; v0.19.4): the rename alone is NOT durable on POSIX.
//! The new directory entry lives in the directory's metadata, which the kernel may still
//! hold in memory after `rename` returns; a power loss / kernel panic / host reset before
//! the next journal commit can bring the machine back with the OLD file still in place.
//! For a stateful signer that is the one failure that must never happen: the old file
//! carries a lower leaf counter, the signer would resume there, and a leaf would be signed
//! twice (LM-OTS key material leaks; repeated reuse of one leaf — a crash-looping node —
//! makes forgery cheap). So after the rename the parent directory is opened and `fsync`ed,
//! which is what makes the rename durable (same discipline as SQLite and Postgres). The
//! write returns only once BOTH the bytes and the directory entry are on stable storage;
//! whatever depends on the write (a signature, a reservation) is released after that.
//!
//! R17 (L-1, reported 2026-10-06): the R16 fix had landed in `hashsig` only. Three sibling
//! copies of the same tmp+fsync+rename routine — the node's secret files (`hk-node/keys.rs`),
//! the wallets' `account.json` / `shield.json` (`hk-wallet-core/vault.rs`; the shielded WOTS
//! leaf counter is exactly the R16 class, no on-chain nonce overrides it) and the node store
//! (`hk-node/store.rs`, whose comment claimed "the same discipline as the signer state") —
//! still ended at the rename. One helper here, every caller goes through it, so the
//! discipline cannot drift again.
//!
//! Private writes, for files that are their owner's alone: `write_atomic_private` is the
//! same routine with a temp file that is created new with mode 0600, so the file is private
//! from its first byte. `create_new_durable` makes a file only where no entry of that name
//! exists, through a source name beside it that no release opens as a write temp, and
//! answers whether it made the file. Neither of the two ever removes or truncates the
//! destination. `write_atomic_private` serves one caller at a time per destination (its temp
//! name is one per file); every call of `create_new_durable` writes under a source name of
//! its own, so two calls for one destination never write through one name.
//!
//! What this does NOT do: create the parent directory (a missing parent is an error — the
//! caller decides where files live, and the signer relies on the refusal), defeat storage
//! that acknowledges fsync without honouring it, or protect a file restored from an older
//! backup (operational failures; see the durability notes in `hashsig`).
//!
//! Windows has no directory fsync; NTFS journals directory metadata itself and the
//! validators run on Linux. On non-Unix targets only the file is synced.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Durably replace `path` with `bytes`. The temp file is `path.with_extension("tmp")` (so
/// `state.bin` goes through `state.tmp`), no permission change. See the module docs.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, &path.with_extension("tmp"), bytes, None)
}

/// [`write_atomic`] with the temp path chosen by the caller and an optional Unix mode.
///
/// - `tmp` must sit on the same filesystem as `path` (rename is not a copy). The wallets
///   use `account.json.tmp` beside `account.json`, where `with_extension` would give
///   `account.tmp`.
/// - `mode` is applied to the temp file after its bytes are synced and before the rename,
///   best-effort: `0o600` for the node's secret files, and a failing chmod (a drvfs mount,
///   an exotic filesystem) must not block a reserve-then-sign write. Ignored off Unix.
pub fn write_atomic_with(path: &Path, tmp: &Path, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    {
        let mut f = std::fs::File::create(tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    set_mode(tmp, mode);
    std::fs::rename(tmp, path)?;
    sync_parent_dir(path)
}

/// fsync the directory that holds `path` (Unix) — makes a preceding create / rename
/// durable. A bare file name (no parent component) syncs the current directory.
#[cfg(unix)]
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    std::fs::File::open(&dir)?.sync_all()
}

/// No directory fsync off Unix (NTFS journals directory metadata itself).
#[cfg(not(unix))]
pub fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_mode(tmp: &Path, mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(m) = mode {
        let _ = std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(m));
    }
}

#[cfg(not(unix))]
fn set_mode(_tmp: &Path, _mode: Option<u32>) {}

/// The ending of every source name of [`create_new_durable`]: `state.bin` is written under a
/// name that starts with `state.bin.` and ends in `.link-src`, and gets its own name from
/// there. No release of this node opens a name of this ending as a write temp (every write
/// temp ends in `.tmp`), so a file that still carries such a second name is never written
/// through it.
pub const CREATE_SOURCE_ENDING: &str = ".link-src";

/// The numbers that tell the source names of one process apart ([`create_source`]).
static SOURCE_NUMBER: AtomicU64 = AtomicU64::new(0);

/// How many source names one call of [`create_new_durable`] tries before it gives up.
const SOURCE_NAME_TRIES: u32 = 64;

/// The temp name of [`write_atomic_private`] for `path`: `path.with_extension("tmp")`, the
/// name [`write_atomic`] uses, so a state file has one temp name in every release. A `path`
/// that is its own temp name (it ends in `.tmp`, or it has no file name) is refused: the
/// routine removes what stands at the temp name, and it never removes `path`.
pub fn private_tmp_path(path: &Path) -> std::io::Result<std::path::PathBuf> {
    let tmp = path.with_extension("tmp");
    if tmp.as_path() == path {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no temp name of its own", path.display()),
        ));
    }
    Ok(tmp)
}

/// The base source name of [`create_new_durable`] for `path`: the file name of `path` with
/// [`CREATE_SOURCE_ENDING`] appended, in the same directory (a hard link does not cross
/// file systems). A `path` without a file name is refused. No call writes under this name:
/// each call writes under a name of its own that starts with the file name of `path` and
/// has the same ending. A call removes whatever stands at the base name as a name before it
/// writes anything, and an entry there that cannot be removed so (a folder) ends the call
/// with that error and nothing made.
pub fn create_source_path(path: &Path) -> std::io::Result<std::path::PathBuf> {
    match path.file_name() {
        Some(name) => {
            let mut source = name.to_os_string();
            source.push(CREATE_SOURCE_ENDING);
            Ok(path.with_file_name(source))
        }
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )),
    }
}

/// Durably replace `path` with `bytes` in a file that is its owner's alone from its first
/// byte: the temp file is created new with mode 0600 (Unix), never created wider and
/// narrowed afterwards, and the rename brings that file, with its mode, to `path`.
///
/// The steps: whatever stands at the temp name ([`private_tmp_path`]) is removed as a name,
/// so it lends the new file neither its mode nor its bytes and a link there is never
/// written through; the temp is created only if no entry of that name exists; then write,
/// fsync(file), rename over `path`, fsync(directory), as in the module docs. A missing
/// parent is an error. `path` is only ever replaced by the rename, never removed and never
/// written in place: a caller that keeps a link at a name passes the path the link leads
/// to. A temp that an error leaves behind is removed by the next write.
///
/// An error of the first two steps names the temp file: what stands at the temp name could
/// not be removed as a name (a folder there, for one; the text says to remove it by hand),
/// or the temp file could not be created. The kind of the error is the kind of the step's.
///
/// Off Unix the same steps run without the mode.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = private_tmp_path(path)?;
    {
        let mut f = create_tmp(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    sync_parent_dir(path)
}

/// Make `path` with `bytes` ONLY where no entry of that name exists, durably, and answer
/// whether this call made it. `Ok(false)`: an entry of any kind (a file, a directory, a
/// link, also one that leads nowhere) already has the name, and it is untouched.
///
/// The bytes are written and synced under a source name that is this call's alone: the
/// file name of `path`, the process id and a number no other call of the process gets,
/// and [`CREATE_SOURCE_ENDING`]. The source is a file that is its owner's alone from its
/// first byte (created new, mode 0600 on Unix; a name that is taken is left as it is and
/// the next number is tried). A hard link then gives that file the name `path`: the link
/// is refused when the name exists, so nothing is ever replaced, and the name never shows
/// a part of the bytes. The source name is removed on every way out of this function, also
/// on an error, and the directory is synced once the file is made. A process that ends
/// between the link and the removal leaves the source name as a second name of the whole
/// file; [`remove_stale_sources`] removes it, and no release writes through a name of that
/// ending. Whatever stands at the base source name ([`create_source_path`]) beforehand is
/// removed as a name first and is never written through; an entry there that cannot be
/// removed so ends the call with that error and nothing made.
///
/// Where the file system gives no hard links (the link answers `Unsupported` or
/// `PermissionDenied`), the file is created at `path` itself, only if no entry of that
/// name exists, private from its first byte, written and synced. A process that ends
/// inside that write can leave a file shorter than `bytes`; the same holds when that
/// write answers an error, because this function never removes `path`. A reader of such
/// a file must class a short file as damaged.
///
/// An error can come after the file was made (the removal of the source name, the sync of
/// the directory): the caller reads `path` again rather than assume that it is absent.
/// Two calls for one `path` at the same time, in one process or in two, share no source
/// name: with hard links exactly one of them makes the file, with its own bytes whole, and
/// the other answers `Ok(false)`.
pub fn create_new_durable(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    remove_name(&create_source_path(path)?)?;
    let (file, source) = create_source(path)?;
    let made = link_from_source(file, &source, path, bytes);
    let removed = remove_name(&source);
    let made = made?;
    if made {
        sync_parent_dir(path)?;
    }
    removed?;
    Ok(made)
}

/// Remove the source names of [`create_new_durable`] that a process which ended early left
/// in `dir`, and answer how many were removed. It touches only names that end in
/// [`CREATE_SOURCE_ENDING`], never a directory, and never the file a source name was
/// linked to: removing the second name leaves that file whole under its own name. Call it
/// before the first [`create_new_durable`] of a run, not beside one.
pub fn remove_stale_sources(dir: &Path) -> std::io::Result<usize> {
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name.len() <= CREATE_SOURCE_ENDING.len() || !name.ends_with(CREATE_SOURCE_ENDING) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            continue;
        }
        sources.push(entry.path());
    }
    let mut removed = 0usize;
    for source in &sources {
        match std::fs::remove_file(source) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    match sources.first() {
        Some(source) if removed > 0 => sync_parent_dir(source)?,
        _ => {}
    }
    Ok(removed)
}

/// Create the temp file of [`write_atomic_private`] at `name` and hand back the open, empty
/// file. Whatever stands at `name` is removed as a name first (nothing there is fine); the
/// file is then created only if no entry of that name exists, with mode 0600 at its creation
/// on Unix. So the file is its owner's alone before its first byte, and an entry that was at
/// the name beforehand gives it neither a mode nor a way to another file. An error of either
/// step names `name` and keeps its kind; the one of the removal says to remove the entry by
/// hand.
fn create_tmp(name: &Path) -> std::io::Result<std::fs::File> {
    remove_name(name).map_err(|e| {
        in_step(e, format!("what stands at the temp name {} could not be removed, remove it by hand", name.display()))
    })?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    private_at_creation(&mut options);
    options.open(name).map_err(|e| in_step(e, format!("the temp file {} could not be created", name.display())))
}

/// `e` with the step that answered it in front of its text. The kind stays.
fn in_step(e: std::io::Error, step: String) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("{step}: {e}"))
}

/// Create the source file of one call of [`create_new_durable`] for `path` and hand back the
/// open, empty file with its name. The name is this call's alone: the file name of `path`,
/// then the process id and a number that no other call of this process gets, then
/// [`CREATE_SOURCE_ENDING`], in the directory of `path`. The file is created only if no
/// entry of that name exists, with mode 0600 at its creation on Unix. A name that is taken
/// (by a source an earlier process of the same id left, or by another process of that id)
/// is left as it is and the next number is tried, so two calls never write through one
/// source name. A `path` without a file name is refused.
fn create_source(path: &Path) -> std::io::Result<(std::fs::File, std::path::PathBuf)> {
    let name = match path.file_name() {
        Some(name) => name,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} has no file name", path.display()),
            ))
        }
    };
    for _ in 0..SOURCE_NAME_TRIES {
        let number = SOURCE_NUMBER.fetch_add(1, Ordering::Relaxed);
        let mut source = name.to_os_string();
        source.push(format!(".{}.{number}", std::process::id()));
        source.push(CREATE_SOURCE_ENDING);
        let source = path.with_file_name(source);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        private_at_creation(&mut options);
        match options.open(&source) {
            Ok(file) => return Ok((file, source)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("every source name tried for {} is taken", path.display()),
    ))
}

#[cfg(unix)]
fn private_at_creation(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn private_at_creation(_options: &mut std::fs::OpenOptions) {}

/// Remove the directory entry `name` itself (a link is removed, not what it leads to).
/// Nothing at that name is fine.
fn remove_name(name: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(name) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The steps of [`create_new_durable`] up to the name `path`: the bytes written and synced
/// into `file`, the open, empty source of this call that stands at `source`; then the link,
/// or the in-place way where the file system gives no hard links. The caller removes the
/// source name and syncs the directory.
fn link_from_source(mut file: std::fs::File, source: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    match std::fs::hard_link(source, path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) if without_hard_links(&e) => create_new_in_place(path, bytes),
        Err(e) => Err(e),
    }
}

/// The error kinds a hard link answers with where the file system has none: `Unsupported`,
/// and `PermissionDenied` (the answer of Linux for such a file system). A directory that
/// really refuses the caller answers the in-place creation with its own error, so taking
/// that kind for a missing feature replaces nothing and hides no refusal.
fn without_hard_links(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied)
}

/// [`create_new_durable`] without a hard link: create `path` itself, only if no entry of
/// that name exists and private from its first byte, write, fsync(file). `Ok(false)` when
/// the name exists. The caller syncs the directory.
fn create_new_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    private_at_creation(&mut options);
    let mut f = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("hk_fsutil_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The contract every counter file relies on: the bytes land under the final name, a
    /// second write replaces them, the parent is left as found and no `.tmp` survives a
    /// completed write.
    #[test]
    fn write_atomic_writes_renames_and_leaves_no_tmp() {
        let dir = scratch("basic");
        let path = dir.join("state.bin");
        write_atomic(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(!path.with_extension("tmp").exists(), "no temp file may survive a completed write");
        assert!(dir.is_dir(), "the parent directory is untouched");
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.bin")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The wallets' convention (`account.json.tmp` beside `account.json`, where
    /// `with_extension` would give `account.tmp`) and the node's 0600 secret files.
    #[test]
    fn write_atomic_with_honours_tmp_name_and_mode() {
        let dir = scratch("with");
        let path = dir.join("account.json");
        let tmp = dir.join("account.json.tmp");
        write_atomic_with(&path, &tmp, b"{}", Some(0o600)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert!(!tmp.exists());
        assert!(!dir.join("account.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A missing parent is an error, never silently created: the signer relies on this to
    /// refuse a persistence path it cannot write (`hashsig` test `attach_persistence…`).
    #[test]
    fn write_atomic_refuses_a_missing_parent() {
        let dir = scratch("missing");
        let path = dir.join("nope").join("state.bin");
        assert!(write_atomic(&path, b"x").is_err());
        assert!(!path.exists());
        assert!(!dir.join("nope").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bare file name (no parent component) syncs the current directory instead of
    /// failing (`sync_parent_dir` falls back to `.`).
    #[test]
    fn bare_file_name_syncs_the_current_directory() {
        let name = std::path::PathBuf::from(format!("hk_fsutil_cwd_{}.bin", std::process::id()));
        write_atomic(&name, b"x").unwrap();
        assert_eq!(std::fs::read(&name).unwrap(), b"x");
        sync_parent_dir(&name).unwrap();
        let _ = std::fs::remove_file(&name);
    }

    /// The names a directory holds, sorted.
    fn names_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The permission bits of the entry at `path` itself (a link is not followed).
    #[cfg(unix)]
    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// The temp file of a private write is its owner's alone before any byte is in it, and
    /// whatever stood at the temp name gives the new file neither its mode nor a way to
    /// another file.
    #[cfg(unix)]
    #[test]
    fn a_private_write_makes_its_temp_file_owner_only_at_creation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("private_tmp");
        let path = dir.join("state.bin");
        let tmp = private_tmp_path(&path).unwrap();
        assert_eq!(tmp, dir.join("state.tmp"));

        let f = create_tmp(&tmp).unwrap();
        let meta = f.metadata().unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "private before any byte");
        drop(f);

        // A temp of mode 0644 with bytes of its own stands at the name: the new temp is a
        // new, empty, private file.
        std::fs::write(&tmp, b"bytes of an earlier write").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        let f = create_tmp(&tmp).unwrap();
        let meta = f.metadata().unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        drop(f);

        // The same through the whole write: the file under the final name is private.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic_private(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(mode_of(&path), 0o600);
        assert!(std::fs::symlink_metadata(&tmp).is_err(), "no temp file may survive a completed write");

        // A link at the temp name is removed as a name: what it leads to keeps its bytes.
        let target = dir.join("elsewhere.bin");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        write_atomic_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());
        assert_eq!(mode_of(&path), 0o600);

        // So is a second name of another file at the temp name.
        std::fs::hard_link(&target, &tmp).unwrap();
        write_atomic_private(&path, b"third").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&path).unwrap(), b"third");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(names_in(&dir), vec!["elsewhere.bin", "state.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file is made only where none was: the first call makes it, private and with its
    /// bytes, and says so; the second call says no and leaves the first bytes. No source
    /// name is left in either case.
    #[test]
    fn create_new_durable_makes_a_file_only_where_none_was() {
        let dir = scratch("create_new");
        let path = dir.join("state.bin");
        assert!(create_new_durable(&path, b"first").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&path), 0o600);
        }
        assert_eq!(names_in(&dir), vec!["state.bin"]);

        assert!(!create_new_durable(&path, b"second").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&path), 0o600);
        }
        assert_eq!(names_in(&dir), vec!["state.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An entry of any kind holds its name, also a link that leads nowhere: nothing is made
    /// at it or behind it. And whatever stood at the source name gives the new file neither
    /// its mode nor a way to another file.
    #[cfg(unix)]
    #[test]
    fn create_new_durable_counts_every_entry_and_takes_nothing_from_the_source_name() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("create_kinds");
        let target = dir.join("elsewhere.bin");
        std::fs::write(&target, b"keep").unwrap();

        let path = dir.join("state.bin");
        let nowhere = dir.join("nowhere.bin");
        std::os::unix::fs::symlink(&nowhere, &path).unwrap();
        assert!(!create_new_durable(&path, b"first").unwrap());
        assert!(!create_new_in_place(&path, b"first").unwrap());
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        assert!(std::fs::symlink_metadata(&nowhere).is_err(), "nothing is made behind a link");
        assert_eq!(names_in(&dir), vec!["elsewhere.bin", "state.bin"]);
        std::fs::remove_file(&path).unwrap();

        // A link at the source name is removed as a name: what it leads to keeps its bytes.
        let source = create_source_path(&path).unwrap();
        std::os::unix::fs::symlink(&target, &source).unwrap();
        assert!(create_new_durable(&path, b"first").unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());
        assert_eq!(mode_of(&path), 0o600);

        // A source of mode 0644 with bytes of its own lends neither.
        let other = dir.join("reserve.bin");
        let other_source = create_source_path(&other).unwrap();
        std::fs::write(&other_source, b"bytes of an earlier run").unwrap();
        std::fs::set_permissions(&other_source, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(create_new_durable(&other, b"second").unwrap());
        assert_eq!(std::fs::read(&other).unwrap(), b"second");
        assert_eq!(mode_of(&other), 0o600);
        assert_eq!(names_in(&dir), vec!["elsewhere.bin", "reserve.bin", "state.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that still carries its source name as a second name (a process ended between
    /// the link and the removal) stays whole through later writes: a private write and a
    /// write of `write_atomic` each put the new bytes under the name through a temp of
    /// their own, never through the second name. `remove_stale_sources` then removes that
    /// name and nothing else.
    #[test]
    fn a_file_with_its_source_name_beside_it_is_written_whole_and_the_name_is_then_removed() {
        for private in [true, false] {
            let dir = scratch(if private { "two_names_private" } else { "two_names_plain" });
            let path = dir.join("state.bin");
            let source = create_source_path(&path).unwrap();
            std::fs::write(&source, b"old").unwrap();
            std::fs::hard_link(&source, &path).unwrap();
            // Bystanders: another file, a file with the ending inside its name, a
            // directory with the ending.
            std::fs::write(dir.join("other.bin"), b"other").unwrap();
            std::fs::write(dir.join("state.bin.link-src.bin"), b"other").unwrap();
            std::fs::create_dir(dir.join("folder.link-src")).unwrap();

            if private {
                write_atomic_private(&path, b"new").unwrap();
            } else {
                write_atomic(&path, b"new").unwrap();
            }
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert_eq!(std::fs::read(&source).unwrap(), b"old", "the second name is never written through");
            assert!(!path.with_extension("tmp").exists());

            assert_eq!(remove_stale_sources(&dir).unwrap(), 1);
            assert_eq!(
                names_in(&dir),
                vec!["folder.link-src", "other.bin", "state.bin", "state.bin.link-src.bin"]
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert_eq!(std::fs::read(dir.join("other.bin")).unwrap(), b"other");
            assert_eq!(std::fs::read(dir.join("state.bin.link-src.bin")).unwrap(), b"other");
            assert_eq!(remove_stale_sources(&dir).unwrap(), 0);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Removing a source name that is still a second name of a made file leaves that file
    /// whole under its own name.
    #[test]
    fn removing_a_source_name_leaves_the_file_it_was_linked_to() {
        let dir = scratch("stale_source");
        let path = dir.join("state.bin");
        let source = create_source_path(&path).unwrap();
        std::fs::write(&source, b"whole").unwrap();
        std::fs::hard_link(&source, &path).unwrap();
        // A source that never got its name: only the source name exists.
        std::fs::write(create_source_path(&dir.join("reserve.bin")).unwrap(), b"unlinked").unwrap();

        assert_eq!(remove_stale_sources(&dir).unwrap(), 2);
        assert_eq!(names_in(&dir), vec!["state.bin"]);
        assert_eq!(std::fs::read(&path).unwrap(), b"whole");
        // The name is taken, so a later create makes nothing and leaves the bytes.
        assert!(!create_new_durable(&path, b"other").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"whole");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Where the file system gives no hard links the file is made at its name itself: with
    /// its bytes, private, and only where no entry of that name exists.
    #[test]
    fn the_in_place_way_makes_the_file_private_and_only_where_none_was() {
        let dir = scratch("in_place");
        let path = dir.join("state.bin");
        assert!(create_new_in_place(&path, b"first").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&path), 0o600);
        }
        assert!(!create_new_in_place(&path, b"second").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(names_in(&dir), vec!["state.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The error kinds that send `create_new_durable` the in-place way, and the one that
    /// means "the name exists" and never does.
    #[test]
    fn only_a_missing_hard_link_feature_takes_the_in_place_way() {
        let kind = |k: std::io::ErrorKind| std::io::Error::new(k, "x");
        assert!(without_hard_links(&kind(std::io::ErrorKind::Unsupported)));
        assert!(without_hard_links(&kind(std::io::ErrorKind::PermissionDenied)));
        assert!(!without_hard_links(&kind(std::io::ErrorKind::AlreadyExists)));
        assert!(!without_hard_links(&kind(std::io::ErrorKind::NotFound)));
        assert!(!without_hard_links(&kind(std::io::ErrorKind::Other)));
    }

    /// The source name is beside the file, is not the file and is no write temp name of any
    /// routine here; a private write keeps the temp name of `write_atomic`, and a name that
    /// is its own temp name is refused with the file at it untouched.
    #[test]
    fn the_source_name_is_no_write_temp_name_and_a_temp_name_is_never_the_file() {
        let path = std::path::Path::new("home").join("state.bin");
        let source = create_source_path(&path).unwrap();
        assert_eq!(source, std::path::Path::new("home").join("state.bin.link-src"));
        assert_ne!(source, path);
        assert_ne!(source, path.with_extension("tmp"));
        assert!(!CREATE_SOURCE_ENDING.ends_with("tmp"));
        assert!(create_source_path(std::path::Path::new("..")).is_err());
        assert_eq!(private_tmp_path(&path).unwrap(), path.with_extension("tmp"));
        assert!(private_tmp_path(std::path::Path::new("..")).is_err());

        let dir = scratch("own_tmp");
        let own_tmp = dir.join("state.tmp");
        std::fs::write(&own_tmp, b"keep").unwrap();
        let refused = write_atomic_private(&own_tmp, b"x").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&own_tmp).unwrap(), b"keep");
        assert_eq!(names_in(&dir), vec!["state.tmp"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A missing parent is an error for the private routines too, and nothing is created.
    #[test]
    fn the_private_routines_refuse_a_missing_parent() {
        let dir = scratch("private_missing");
        let path = dir.join("nope").join("state.bin");
        assert!(write_atomic_private(&path, b"x").is_err());
        assert!(create_new_durable(&path, b"x").is_err());
        assert!(!dir.join("nope").exists());
        assert!(names_in(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every call of `create_new_durable` writes under a source name of its own: two sources
    /// for one file stand side by side under different names, beside the file, each with the
    /// file's name in front and the source ending behind, and neither is the base name. A
    /// call that links while another call's source is half written gives the file its own
    /// bytes whole; the other call then makes nothing and leaves those bytes. Sources that
    /// are left over are found by their ending and removed.
    /// Caught mutant: one source name for every call (the second source cannot be created);
    /// a source name without the ending (the cleanup finds none).
    #[test]
    fn every_call_writes_under_a_source_name_of_its_own_that_keeps_the_ending() {
        let dir = scratch("own_source");
        let path = dir.join("state.bin");
        let (first_file, first) = create_source(&path).unwrap();
        let (mut second_file, second) = create_source(&path).unwrap();
        assert_ne!(first, second, "one name for each call");
        let base = create_source_path(&path).unwrap();
        for source in [&first, &second] {
            let name = source.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("state.bin.") && name.ends_with(CREATE_SOURCE_ENDING), "{name}");
            assert!(name.contains(&format!(".{}.", std::process::id())), "{name}");
            assert_eq!(source.parent(), Some(dir.as_path()), "beside the file");
            assert_ne!(*source, base);
            assert_ne!(*source, path.with_extension("tmp"));
            assert!(std::fs::symlink_metadata(source).unwrap().file_type().is_file());
            #[cfg(unix)]
            {
                assert_eq!(mode_of(source), 0o600);
            }
        }
        assert!(std::fs::symlink_metadata(&base).is_err(), "nothing is written under the base name");

        // The second call is in the middle of its write when the first one links.
        second_file.write_all(b"half of the second").unwrap();
        assert!(link_from_source(first_file, &first, &path, b"the bytes of the first call").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"the bytes of the first call");
        assert!(!link_from_source(second_file, &second, &path, b" call's bytes").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"the bytes of the first call", "the file is the first call's, whole");

        // Both sources were left behind here: the cleanup finds them by their ending.
        assert_eq!(names_in(&dir).len(), 3);
        assert_eq!(remove_stale_sources(&dir).unwrap(), 2);
        assert_eq!(names_in(&dir), vec!["state.bin"]);
        assert_eq!(std::fs::read(&path).unwrap(), b"the bytes of the first call");
        assert!(create_source(std::path::Path::new("..")).is_err(), "a path without a file name");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Calls for one name at the same time: no call fails, exactly one of them makes the
    /// file, the file holds that call's bytes whole, every other call answers that it made
    /// nothing, and no source name is left.
    /// Caught mutant: one source name for every call (a call fails, or the file holds the
    /// bytes of a call that answered it made nothing).
    #[test]
    fn calls_at_the_same_time_for_one_name_make_one_whole_file() {
        let dir = scratch("create_race");
        for round in 0..20u32 {
            let path = dir.join(format!("state_{round}.bin"));
            let calls: Vec<_> = (0..8u8)
                .map(|n| {
                    let path = path.clone();
                    std::thread::spawn(move || create_new_durable(&path, &vec![n; 4096]).map(|made| (made, n)))
                })
                .collect();
            let answers: Vec<(bool, u8)> =
                calls.into_iter().map(|call| call.join().unwrap().expect("no call fails")).collect();
            let makers: Vec<u8> = answers.iter().filter(|(made, _)| *made).map(|(_, n)| *n).collect();
            assert_eq!(makers.len(), 1, "round {round}: exactly one call makes the file");
            assert_eq!(std::fs::read(&path).unwrap(), vec![makers[0]; 4096], "round {round}: that call's bytes, whole");
        }
        assert_eq!(names_in(&dir).len(), 20, "no source name is left");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A folder at the base source name still ends a call before anything is written, and the
    /// call works again once the folder is gone.
    #[test]
    fn an_entry_at_the_base_source_name_that_cannot_be_removed_ends_the_call_with_nothing_made() {
        let dir = scratch("base_blocked");
        let path = dir.join("state.bin");
        let base = create_source_path(&path).unwrap();
        std::fs::create_dir_all(base.join("kept")).unwrap();
        assert!(create_new_durable(&path, b"first").is_err());
        assert!(std::fs::symlink_metadata(&path).is_err(), "nothing is made");
        assert_eq!(names_in(&dir), vec!["state.bin.link-src"], "and no source is left");
        std::fs::remove_dir_all(&base).unwrap();
        assert!(create_new_durable(&path, b"first").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(names_in(&dir), vec!["state.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A private write that cannot make its temp file says which name stands in its way and
    /// what to do, keeps the kind of the step's error, and leaves the file as it was; once
    /// the name is free the write goes through. A missing parent names the temp file too and
    /// asks for no removal.
    /// Caught mutant: hand the step's error on as it is (the text names no file).
    #[test]
    fn a_private_write_that_cannot_make_its_temp_file_names_it_and_leaves_the_file() {
        let dir = scratch("tmp_blocked");
        let path = dir.join("state.bin");
        write_atomic_private(&path, b"first").unwrap();
        let tmp = private_tmp_path(&path).unwrap();
        std::fs::create_dir_all(tmp.join("kept")).unwrap();

        let refused = write_atomic_private(&path, b"second").unwrap_err();
        let text = refused.to_string();
        assert!(text.contains(&tmp.display().to_string()), "{text}");
        assert!(text.contains("remove it by hand"), "{text}");
        assert_ne!(refused.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(std::fs::read(&path).unwrap(), b"first", "the file is as it was");
        assert!(tmp.join("kept").is_dir(), "what stands at the temp name is as it was");

        std::fs::remove_dir_all(&tmp).unwrap();
        write_atomic_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(names_in(&dir), vec!["state.bin"]);

        let nowhere = dir.join("nope").join("state.bin");
        let refused = write_atomic_private(&nowhere, b"x").unwrap_err();
        let text = refused.to_string();
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
        assert!(text.contains(&private_tmp_path(&nowhere).unwrap().display().to_string()), "{text}");
        assert!(!text.contains("remove it by hand"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
