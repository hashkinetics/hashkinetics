//! Write-Ahead Log (WAL) implementation, generic over its backing storage.
//!
//! # Warning
//! Not for regular use, use [`crate::Log`] instead.

use std::io::{self, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cfg_if::cfg_if;

use crate::ext::{read_u32, read_u64, read_u8, write_u32, write_u64, write_u8};
use crate::{Storage, Version};

/// The maximum size of a single log entry in bytes. (1 GiB)
const MAX_ENTRY_SIZE: usize = 1024 * 1024 * 1024;

/// Represents a single entry in the Write-Ahead Log (WAL).
///
/// Each entry has the following format on disk:
///
/// ```text
/// +-----------------|-----------------+----------------+-----------------+
/// |  Is compressed  |     Length      |      CRC       |      Data       |
/// |     (1 byte)    |  (8 bytes, BE)  |   (4 bytes)    | ($length bytes) |
/// +-----------------|-----------------+----------------+-----------------+
/// ```
pub struct LogEntry<'a, S> {
    /// Reference to the parent WAL
    log: &'a mut Log<S>,
}

impl<S> LogEntry<'_, S>
where
    S: Storage,
{
    /// Reads the compression flag of the current entry
    fn read_compression_flag(&mut self) -> io::Result<bool> {
        read_u8(&mut self.log.storage).map(|byte| byte != 0)
    }

    /// Reads the length field of the current entry
    fn read_length(&mut self) -> io::Result<u64> {
        read_u64(&mut self.log.storage)
    }

    /// Reads the CRC field of the current entry
    fn read_crc(&mut self) -> io::Result<u32> {
        read_u32(&mut self.log.storage)
    }

    /// Reads the current entry's data and advances to the next entry.
    /// The entry data is written to the provided writer.
    ///
    /// # Arguments
    /// * `writer` - The writer to output the entry data to
    ///
    /// # Returns
    /// * `Ok(Some(self))` - If there are more entries to read
    /// * `Ok(None)` - If this was the last entry
    /// * `Err` - If an I/O error occurs or the CRC check fails
    pub fn read_to_next<W: Write>(mut self, writer: &mut W) -> io::Result<Option<Self>> {
        let is_compressed = self.read_compression_flag()?;
        let length = self.read_length()? as usize;
        let expected_crc = self.read_crc()?;

        if length > MAX_ENTRY_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Entry size {length} exceeds maximum of {MAX_ENTRY_SIZE}"),
            ));
        }

        let mut data = vec![0; length];
        self.log.storage.read_exact(&mut data)?;

        #[cfg(not(feature = "compression"))]
        if is_compressed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Entry is compressed but compression is disabled",
            ));
        }

        #[cfg(feature = "compression")]
        if is_compressed {
            data = lz4_flex::decompress_size_prepended(&data).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Failed to decompress entry: {e}"),
                )
            })?;
        }

        let actual_crc = compute_crc(&data);

        if expected_crc != actual_crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "CRC mismatch"));
        }

        writer.write_all(&data)?;

        let pos = self.log.storage.stream_position()?;
        let len = self.log.storage.size_bytes()?;

        if pos < len {
            Ok(Some(self))
        } else {
            Ok(None)
        }
    }
}

/// Write-Ahead Log (WAL)
///
/// A Write-Ahead Log is a sequential log of records that provides durability and atomicity
/// guarantees by writing changes to disk before they are applied to the main database.
///
/// # Format on disk
///
/// ```text
/// +-----------------+-----------------+-----------------+-----------------+-----------------+
/// |     Version     |     Sequence    |    Entry #1     |       ...       |     Entry #n    |
/// |    (4 bytes)    |    (8 bytes)    |    (variable)   |                 |    (variable)   |
/// +-----------------+-----------------+-----------------+-----------------+-----------------+
/// ```
#[derive(Debug)]
pub struct Log<S> {
    storage: S,
    path: PathBuf,
    version: Version,
    sequence: u64,
    len: usize,
    /// The bytes `open` cut from the end of the file (see `bytes_cut_at_open`).
    cut_at_open: u64,
}

const VERSION_SIZE: u64 = size_of::<Version>() as u64;
const SEQUENCE_SIZE: u64 = size_of::<u64>() as u64;
const HEADER_SIZE: u64 = VERSION_SIZE + SEQUENCE_SIZE;

const VERSION_OFFSET: u64 = 0;
const SEQUENCE_OFFSET: u64 = VERSION_OFFSET + VERSION_SIZE;
const FIRST_ENTRY_OFFSET: u64 = HEADER_SIZE;

const ENTRY_LENGTH_SIZE: u64 = size_of::<u64>() as u64;
const ENTRY_CRC_SIZE: u64 = size_of::<u32>() as u64;
const ENTRY_COMPRESSION_FLAG_SIZE: u64 = size_of::<u8>() as u64;
const ENTRY_HEADER_SIZE: u64 = ENTRY_COMPRESSION_FLAG_SIZE + ENTRY_LENGTH_SIZE + ENTRY_CRC_SIZE;

enum WriteEntry<'a> {
    Raw(&'a [u8]),

    #[cfg(feature = "compression")]
    Compressed {
        compressed: &'a [u8],
        uncompressed: &'a [u8],
    },
}

impl WriteEntry<'_> {
    fn data(&self) -> &[u8] {
        match self {
            WriteEntry::Raw(data) => data,

            #[cfg(feature = "compression")]
            WriteEntry::Compressed { compressed, .. } => compressed,
        }
    }

    fn len(&self) -> usize {
        match self {
            WriteEntry::Raw(data) => data.len(),

            #[cfg(feature = "compression")]
            WriteEntry::Compressed { compressed, .. } => compressed.len(),
        }
    }

    fn uncompressed_crc(&self) -> u32 {
        match self {
            WriteEntry::Raw(data) => compute_crc(data),

            #[cfg(feature = "compression")]
            WriteEntry::Compressed { uncompressed, .. } => compute_crc(uncompressed),
        }
    }

    fn is_compressed(&self) -> bool {
        cfg_if! {
            if #[cfg(feature = "compression")] {
                matches!(self, WriteEntry::Compressed { .. })
            } else {
                false
            }
        }
    }
}

impl<S> Log<S>
where
    S: Storage<OpenOptions = ()>,
{
    /// Opens a Write-Ahead Log file at the specified path.
    ///
    /// If the file already exists, it will be opened and validated.
    /// If the file does not exist, a new one will be created.
    ///
    /// # Arguments
    /// * `path` - Path where the WAL file should be created/opened
    ///
    /// # Returns
    /// * `Ok(Wal)` - Successfully opened/created WAL
    /// * `Err` - If file operations fail or existing WAL is invalid
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with(path, ())
    }
}

impl<S> Log<S>
where
    S: Storage,
{
    /// Opens a Write-Ahead Log file at the specified path.
    ///
    /// If the file already exists, it will be opened and validated.
    /// If the file does not exist, a new one will be created.
    ///
    /// # Arguments
    /// * `path` - Path where the WAL file should be created/opened
    ///
    /// # Returns
    /// * `Ok(Wal)` - Successfully opened/created WAL
    /// * `Err` - If file operations fail or existing WAL is invalid
    pub fn open_with(path: impl AsRef<Path>, options: S::OpenOptions) -> io::Result<Self> {
        let path = path.as_ref().to_owned();

        let mut storage = S::open_with(&path, options)?;

        let size = storage.size_bytes()?;

        // If file exists and has content
        if size > 0 {
            // Read and validate the header
            let (version, sequence) = read_header(&mut storage)?;

            // Scan through entries to validate and count them
            let (len, pos) = scan_entries(&mut storage, size)?;

            // Truncate any partial entries at the end
            storage.truncate_to(pos)?;
            storage.sync_all()?;

            return Ok(Self {
                version,
                storage,
                path,
                sequence,
                len,
                // What the truncation above took away. The caller reads it
                // (`bytes_cut_at_open`) and tells the operator: this crate writes no log lines.
                cut_at_open: size.saturating_sub(pos),
            });
        }

        // Creating new WAL file
        let version = Version::V1;

        // Write header: version (4 bytes)
        write_u32(&mut storage, version as u32)?;

        // Write header: sequence (8 bytes)
        write_u64(&mut storage, 0)?;

        // Ensure file is exactly header size
        storage.truncate_to(HEADER_SIZE)?;

        // Ensure header is persisted to disk
        storage.sync_all()?;

        Ok(Self {
            version,
            storage,
            path,
            sequence: 0,
            len: 0,
            cut_at_open: 0,
        })
    }

    /// Writes a new entry to the WAL.
    ///
    /// The entry is appended to the end of the log with length, CRC and data.
    /// If writing fails, the WAL is truncated to remove the partial write.
    ///
    /// If the `force-compression` feature is enabled, all entries will be compressed.
    ///
    /// An entry holds at least one byte of data: `open` reads an entry whose length field
    /// is 0 as the end of the entries and cuts the file there, so data of no bytes written
    /// here is not found by a later `open`, and neither is what was appended after it.
    ///
    /// # Arguments
    /// * `data` - The data to write as a new WAL entry
    ///
    /// # Returns
    /// * `Ok(())` - Entry was successfully written
    /// * `Err` - If writing fails
    pub fn append(&mut self, data: impl AsRef<[u8]>) -> io::Result<()> {
        cfg_if! {
            if #[cfg(feature = "force-compression")] {
                self.write_compressed(data)
            } else {
                self.write_raw(data)
            }
        }
    }

    /// Writes a new entry to the WAL, without compressing it.
    ///
    /// The entry is appended to the end of the log with length, CRC and data.
    /// If writing fails, the WAL is truncated to remove the partial write.
    ///
    /// # Arguments
    /// * `data` - The data to write as a new WAL entry
    ///
    /// # Returns
    /// * `Ok(())` - Entry was successfully written
    /// * `Err` - If writing fails
    pub fn write_raw(&mut self, data: impl AsRef<[u8]>) -> io::Result<()> {
        self.write_entry(WriteEntry::Raw(data.as_ref()))
    }

    /// Writes a new entry to the WAL, compressing it with the LZ4 algorithm.
    ///
    /// The entry is appended to the end of the log with length, CRC and data.
    /// If writing fails, the WAL is truncated to remove the partial write.
    ///
    /// # Arguments
    /// * `data` - The data to write as a new WAL entry
    ///
    /// # Returns
    /// * `Ok(())` - Entry was successfully written
    /// * `Err` - If writing fails
    #[cfg(feature = "compression")]
    #[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
    pub fn write_compressed(&mut self, data: impl AsRef<[u8]>) -> io::Result<()> {
        let data = data.as_ref();
        let compressed = lz4_flex::compress_prepend_size(data);

        // Only use compression if it actually helps
        let entry = if compressed.len() < data.len() {
            WriteEntry::Compressed {
                compressed: &compressed,
                uncompressed: data,
            }
        } else {
            WriteEntry::Raw(data)
        };

        // Rest of write logic...
        self.write_entry(entry)
    }

    fn write_entry(&mut self, entry: WriteEntry<'_>) -> io::Result<()> {
        let pos = self.storage.seek(SeekFrom::End(0))?;

        let result = || -> io::Result<()> {
            // Write compression flag
            write_u8(&mut self.storage, entry.is_compressed() as u8)?;

            // Write length of (compressed) data
            write_u64(&mut self.storage, entry.len() as u64)?;

            // Write CRC of (uncompressed) data
            write_u32(&mut self.storage, entry.uncompressed_crc())?;

            // Write (compressed) entry data
            self.storage.write_all(entry.data())?;

            Ok(())
        }();

        match result {
            Ok(()) => {
                self.len += 1;
                Ok(())
            }
            Err(e) => {
                self.storage.truncate_to(pos)?;
                Err(e)
            }
        }
    }

    /// Returns an the first entry in the WAL if it exists.
    ///
    /// # Returns
    /// * `Ok(Some(WalEntry))` - First entry exists and was retrieved
    /// * `Ok(None)` - WAL is empty
    /// * `Err` - If reading fails or WAL is invalid
    pub fn first_entry(&mut self) -> io::Result<Option<LogEntry<'_, S>>> {
        // IF the file is empty, return an error
        if self.storage.size_bytes()? == 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "Empty WAL"));
        }

        // If there are no entries, return None
        if self.len == 0 {
            return Ok(None);
        }

        // Seek to the first entry after the header
        self.storage.seek(SeekFrom::Start(FIRST_ENTRY_OFFSET))?;

        Ok(Some(LogEntry { log: self }))
    }

    /// Returns an iterator over all entries in the WAL.
    ///
    /// # Returns
    /// * `Ok(LogIter)` - Iterator over WAL entries
    /// * `Err` - If reading fails
    pub fn iter(&mut self) -> io::Result<LogIter<'_, S>> {
        Ok(LogIter {
            next: self.first_entry()?,
        })
    }

    /// Restarts the WAL with a new sequence number.
    ///
    /// This truncates all existing entries and resets the WAL to an empty state
    /// with the specified sequence number, in four steps and in this order:
    ///
    /// 1. the entries are cut from the file,
    /// 2. the cut is synced to disk,
    /// 3. the new sequence number is written to the header,
    /// 4. the header is synced to disk.
    ///
    /// The sequence number is written only once the file durably holds no entry. So at
    /// every point of a restart, also one that fails or is interrupted between two steps,
    /// the file holds one of three things: the old sequence number with its entries, the
    /// old sequence number with no entry, or the new sequence number with no entry. It
    /// never holds a sequence number together with entries written under another one.
    ///
    /// The values in memory follow the steps: `len()` is 0 once the entries are cut, and
    /// `sequence()` is the new number once it is written. When a step fails, its error is
    /// returned and the steps after it are not done; the restart is then not complete, and
    /// a caller appends nothing before a later call of `restart` has returned `Ok` (each
    /// call does all four steps again).
    ///
    /// # Arguments
    /// * `sequence` - New sequence number to start from
    ///
    /// # Returns
    /// * `Ok(())` - WAL was successfully restarted
    /// * `Err` - If file operations fail
    pub fn restart(&mut self, sequence: u64) -> io::Result<()> {
        // Step 1: cut all entries. The file keeps its header, with the sequence number
        // the entries were written under.
        self.storage.truncate_to(HEADER_SIZE)?;
        self.len = 0;

        // Step 2: sync the cut to disk, before the header says anything else.
        self.storage.sync_all()?;

        // Step 3: write the new sequence number into the header of the empty log.
        self.storage.seek(SeekFrom::Start(SEQUENCE_OFFSET))?;
        write_u64(&mut self.storage, sequence)?;
        self.sequence = sequence;

        // Step 4: sync the header to disk.
        self.storage.sync_all()?;

        Ok(())
    }

    /// Syncs all written data to disk.
    ///
    /// On UNIX systems, this will call `fsync` to ensure all data is written to disk.
    ///
    /// # Returns
    /// * `Ok(())` - Successfully synced to disk
    /// * `Err` - If sync fails
    pub fn flush(&mut self) -> io::Result<()> {
        self.storage.sync_all()
    }

    /// Build a Write-Ahead Log (WAL) from its raw components.
    ///
    /// # Safety
    /// This is a dangerous function that should not be used directly.
    /// It bypasses important initialization and validation checks.
    /// Instead, use `malachitebft_wal::file::Log::open` which properly initializes the WAL.
    ///
    /// This function exists primarily for internal use and testing purposes.
    pub fn from_raw_parts(
        file: S,
        path: PathBuf,
        version: Version,
        sequence: u64,
        len: usize,
    ) -> Self {
        Self {
            storage: file,
            path,
            version,
            sequence,
            len,
            cut_at_open: 0,
        }
    }

    /// Returns the size in bytes of the underlying storage
    pub fn size_bytes(&self) -> io::Result<u64> {
        self.storage.size_bytes()
    }
}

impl<S> Log<S> {
    /// Returns the version of the WAL format.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Returns the current sequence number.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the path to the WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the number of entries in the WAL.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the WAL is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns how many bytes `open` cut from the end of the file because they held no
    /// whole entry. It is 0 for a file whose bytes all belonged to whole entries and for a
    /// new log.
    ///
    /// `open` walks the entries by their length fields and keeps the file up to the last
    /// entry that fits. Whatever follows (an entry that was not written to its end, an
    /// entry whose length field names more bytes than the file holds, or an entry whose
    /// length field is 0, with all that comes after it) is cut, so the log can be appended
    /// to again. The cut loses entries, so the caller is told how much was cut and says so
    /// to the operator.
    pub fn bytes_cut_at_open(&self) -> u64 {
        self.cut_at_open
    }
}

/// Iterator over entries in a Write-Ahead Log (WAL)
pub struct LogIter<'a, F> {
    /// The next entry to be read from the WAL
    next: Option<LogEntry<'a, F>>,
}

/// Iterator over entries in a Write-Ahead Log (WAL)
///
/// Provides sequential access to entries stored in the WAL.
/// Each iteration returns the data contained in the next entry.
impl<F> Iterator for LogIter<'_, F>
where
    F: Storage,
{
    /// Each iteration returns a Result containing either the entry data as a `Vec<u8>`
    /// or an IO error if reading fails
    type Item = io::Result<Vec<u8>>;

    /// Advances the iterator and returns the next entry's data
    ///
    /// # Returns
    /// * `Some(Ok(Vec<u8>))` - Successfully read entry data
    /// * `Some(Err(e))` - Error occurred while reading entry
    /// * `None` - No more entries to read
    fn next(&mut self) -> Option<Self::Item> {
        let mut buf = Vec::new();
        let next = self.next.take()?;

        match next.read_to_next(&mut buf) {
            Ok(Some(entry)) => {
                self.next = Some(entry);
                Some(Ok(buf))
            }
            Ok(None) => Some(Ok(buf)),
            Err(e) => Some(Err(e)),
        }
    }
}

/// Computes the CRC32 checksum of the provided data
///
/// # Arguments
/// * `data` - The bytes to compute the checksum for
///
/// # Returns
/// The CRC32 checksum as a u32 in big-endian byte order
fn compute_crc(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Reads the header at the start of a log: the version and the sequence number.
///
/// # Returns
/// * `Ok((version, sequence))` - The header was read
/// * `Err` - `InvalidData` for a version this crate does not know, `UnexpectedEof` for a
///   header that ends before its twelfth byte, or the error of the read
fn read_header<R: io::Read>(storage: &mut R) -> io::Result<(Version, u64)> {
    // Read and validate version number
    let version = Version::try_from(read_u32(storage)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid WAL version"))?;

    // Read sequence number
    let sequence = read_u64(storage).map_err(|_| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Failed to read sequence number",
        )
    })?;

    Ok((version, sequence))
}

/// Walks the entries that follow the header by their length fields, in a log of `size`
/// bytes whose header has just been read.
///
/// An entry whose length field is 0 is no whole entry: the walk ends before it, as it ends
/// before an entry that was not written to its end. The users of this crate write no entry
/// without data. Bytes of zeros behind the last entry (a tail the file was extended by and
/// that was never written) have the form of such entries, flag, length and checksum; by
/// this rule they are no entries, so `open` cuts them and appends behind the last entry
/// that holds data.
///
/// # Returns
/// * `Ok((len, end))` - `len` whole entries were found and the last of them ends at byte
///   `end`; the bytes from `end` to `size` hold no whole entry
/// * `Err` - If reading or seeking fails
fn scan_entries<R: io::Read + io::Seek>(storage: &mut R, size: u64) -> io::Result<(usize, u64)> {
    // Track current position and entry count
    let mut pos = FIRST_ENTRY_OFFSET; // Start after header
    let mut len = 0;

    // Check if there's enough space for the fixed part of the header.
    while size.saturating_sub(pos) >= ENTRY_COMPRESSION_FLAG_SIZE + ENTRY_LENGTH_SIZE {
        // Skip over compression flag
        read_u8(storage)?;

        // Read entry length
        let data_length = read_u64(storage)?;

        // An entry without data is no whole entry: the entries end here.
        if data_length == 0 {
            break;
        }

        // Calculate the full size required for this entry (header + data).
        let Some(full_entry_size) = data_length.checked_add(ENTRY_HEADER_SIZE) else {
            break; // Corrupt, entry length overflows u64
        };

        // Check if enough bytes remain for full entry
        if size.saturating_sub(pos) < full_entry_size {
            break; // Partial/corrupt entry
        }

        // Calculate just the payload size for seeking past it.
        let Some(payload_size) = data_length.checked_add(ENTRY_CRC_SIZE) else {
            break; // Integer overflow, file is corrupt
        };

        // Skip to next entry
        let seek_offset = i64::try_from(payload_size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Entry length too large for seeking",
            )
        })?;

        pos = storage.seek(SeekFrom::Current(seek_offset))?;
        len += 1;
    }

    Ok((len, pos))
}

/// A log file opened for reading only, as the storage of a [`Log`] that is never written:
/// every write, truncation and sync is refused, so nothing read through it changes the
/// file. It answers `end` as its size, the byte at which the last whole entry ends, so an
/// iteration over it ends where the iteration over the opened log would.
#[derive(Debug)]
struct ReadOnlyFile {
    file: std::fs::File,
    end: u64,
}

fn read_only_refusal() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the log is opened for reading only",
    )
}

impl io::Read for ReadOnlyFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut self.file, buf)
    }
}

impl io::Seek for ReadOnlyFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        io::Seek::seek(&mut self.file, pos)
    }
}

impl Write for ReadOnlyFile {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(read_only_refusal())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Storage for ReadOnlyFile {
    type OpenOptions = ();

    fn open_with(path: impl AsRef<Path>, _: ()) -> io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let end = file.metadata()?.len();
        Ok(Self { file, end })
    }

    fn size_bytes(&self) -> io::Result<u64> {
        Ok(self.end)
    }

    fn truncate_to(&mut self, _size: u64) -> io::Result<()> {
        Err(read_only_refusal())
    }

    fn sync_all(&mut self) -> io::Result<()> {
        Err(read_only_refusal())
    }
}

/// What [`inspect`] found at the path of a log.
#[derive(Debug)]
pub enum Inspected {
    /// Nothing is at the path: `Log::open` creates a new log there.
    NoFile,
    /// A file of no bytes: `Log::open` writes the header of a new log into it.
    Empty,
    /// The first twelve bytes do not read as the header of a log (`InvalidData` for a
    /// version this crate does not know, `UnexpectedEof` for a header that ends early):
    /// `Log::open` answers this error for the file.
    HeaderUnreadable(io::Error),
    /// The file has the header of a log.
    Holds(ReadOnlyLog),
}

/// A log file with a header that reads, opened for reading only (see [`inspect`]).
#[derive(Debug)]
pub struct ReadOnlyLog {
    log: Log<ReadOnlyFile>,
    bytes_past_entries: u64,
}

impl ReadOnlyLog {
    /// Returns the sequence number in the header.
    pub fn sequence(&self) -> u64 {
        self.log.sequence()
    }

    /// Returns the number of whole entries, counted by their length fields: the number
    /// `Log::open` would count.
    pub fn len(&self) -> usize {
        self.log.len()
    }

    /// Returns whether the file holds no whole entry.
    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }

    /// Returns how many bytes follow the last whole entry: the bytes `Log::open` would cut
    /// from the end of the file (`Log::bytes_cut_at_open`). 0 for a file whose bytes all
    /// belong to whole entries.
    pub fn bytes_past_entries(&self) -> u64 {
        self.bytes_past_entries
    }

    /// Returns an iterator over the whole entries, read as the iterator of the opened log
    /// reads them: each item is the data of the next entry, or the error that ends the
    /// iteration (a checksum that does not match, or a failed read).
    pub fn iter(&mut self) -> io::Result<impl Iterator<Item = io::Result<Vec<u8>>> + '_> {
        self.log.iter()
    }
}

/// Reads what stands at the path of a log without changing anything: the file is opened
/// for reading only, no lock is taken, nothing is created, cut or synced. It is for a
/// caller that must know what a log holds before `Log::open`, which may cut the file, is
/// asked to open it; such a caller makes sure by its own means that no other process
/// writes the file meanwhile.
///
/// # Returns
/// * `Ok(Inspected)` - What stands at the path (see [`Inspected`])
/// * `Err` - The path could not be opened or read for a reason that is not in the content
///   of a log file: it names something that is not a regular file, the process may not
///   read it, or a read failed
pub fn inspect(path: impl AsRef<Path>) -> io::Result<Inspected> {
    let path = path.as_ref().to_owned();

    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Inspected::NoFile),
        Err(e) => return Err(e),
    };

    let metadata = file.metadata()?;

    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path of the log does not name a regular file",
        ));
    }

    let size = metadata.len();

    if size == 0 {
        return Ok(Inspected::Empty);
    }

    let mut storage = ReadOnlyFile { file, end: size };

    let (version, sequence) = match read_header(&mut storage) {
        Ok(header) => header,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            return Ok(Inspected::HeaderUnreadable(e));
        }
        Err(e) => return Err(e),
    };

    let (len, end) = scan_entries(&mut storage, size)?;

    // The entries are read up to `end` and never past it.
    storage.end = end;

    Ok(Inspected::Holds(ReadOnlyLog {
        log: Log::from_raw_parts(storage, path, version, sequence, len),
        bytes_past_entries: size.saturating_sub(end),
    }))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// A log kept in memory: the bytes it is opened with are its file.
    #[derive(Debug)]
    struct Mem(Cursor<Vec<u8>>);

    impl io::Read for Mem {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            io::Read::read(&mut self.0, buf)
        }
    }

    impl io::Seek for Mem {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            io::Seek::seek(&mut self.0, pos)
        }
    }

    impl Write for Mem {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Write::write(&mut self.0, buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Storage for Mem {
        type OpenOptions = Vec<u8>;

        fn open_with(_path: impl AsRef<Path>, bytes: Vec<u8>) -> io::Result<Self> {
            Ok(Self(Cursor::new(bytes)))
        }

        fn size_bytes(&self) -> io::Result<u64> {
            Ok(self.0.get_ref().len() as u64)
        }

        fn truncate_to(&mut self, size: u64) -> io::Result<()> {
            self.0.get_mut().resize(size as usize, 0);
            Ok(())
        }

        fn sync_all(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The bytes of a log that names `sequence` and holds `entries`, as `Log` writes them:
    /// the header, then for each entry the flag, the length, the checksum and the data.
    fn log_bytes(sequence: u64, entries: &[&[u8]]) -> Vec<u8> {
        let mut bytes = (Version::V1 as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&sequence.to_be_bytes());

        for data in entries {
            bytes.push(0);
            bytes.extend_from_slice(&(data.len() as u64).to_be_bytes());
            bytes.extend_from_slice(&compute_crc(data).to_be_bytes());
            bytes.extend_from_slice(data);
        }

        bytes
    }

    /// Reads the header of these bytes and walks their entries, as `open` and `inspect` do.
    fn scan(bytes: &[u8]) -> (usize, u64) {
        let mut storage = Cursor::new(bytes.to_vec());
        read_header(&mut storage).expect("the header reads");
        scan_entries(&mut storage, bytes.len() as u64).expect("the entries are walked")
    }

    /// Where the first entry of a log ends when it holds `data` bytes of data.
    fn first_entry_ends(data: usize) -> u64 {
        HEADER_SIZE + ENTRY_HEADER_SIZE + data as u64
    }

    /// Zeros behind the last entry hold no whole entry, however many they are: the walk
    /// counts the entries before them and ends where the last of those ends.
    #[test]
    fn a_tail_of_zeros_holds_no_whole_entry() {
        let whole = log_bytes(7, &[&b"first"[..], &b"second"[..]]);
        let end = whole.len() as u64;
        assert_eq!(scan(&whole), (2, end), "a log of two whole entries");

        for zeros in [1usize, 8, 9, 12, 13, 14, 26, 27, 100, 4096] {
            let mut with_tail = whole.clone();
            with_tail.resize(whole.len() + zeros, 0);

            assert_eq!(
                scan(&with_tail),
                (2, end),
                "{zeros} zeros behind the last entry are no entry"
            );
        }

        // A log that holds zeros alone behind its header holds no entry.
        let mut zeros_alone = log_bytes(7, &[]);
        zeros_alone.resize(zeros_alone.len() + 39, 0);
        assert_eq!(scan(&zeros_alone), (0, HEADER_SIZE));
    }

    /// An entry whose length field is 0 ends the entries: it is not counted, and neither is
    /// what follows it. An entry of one byte of data is a whole entry.
    #[test]
    fn an_entry_without_data_ends_the_entries() {
        let bytes = log_bytes(7, &[&b"first"[..], &b""[..], &b"third"[..]]);
        assert_eq!(scan(&bytes), (1, first_entry_ends(5)));

        let one_byte = log_bytes(7, &[&b"a"[..], &b"b"[..]]);
        assert_eq!(scan(&one_byte), (2, one_byte.len() as u64));
    }

    /// A log that ends in zeros is opened with the zeros cut and counted, its entries read
    /// as before, and an entry appended after the open is found by the next open, which
    /// cuts nothing.
    #[test]
    fn open_cuts_a_tail_of_zeros_and_the_log_takes_entries_again() {
        let whole = log_bytes(7, &[&b"first"[..], &b"second"[..]]);
        let mut with_tail = whole.clone();
        with_tail.resize(whole.len() + 26, 0);

        let mut log = Log::<Mem>::open_with("log", with_tail).expect("the log opens");
        assert_eq!((log.sequence(), log.len(), log.bytes_cut_at_open()), (7, 2, 26));
        assert_eq!(log.storage.0.get_ref(), &whole, "the file is cut to its whole entries");

        log.append(b"third").expect("an entry is written");
        let entries = log
            .iter()
            .expect("the entries are read")
            .collect::<io::Result<Vec<Vec<u8>>>>()
            .expect("every entry reads");
        assert_eq!(
            entries,
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );

        let written = log.storage.0.get_ref().clone();
        let log = Log::<Mem>::open_with("log", written).expect("the log opens again");
        assert_eq!((log.sequence(), log.len(), log.bytes_cut_at_open()), (7, 3, 0));
    }
}
