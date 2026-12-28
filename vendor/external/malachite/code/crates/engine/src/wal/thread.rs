use std::ops::ControlFlow;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread::JoinHandle;
use std::{io, thread};

use eyre::Result;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

use malachitebft_core_types::{Context, Height};
use malachitebft_wal as wal;

use super::entry::{decode_entry, encode_entry, WalCodec, WalEntry};
use super::iter::log_entries;
use super::{FaultEpisodes, RestartOwed};

pub type ReplyTo<T> = oneshot::Sender<Result<T>>;

pub enum WalMsg<Ctx: Context> {
    StartedHeight(Ctx::Height, ReplyTo<Vec<WalEntry<Ctx>>>),
    Reset(Ctx::Height, ReplyTo<()>),
    Append(WalEntry<Ctx>, ReplyTo<()>),
    Flush(ReplyTo<()>),
    Shutdown,
    Dump,
}

pub fn spawn<Ctx, Codec>(
    span: tracing::Span,
    log: wal::Log,
    codec: Codec,
    mut rx: mpsc::Receiver<WalMsg<Ctx>>,
) -> JoinHandle<()>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(|| {
            // The thread holds the log together with the restart it may come to owe: every
            // write to the log goes through this, so nothing is appended while a restart
            // for a new height is not done (`HeightLog`).
            let mut log = HeightLog::new(log, &super::RESTART_FAULTS);

            while let Some(msg) = rx.blocking_recv() {
                match process_msg(msg, &span, &mut log, &codec) {
                    Ok(ControlFlow::Continue(())) => continue,
                    Ok(ControlFlow::Break(())) => break,
                    Err(e) => error!("WAL task failed: {e}"),
                }
            }

            info!("WAL thread exiting");

            // Task finished normally, stop the thread
            drop(log);
        }));

        if let Err(e) = result {
            error!("WAL thread panicked: {e:?}");
        }
    })
}

#[tracing::instrument(
    name = "wal",
    parent = span,
    skip_all,
    fields(height = span_sequence(log.sequence(), &msg))
)]
fn process_msg<Ctx, Codec>(
    msg: WalMsg<Ctx>,
    span: &tracing::Span,
    log: &mut HeightLog<'_, std::fs::File>,
    codec: &Codec,
) -> Result<ControlFlow<()>>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    match msg {
        WalMsg::StartedHeight(height, reply) => {
            let sequence = height.as_u64();

            if log.is_at(sequence) {
                // WAL is already at that sequence and owes no restart
                // Let's check if there are any entries to replay
                let entries = fetch_entries(log.log_mut(), codec);

                if reply.send(entries).is_err() {
                    error!("Failed to send WAL replay reply");
                }
            } else {
                // WAL is at different sequence (or owes a restart), restart it
                // No entries to replay

                // A log that holds a later height than the one that starts belongs to a
                // run that was further than this one: it is said before the log is emptied.
                let held = log.sequence();

                if held > sequence {
                    warn!(
                        %height,
                        log.entries = %log.log().len(),
                        "the engine log held height {held} and the node starts at height {height}: \
                         the log starts again here, and what it held of height {held} is not replayed. \
                         This seat signs by its sign record: leave sign_record.bin in place"
                    );
                }

                // A restart that cannot be done is owed from here on: the log takes no
                // entry before it is done, and every later call tries it again first.
                let result = log
                    .restart(sequence)
                    .map(|_| Vec::new())
                    .map_err(Into::into);

                debug!(%height, "Reset WAL");

                if reply.send(result).is_err() {
                    error!("Failed to send WAL reset reply");
                }
            }
        }

        WalMsg::Reset(height, reply) => {
            let sequence = height.as_u64();

            let result = log.restart(sequence).map_err(Into::into);

            debug!(%height, "Reset WAL");

            if reply.send(result).is_err() {
                error!("Failed to send WAL reset reply");
            }
        }

        WalMsg::Append(entry, reply) => {
            let entry_type = wal_entry_type(&entry);

            let mut buf = Vec::new();

            // Every append is answered, also one whose entry cannot be encoded: the engine
            // reads a call that gets no answer as a log that is gone and ends the process.
            // The engine reports a failed append to the operator, once per run of failures;
            // the line here is for a reader of the debug log. While the log owes a restart
            // the append first tries the restart, and writes nothing when it cannot be done.
            let result: Result<()> = match encode_entry(&entry, codec, &mut buf) {
                Ok(()) if buf.is_empty() => Ok(()),
                Ok(()) => log.append(&buf).map_err(Into::into),
                Err(e) => Err(e.into()),
            };

            if let Err(e) = &result {
                debug!(type = %entry_type, "Entry not written to the log: {e}");
            } else {
                debug!(
                    type = %entry_type, entry.size = %buf.len(), log.entries = %log.log().len(),
                    "Wrote log entry"
                );
            }

            if reply.send(result).is_err() {
                error!("Failed to send WAL append reply");
            }
        }

        WalMsg::Flush(reply) => {
            let result = log.flush().map_err(Into::into);

            if let Err(e) = &result {
                // The engine reports it to the operator, once per run of failures.
                debug!("Log not flushed to disk: {e}");
            } else {
                debug!(
                    wal.entries = %log.log().len(),
                    wal.size = %log.log().size_bytes().unwrap_or(0),
                    "Flushed WAL to disk"
                );
            }

            if reply.send(result).is_err() {
                error!("Failed to send WAL flush reply");
            }
        }

        WalMsg::Dump => {
            if let Err(e) = dump_entries(log.log_mut(), codec) {
                error!("Failed to dump WAL: {e}");
            }
        }

        WalMsg::Shutdown => {
            info!("Shutting down WAL thread");
            return Ok(ControlFlow::Break(()));
        }
    }

    Ok(ControlFlow::Continue(()))
}

/// The engine's log as its thread holds it: the log, and the restart it still owes.
///
/// A log belongs to one height at a time, the one its file names. When another height
/// starts, the log is restarted for it (`wal::log::Log::restart`: the entries are cut and
/// the cut is synced before the new height is written and synced). A restart that could
/// not be done is owed. While one is owed nothing is written to the log: an append and a
/// flush first try the restart again, and when it still cannot be done they answer with
/// [`RestartOwed`] and leave the file as it is. So the file never takes an entry of one
/// height while it names another height or still holds another height's entries.
///
/// A restart is owed from the moment a call of `restart` returned an error until a call
/// of it has returned `Ok`, whichever step failed: also when the height was written and
/// only its sync failed.
///
/// The restarts that could not be done are counted by episode in `episodes`: the first
/// failed restart after a done one (or after the start) counts and is reported to the
/// operator, the failed tries that follow it do not, and a restart that is done ends the
/// episode.
#[derive(Debug)]
pub struct HeightLog<'e, S> {
    log: wal::log::Log<S>,
    /// The height the log is to be restarted for, while that restart is not done.
    owed: Option<u64>,
    episodes: &'e FaultEpisodes,
}

impl<'e, S> HeightLog<'e, S> {
    /// Takes a log that owes no restart: one that was opened, or restarted with success.
    pub fn new(log: wal::log::Log<S>, episodes: &'e FaultEpisodes) -> Self {
        Self {
            log,
            owed: None,
            episodes,
        }
    }

    /// The log, for reading its counts.
    pub fn log(&self) -> &wal::log::Log<S> {
        &self.log
    }

    /// The log, for reading its entries. Nothing is written through this.
    fn log_mut(&mut self) -> &mut wal::log::Log<S> {
        &mut self.log
    }

    /// The height the log names, as this process last wrote or read it.
    pub fn sequence(&self) -> u64 {
        self.log.sequence()
    }

    /// The height a restart is owed for. `None`: no restart is owed, the log takes entries.
    pub fn owed(&self) -> Option<u64> {
        self.owed
    }

    /// Does the log belong to the height `sequence` and owe no restart? Then its entries
    /// are the entries of that height, and they are replayed when the height starts.
    pub fn is_at(&self, sequence: u64) -> bool {
        self.owed.is_none() && self.log.sequence() == sequence
    }
}

impl<S> HeightLog<'_, S>
where
    S: wal::Storage,
{
    /// Restarts the log for the height `sequence`. When the restart cannot be done it is
    /// owed for that height from here on, and the answer is a [`RestartOwed`] that carries
    /// the error.
    pub fn restart(&mut self, sequence: u64) -> io::Result<()> {
        let was_owed = self.owed.is_some();

        match self.log.restart(sequence) {
            Ok(()) => {
                self.owed = None;
                self.episodes.succeeded();

                if was_owed {
                    info!(
                        log.path = %self.log.path().display(),
                        "the engine log is restarted for height {sequence}: entries are written to it again"
                    );
                }

                Ok(())
            }
            Err(e) => {
                self.owed = Some(sequence);

                let owed = RestartOwed {
                    height: sequence,
                    why: e.to_string(),
                };

                if self.episodes.failed() {
                    error!(
                        log.path = %self.log.path().display(),
                        "{owed}. The restart is tried again before every entry and every flush. The \
                         node goes on and this seat keeps voting. Check the filesystem of the node's \
                         home; a start of this node inside this height may leave the seat without \
                         new signatures until the next height. Leave the log and sign_record.bin in \
                         place: the sign record covers the safety part of a log fault when it was \
                         live for every signature of the height. Further failed restarts are not \
                         logged until one is done"
                    );
                } else {
                    debug!("{owed}");
                }

                Err(io::Error::new(e.kind(), owed))
            }
        }
    }

    /// Does the restart that is owed, if one is. `Ok`: none is owed (any more).
    pub fn settle(&mut self) -> io::Result<()> {
        match self.owed {
            Some(sequence) => self.restart(sequence),
            None => Ok(()),
        }
    }

    /// Writes an entry to the log. An owed restart is done first; when it cannot be done,
    /// nothing is written and the answer is the [`RestartOwed`].
    pub fn append(&mut self, data: impl AsRef<[u8]>) -> io::Result<()> {
        self.settle()?;
        self.log.append(data)
    }

    /// Syncs the log to disk. An owed restart is done first; when it cannot be done, the
    /// answer is the [`RestartOwed`].
    pub fn flush(&mut self) -> io::Result<()> {
        self.settle()?;
        self.log.flush()
    }
}

/// Reads the entries of `log` that a start of the height the log names replays, in the
/// log's order: the entries that can be read and decoded, up to the first one that cannot
/// ([`readable_prefix`]), and of those the entries of the log's own height
/// ([`entries_of_height`]). An entry of another height is never returned.
///
/// A read that ended early and entries of another height are each counted as one fault of
/// the log ([`super::log_faults`]) and said to the operator in one line.
pub fn fetch_entries<Ctx, Codec, S>(
    log: &mut wal::log::Log<S>,
    codec: &Codec,
) -> Result<Vec<WalEntry<Ctx>>>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
    S: wal::Storage,
{
    if log.is_empty() {
        return Ok(Vec::new());
    }

    let total = log.len();

    let prefix: Prefix<WalEntry<Ctx>> = readable_prefix(total, log.iter()?, |bytes| {
        decode_entry(codec, io::Cursor::new(bytes))
    });

    if let Some(why) = &prefix.stopped {
        super::count_fault_at_start();

        error!(
            log.path = %log.path().display(),
            "the engine log of this height holds {} entries and {} of them could be read ({why}): \
             the node replays those {} and follows the chain. This seat may sign nothing new at \
             this height and signs again at the next one. Leave the log and sign_record.bin in \
             place: the sign record covers the safety part of a log fault when it was live for \
             every signature of the height",
            prefix.total,
            prefix.read(),
            prefix.read()
        );
    }

    let sequence = log.sequence();

    let of_height = entries_of_height(sequence, prefix.entries, entry_height::<Ctx>);

    if of_height.dropped > 0 {
        super::count_fault_at_start();

        error!(
            log.path = %log.path().display(),
            "the engine log names height {sequence} and holds entries of another height: its first \
             {} entries are not replayed, and the {} entries of height {sequence} behind them are. \
             The node goes on. Nothing is to be done: leave the log and sign_record.bin in place",
            of_height.dropped,
            of_height.entries.len()
        );
    }

    Ok(of_height.entries)
}

/// The height an entry of the log names: a vote, a proposal and a proposed value carry
/// their height. A timeout names none (`None`): it is a step and a round.
pub fn entry_height<Ctx: Context>(entry: &WalEntry<Ctx>) -> Option<u64> {
    match entry {
        WalEntry::ConsensusMsg(msg) => Some(msg.height().as_u64()),
        WalEntry::ProposedValue(value) => Some(value.height.as_u64()),
        WalEntry::Timeout(_) => None,
    }
}

/// The entries of a log that belong to the height the log names (see
/// [`entries_of_height`]).
#[derive(Debug)]
pub struct OfHeight<T> {
    /// The entries of the log's own height, in the log's order: what a replay uses.
    pub entries: Vec<T>,
    /// How many entries stand before them and are not replayed. 0 for a log that holds
    /// one height.
    pub dropped: usize,
}

/// Keeps, of the entries of a log that names the height `sequence`, the entries of that
/// height: the one rule for what a replay uses, applied by the read at the start of a
/// height ([`fetch_entries`]) and by the read-only check before it (`check_log`), so both
/// see the same entries.
///
/// `height_of` gives the height an entry names, `None` for an entry that names none (a
/// timeout). The rule: find the last entry that names another height than `sequence`.
/// When there is none, every entry is kept. When there is one, it is dropped with
/// everything before it, and so are the entries behind it that name no height, up to the
/// first entry that names `sequence`: an entry that names no height belongs to the height
/// of the entries around it, and one that stands before the first entry of `sequence` may
/// belong to the other height. From the first entry that names `sequence` on, everything
/// is kept.
///
/// The log of a height in which the node took part holds votes of that height, so the rule
/// finds another height wherever entries of one stand in the log. Entries that name no
/// height and stand alone in a log are kept: nothing in them says another height.
pub fn entries_of_height<T, H>(sequence: u64, mut entries: Vec<T>, height_of: H) -> OfHeight<T>
where
    H: Fn(&T) -> Option<u64>,
{
    let last_other = entries
        .iter()
        .rposition(|entry| matches!(height_of(entry), Some(height) if height != sequence));

    let Some(last_other) = last_other else {
        return OfHeight {
            entries,
            dropped: 0,
        };
    };

    // The first entry behind it that names the log's own height; none: nothing is kept.
    let from = entries[last_other + 1..]
        .iter()
        .position(|entry| height_of(entry) == Some(sequence))
        .map_or(entries.len(), |at| last_other + 1 + at);

    let kept = entries.split_off(from);

    OfHeight {
        entries: kept,
        dropped: from,
    }
}

/// The entries of a log that could be read, in the log's order, up to the first one that
/// could not (see [`readable_prefix`]).
#[derive(Debug)]
pub struct Prefix<T> {
    /// The entries before the first one that could not be read or decoded.
    pub entries: Vec<T>,
    /// How many entries the log holds.
    pub total: usize,
    /// Why the read ended before the last entry of the log. `None`: every entry was read.
    pub stopped: Option<String>,
}

impl<T> Prefix<T> {
    /// How many entries were read: the entries before the first one that could not be.
    pub fn read(&self) -> usize {
        self.entries.len()
    }

    /// Was every entry of the log read?
    pub fn is_whole(&self) -> bool {
        self.stopped.is_none()
    }
}

/// Reads the entries of a log in order and ends at the first one that cannot be read
/// (`raw` gives an error for it) or decoded (`decode` gives an error for its bytes, or
/// gives up on them with a panic, which is caught here and counts as an entry that cannot
/// be decoded). It answers the entries before that one, with the counts and the reason.
///
/// Nothing after the first such entry is returned, decoded or asked from `raw`: a replay
/// of what this answers is a replay of the log's own history up to a point, never of a
/// history with an entry left out. The function is total: for every `raw` and every
/// `decode` it returns, so one entry that cannot be read never costs the thread that
/// reads the log.
///
/// `total` is the number of entries the log counts. A `raw` that ends before it without an
/// error is reported as a log that holds fewer entries than it counts.
pub fn readable_prefix<T, I, D>(total: usize, raw: I, decode: D) -> Prefix<T>
where
    I: IntoIterator<Item = io::Result<Vec<u8>>>,
    D: Fn(&[u8]) -> io::Result<T>,
{
    let mut entries = Vec::new();
    let mut stopped = None;

    for (idx, item) in raw.into_iter().enumerate() {
        // Entries are numbered from 1 for the operator.
        let number = idx + 1;

        let bytes = match item {
            Ok(bytes) => bytes,
            Err(e) => {
                stopped = Some(format!("entry {number} cannot be read: {e}"));
                break;
            }
        };

        match catch_unwind(AssertUnwindSafe(|| decode(&bytes))) {
            Ok(Ok(entry)) => entries.push(entry),
            Ok(Err(e)) => {
                stopped = Some(format!("entry {number} cannot be decoded: {e}"));
                break;
            }
            Err(_) => {
                stopped = Some(format!(
                    "entry {number} cannot be decoded: the decoder gave up on it"
                ));
                break;
            }
        }
    }

    if stopped.is_none() && entries.len() < total {
        stopped = Some(format!(
            "the log counts {total} entries and holds {}",
            entries.len()
        ));
    }

    Prefix {
        total: total.max(entries.len()),
        entries,
        stopped,
    }
}

fn dump_entries<'a, Ctx, Codec>(log: &'a mut wal::Log, codec: &'a Codec) -> Result<()>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    let len = log.len();
    let mut count = 0;

    info!("WAL Dump");
    info!("- Entries: {len}");
    info!("- Size:    {} bytes", log.size_bytes().unwrap_or(0));
    info!("Entries:");

    for (idx, entry) in log_entries(log, codec)?.enumerate() {
        count += 1;

        match entry {
            Ok(entry) => {
                info!("- #{idx}: {entry:?}");
            }
            Err(e) => {
                error!("- #{idx}: Error decoding WAL entry: {e}");
            }
        }
    }

    if count != len {
        error!("Expected {len} entries, but found {count} entries");
    }

    Ok(())
}

fn span_sequence(sequence: u64, msg: &WalMsg<impl Context>) -> u64 {
    if let WalMsg::StartedHeight(height, _) = msg {
        height.as_u64()
    } else {
        sequence
    }
}

fn wal_entry_type<Ctx: Context>(entry: &WalEntry<Ctx>) -> &'static str {
    use malachitebft_core_consensus::SignedConsensusMsg;

    match entry {
        WalEntry::ConsensusMsg(msg) => match msg {
            SignedConsensusMsg::Vote(_) => "Consensus(Vote)",
            SignedConsensusMsg::Proposal(_) => "Consensus(Proposal)",
        },
        WalEntry::ProposedValue(_) => "LocallyProposedValue",
        WalEntry::Timeout(_) => "Timeout",
    }
}
