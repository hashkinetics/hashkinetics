use std::io;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use eyre::eyre;
use ractor::{async_trait, Actor, ActorProcessingErr, ActorRef, RpcReplyPort, SpawnErr};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

use malachitebft_core_consensus::util::pretty::{PrettyProposal, PrettyVote};
use malachitebft_core_consensus::{ProposedValue, SignedConsensusMsg};
use malachitebft_core_types::{Context, Height, Value};
use malachitebft_metrics::SharedRegistry;
use malachitebft_wal as wal;

mod entry;
mod iter;
mod thread;

pub use entry::decode_entry;
pub use entry::WalCodec;
pub use entry::WalEntry;
pub use iter::log_entries;
pub use thread::{
    entries_of_height, entry_height, fetch_entries, readable_prefix, HeightLog, OfHeight, Prefix,
};

pub type WalRef<Ctx> = ActorRef<Msg<Ctx>>;

/// Faults of the log that are met once, where a log is opened or read at a start: entries
/// that cannot be read, entries of another height than the log names, bytes cut at the
/// open, a log set aside.
static FAULTS_AT_START: AtomicU64 = AtomicU64::new(0);

/// The failed appends of this process, counted by episode (see [`FaultEpisodes`]).
pub static APPEND_FAULTS: FaultEpisodes = FaultEpisodes::new();

/// The failed flushes of this process, counted by episode.
pub static FLUSH_FAULTS: FaultEpisodes = FaultEpisodes::new();

/// The heights of this process for which the entries of the log could not be read out,
/// counted by episode.
pub static FETCH_FAULTS: FaultEpisodes = FaultEpisodes::new();

/// The restarts of the log for a new height that could not be done, counted by episode:
/// one episode runs from the first restart that fails to the next restart that is done,
/// whatever was asked of the log meanwhile. While it runs the log owes a restart and
/// takes no entry ([`HeightLog`]); the appends, flushes and starts of a height that are
/// answered with [`RestartOwed`] meanwhile belong to this episode and open none of their
/// own ([`log_call`]).
pub static RESTART_FAULTS: FaultEpisodes = FaultEpisodes::new();

/// How many faults of its log this process has met since it started; 0 on a node whose
/// log reads and writes as it should. A fault met at a start counts once. Failed appends,
/// failed flushes and restarts of the log that could not be done count by episode: the
/// first failure after a success (or after the start) counts, and the failures that
/// follow it without a success between do not, so the number says how often the log went
/// from working to failing and does not grow with every call while a disk stays full. A
/// restart that stays owed is one episode, however many appends and flushes it holds
/// back. Read with no lock.
pub fn log_faults() -> u64 {
    FAULTS_AT_START.load(Ordering::Relaxed)
        + APPEND_FAULTS.count()
        + FLUSH_FAULTS.count()
        + FETCH_FAULTS.count()
        + RESTART_FAULTS.count()
}

/// How the answer of a log that owes a restart begins (the text of [`RestartOwed`]).
const RESTART_OWED_SAYS: &str = "the engine log could not be restarted";

/// The answer of the log while it owes a restart for a new height: the restart could not
/// be done, and nothing is written to the log before it is ([`HeightLog`]). It is the
/// answer of the restart that failed and of every append and flush that tried it again
/// without success, carried inside the `io::Error` of the call ([`restart_owed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartOwed {
    /// The height the log is to be restarted for.
    pub height: u64,
    /// The error of the last try.
    pub why: String,
}

impl std::fmt::Display for RestartOwed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{RESTART_OWED_SAYS} for height {}: {}. Nothing is written to the log until the \
             restart is done",
            self.height, self.why
        )
    }
}

impl std::error::Error for RestartOwed {}

/// The [`RestartOwed`] inside the error of a call to the log, when the call was answered
/// by a log that owes a restart. `None` for every other error.
pub fn restart_owed(e: &io::Error) -> Option<&RestartOwed> {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<RestartOwed>())
}

/// Is `why`, the text of an answer of the log, the answer of a log that owes a restart
/// ([`RestartOwed`])? For a caller that holds the answer as text only ([`log_call`]).
pub fn says_restart_owed(why: &str) -> bool {
    why.starts_with(RESTART_OWED_SAYS)
}

fn count_fault_at_start() {
    FAULTS_AT_START.fetch_add(1, Ordering::Relaxed);
}

/// How a line of the node's own log names a proposed value: its height, its round, its
/// valid round, the id of the value, its proposer and its validity. The value itself is
/// never written out, whatever its size.
pub struct ValueSummary<'a, Ctx: Context>(pub &'a ProposedValue<Ctx>);

impl<Ctx: Context> std::fmt::Display for ValueSummary<'_, Ctx> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = self.0;

        write!(
            f,
            "ProposedValue(height: {}, round: {}, valid_round: {}, value: {}, from: {}, \
             validity: {:?})",
            value.height,
            value.round,
            value.valid_round,
            value.value.id(),
            value.proposer,
            value.validity
        )
    }
}

/// How a line of the node's own log names an entry of the engine log: what the entry is,
/// with its height, its round and the id of the value it names (a timeout: its step and
/// its round). A value is never written out, whatever its size, and neither is a
/// signature.
pub struct EntrySummary<'a, Ctx: Context>(pub &'a WalEntry<Ctx>);

impl<Ctx: Context> std::fmt::Display for EntrySummary<'_, Ctx> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            WalEntry::ConsensusMsg(SignedConsensusMsg::Vote(vote)) => {
                write!(f, "{}", PrettyVote::<Ctx>(&vote.message))
            }
            WalEntry::ConsensusMsg(SignedConsensusMsg::Proposal(proposal)) => {
                write!(f, "{}", PrettyProposal::<Ctx>(&proposal.message))
            }
            WalEntry::Timeout(timeout) => write!(f, "{timeout}"),
            WalEntry::ProposedValue(value) => write!(f, "{}", ValueSummary(value)),
        }
    }
}

/// Failures of one kind of call, counted by episode. An episode opens with the first
/// failure after a success (or after the process started) and ends with the next success.
#[derive(Debug, Default)]
pub struct FaultEpisodes {
    open: AtomicBool,
    count: AtomicU64,
}

impl FaultEpisodes {
    pub const fn new() -> Self {
        Self {
            open: AtomicBool::new(false),
            count: AtomicU64::new(0),
        }
    }

    /// A call failed. Answers whether this failure opens an episode: that one is counted
    /// and reported to the operator, the failures after it in the same episode are not.
    pub fn failed(&self) -> bool {
        let opens = !self.open.swap(true, Ordering::Relaxed);

        if opens {
            self.count.fetch_add(1, Ordering::Relaxed);
        }

        opens
    }

    /// A call succeeded: an open episode ends.
    pub fn succeeded(&self) {
        self.open.store(false, Ordering::Relaxed);
    }

    /// How many episodes have opened.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

/// The status the process ends with when its log no longer answers
/// ([`end_process_without_log`]): the status the node's supervisor ends the process with
/// for a failed actor, so the service supervisor treats both alike and starts the node
/// again.
pub const LOG_GONE_EXIT_STATUS: i32 = 70;

/// What a call to the log came to (see [`log_call`]).
#[derive(Debug, PartialEq, Eq)]
pub enum LogCall<T> {
    /// The log did what was asked.
    Done(T),
    /// The log answered with an error: its file could not be written, flushed or made
    /// ready. The running process holds everything the entry would have held, so the node
    /// goes on. `why` is the log's error; `first` says that this failure opened an episode.
    Fault { why: String, first: bool },
    /// The call got no answer: the log's actor or its thread is gone. A node does not go
    /// on without its log: the process ends ([`end_process_without_log`]).
    Gone(String),
}

/// Sorts the result of a call to the log into the three cases of [`LogCall`] and keeps the
/// episodes of `episodes`: a success ends an open episode, an error of the log opens one
/// when none is open. The outer error is the call's own (no answer came back), the inner
/// one is the log's answer.
///
/// An answer that says the log owes a restart ([`RestartOwed`]) is a fault with
/// `first: false` and leaves `episodes` as it is: one restart that cannot be done is
/// behind every such answer until it is done, and it is counted and reported once, by the
/// log's thread, in an episode of its own ([`RESTART_FAULTS`]).
pub fn log_call<T, E, F>(result: Result<Result<T, E>, F>, episodes: &FaultEpisodes) -> LogCall<T>
where
    E: std::fmt::Display,
    F: std::fmt::Display,
{
    match result {
        Ok(Ok(value)) => {
            episodes.succeeded();
            LogCall::Done(value)
        }
        Ok(Err(e)) => {
            let why = e.to_string();
            let first = !says_restart_owed(&why) && episodes.failed();

            LogCall::Fault { why, first }
        }
        Err(e) => LogCall::Gone(e.to_string()),
    }
}

/// Ends the process because its log no longer answers. A seat that went on would run with
/// no log at all, at this height and at every later one, and a later start would find
/// nothing of them; ending here costs one restart, and the start reads the log again.
/// `call` names what was asked of the log, `why` is what the call came to.
pub fn end_process_without_log(call: &str, why: &str) -> ! {
    error!(
        "the engine log does not answer ({call}: {why}): a node does not go on without its \
         log, so this process ends with status {LOG_GONE_EXIT_STATUS} and the service supervisor \
         starts the node again. If the node ends this way at every start, keep its home as it is \
         (the log and sign_record.bin in place) and read the lines of the log's thread above \
         this one"
    );

    std::process::exit(LOG_GONE_EXIT_STATUS)
}

/// What [`check_log`] found at the path of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogCheck {
    /// Nothing is at the path: the engine creates a new log there.
    NoFile,
    /// A file of no bytes is at the path: the engine writes the header of a new log into
    /// it.
    Empty,
    /// The file's header cannot be read (the text says why): the engine does not open
    /// such a file, so a node with it in place does not start.
    HeaderUnreadable(String),
    /// The file has the header of a log.
    Holds {
        /// The height the log belongs to.
        sequence: u64,
        /// How many whole entries the file holds, by their length fields.
        entries: usize,
        /// How many of them a replay of this log would use: the entries that can be read
        /// and decoded, from the first one on, before one cannot (`readable_prefix`), and
        /// of those the entries of the log's own height (`entries_of_height`).
        readable: usize,
        /// Why a replay would use fewer entries than the file holds: the read ended
        /// before the last entry, or entries of another height than the log's own are
        /// not replayed, or both. `None`: every entry reads and is of the log's height.
        stopped: Option<String>,
        /// How many bytes follow the last whole entry: the engine cuts them when it opens
        /// the log.
        cut_bytes: u64,
    },
}

/// A log that holds entries of another height than the one it names
/// ([`check_log_heights`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixedLog {
    /// The height the log names.
    pub sequence: u64,
    /// How many entries a replay leaves out by the rule of `entries_of_height`: the
    /// entries of another height, with the entries that stand among and before them.
    pub not_replayed: usize,
    /// How many entries of the log's own height a replay uses.
    pub replayed: usize,
}

/// What a read of a log for the check found (`read_for_check`).
struct CheckedRead {
    sequence: u64,
    /// The whole entries in the file.
    total: usize,
    /// The entries a replay uses.
    replayed: usize,
    /// The entries a replay leaves out because of their height.
    not_replayed: usize,
    /// Why the read ended before the last entry, when it did.
    stopped: Option<String>,
    cut_bytes: u64,
}

/// Reads a log that was opened for reading only as the engine reads it at the start of the
/// log's height (`fetch_entries`): the same reader up to the first entry that cannot be
/// read, and the same rule for the entries of another height.
fn read_for_check<Ctx, Codec>(
    mut log: wal::log::ReadOnlyLog,
    codec: &Codec,
) -> io::Result<CheckedRead>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    let sequence = log.sequence();
    let entries = log.len();

    // Only the height each entry names is kept: each entry is decoded and dropped.
    let prefix: Prefix<Option<u64>> = readable_prefix(entries, log.iter()?, |bytes| {
        decode_entry::<Ctx, Codec, _>(codec, io::Cursor::new(bytes))
            .map(|entry| entry_height(&entry))
    });

    let Prefix {
        entries: heights,
        total,
        stopped,
    } = prefix;

    let of_height = entries_of_height(sequence, heights, |height: &Option<u64>| *height);

    Ok(CheckedRead {
        sequence,
        total,
        replayed: of_height.entries.len(),
        not_replayed: of_height.dropped,
        stopped,
        cut_bytes: log.bytes_past_entries(),
    })
}

/// Reads what the log at `path` holds, as the engine would read it at a start, without
/// changing anything: the file is opened for reading only, no lock is taken, nothing is
/// created, cut or written. It is for the node, which asks before it starts the engine
/// and decides from the answer what it lets its seat sign; the node makes sure that no
/// other process runs on the same home.
///
/// The entries are counted as a replay would use them: the engine never replays an entry
/// of another height than the one the log names, and neither are such entries counted as
/// `readable` here (the one rule for both is `entries_of_height`).
///
/// An `Err` is a path that could not be opened or read for a reason that is not in the
/// content of a log (it names no regular file, the process may not read it, a read
/// failed).
pub fn check_log<Ctx, Codec>(path: &Path, codec: &Codec) -> io::Result<LogCheck>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    match wal::log::inspect(path)? {
        wal::log::Inspected::NoFile => Ok(LogCheck::NoFile),
        wal::log::Inspected::Empty => Ok(LogCheck::Empty),
        wal::log::Inspected::HeaderUnreadable(e) => Ok(LogCheck::HeaderUnreadable(e.to_string())),
        wal::log::Inspected::Holds(log) => {
            let read = read_for_check::<Ctx, Codec>(log, codec)?;

            let other_height = (read.not_replayed > 0).then(|| {
                format!(
                    "{} entries are not replayed: the log names height {} and they are of \
                     another height or stand among such entries",
                    read.not_replayed, read.sequence
                )
            });

            let stopped = match (read.stopped, other_height) {
                (Some(ended), Some(other_height)) => Some(format!("{ended}; {other_height}")),
                (ended, other_height) => ended.or(other_height),
            };

            Ok(LogCheck::Holds {
                sequence: read.sequence,
                entries: read.total,
                readable: read.replayed,
                stopped,
                cut_bytes: read.cut_bytes,
            })
        }
    }
}

/// Answers whether the log at `path` holds entries of another height than the one it
/// names, read as [`check_log`] reads it and with the same rule (`entries_of_height`), and
/// as little changed: the file is opened for reading only.
///
/// `Ok(None)`: no entry that can be read names another height than the log's own; also
/// for a path without a file, a file of no bytes and a header that cannot be read, which
/// [`check_log`] tells apart. `Ok(Some(_))`: the log names one height and holds entries
/// of another; a start of the engine on it replays only the entries of its own height and
/// counts one fault. The entries behind one that cannot be read are not looked at, here
/// as in a replay.
///
/// An `Err` is as for [`check_log`].
pub fn check_log_heights<Ctx, Codec>(path: &Path, codec: &Codec) -> io::Result<Option<MixedLog>>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    match wal::log::inspect(path)? {
        wal::log::Inspected::NoFile
        | wal::log::Inspected::Empty
        | wal::log::Inspected::HeaderUnreadable(_) => Ok(None),
        wal::log::Inspected::Holds(log) => {
            let read = read_for_check::<Ctx, Codec>(log, codec)?;

            Ok((read.not_replayed > 0).then_some(MixedLog {
                sequence: read.sequence,
                not_replayed: read.not_replayed,
                replayed: read.replayed,
            }))
        }
    }
}

/// Moves a log whose header cannot be read out of the engine's way: the file at `path`
/// is renamed to the same name with `.unreadable` added, in the same folder, so the engine
/// finds no file at `path` and starts a new log. The bytes are kept for a person to look
/// at; the node never reads the renamed file. At most one such file is kept: a file set
/// aside earlier is replaced by this one. Counts one fault ([`log_faults`]).
///
/// Answers the new path. On an error nothing was renamed.
pub fn set_log_aside(path: &Path) -> io::Result<PathBuf> {
    let mut name = path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path of the log names no file",
            )
        })?
        .to_os_string();

    name.push(".unreadable");

    let aside = path.with_file_name(name);

    std::fs::rename(path, &aside)?;

    count_fault_at_start();

    Ok(aside)
}

pub struct Wal<Ctx, Codec> {
    span: tracing::Span,
    _marker: PhantomData<(Ctx, Codec)>,
}

impl<Ctx, Codec> Wal<Ctx, Codec>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    pub fn new(span: tracing::Span) -> Self {
        Self {
            span,
            _marker: PhantomData,
        }
    }

    pub async fn spawn(
        _ctx: &Ctx,
        codec: Codec,
        path: PathBuf,
        _metrics: SharedRegistry,
        span: tracing::Span,
    ) -> Result<WalRef<Ctx>, SpawnErr> {
        let (actor_ref, _) = Actor::spawn(None, Self::new(span), Args { path, codec }).await?;
        Ok(actor_ref)
    }
}

pub type WalReply<T> = RpcReplyPort<eyre::Result<T>>;

pub enum Msg<Ctx: Context> {
    StartedHeight(Ctx::Height, WalReply<Option<Vec<WalEntry<Ctx>>>>),
    Reset(Ctx::Height, WalReply<()>),
    Append(Ctx::Height, WalEntry<Ctx>, WalReply<()>),
    Flush(WalReply<()>),
    Dump,
}

pub struct Args<Codec> {
    pub path: PathBuf,
    pub codec: Codec,
}

pub struct State<Ctx: Context> {
    height: Ctx::Height,
    wal_sender: mpsc::Sender<self::thread::WalMsg<Ctx>>,
    _handle: std::thread::JoinHandle<()>,
}

impl<Ctx, Codec> Wal<Ctx, Codec>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    async fn handle_msg(
        &self,
        _myself: WalRef<Ctx>,
        msg: Msg<Ctx>,
        state: &mut State<Ctx>,
    ) -> Result<(), ActorProcessingErr> {
        match msg {
            Msg::StartedHeight(height, reply_to) => {
                if state.height == height {
                    debug!(%height, "WAL already at height, returning empty entries");
                    reply_to
                        .send(Ok(None))
                        .map_err(|e| eyre!("Failed to send reply: {e}"))?;
                    return Ok(());
                }

                // The actor takes the height here, before the log's thread has restarted
                // the log for it, and from here on passes the entries of this height on.
                // The thread is what keeps them out of a log that is not ready: while the
                // restart for this height is not done it writes nothing and answers every
                // append and flush with `RestartOwed`, and it tries the restart again
                // before each of them (`HeightLog`). So an entry of this height reaches
                // the file only once the file names this height and holds no other entry.
                state.height = height;

                self.started_height(state, height, reply_to).await?;
            }

            Msg::Reset(height, reply_to) => {
                self.reset(state, height, reply_to).await?;
            }

            Msg::Append(height, entry, reply_to) => {
                if height != state.height {
                    // The line names the entry by its height, its round and the id of its
                    // value (`EntrySummary`): a value is never written out.
                    warn!(
                        wal.height = %state.height, entry.height = %height,
                        "Ignoring append, mismatched height: {}", EntrySummary(&entry)
                    );

                    reply_to
                        .send(Ok(()))
                        .map_err(|e| eyre!("Failed to send reply: {e}"))?;
                } else {
                    self.write_log(state, entry, reply_to).await?;
                }
            }

            Msg::Flush(reply_to) => {
                self.flush_log(state, reply_to).await?;
            }

            Msg::Dump => {
                state.wal_sender.send(self::thread::WalMsg::Dump).await?;
            }
        }

        Ok(())
    }

    async fn reset(
        &self,
        state: &mut State<Ctx>,
        height: Ctx::Height,
        reply_to: WalReply<()>,
    ) -> Result<(), ActorProcessingErr> {
        let (tx, rx) = oneshot::channel();

        state
            .wal_sender
            .send(self::thread::WalMsg::Reset(height, tx))
            .await?;

        let result = rx.await?;

        reply_to
            .send(result)
            .map_err(|e| eyre!("Failed to send reply: {e}"))?;

        Ok(())
    }

    async fn started_height(
        &self,
        state: &mut State<Ctx>,
        height: <Ctx as Context>::Height,
        reply_to: WalReply<Option<Vec<WalEntry<Ctx>>>>,
    ) -> Result<(), ActorProcessingErr> {
        let (tx, rx) = oneshot::channel();

        state
            .wal_sender
            .send(self::thread::WalMsg::StartedHeight(height, tx))
            .await?;

        let to_replay = rx
            .await?
            .map(|entries| Some(entries).filter(|entries| !entries.is_empty()));

        reply_to
            .send(to_replay)
            .map_err(|e| eyre!("Failed to send reply: {e}"))?;

        Ok(())
    }

    async fn write_log(
        &self,
        state: &mut State<Ctx>,
        msg: impl Into<WalEntry<Ctx>>,
        reply_to: WalReply<()>,
    ) -> Result<(), ActorProcessingErr> {
        let entry = msg.into();
        let (tx, rx) = oneshot::channel();

        state
            .wal_sender
            .send(self::thread::WalMsg::Append(entry, tx))
            .await?;

        let result = rx.await?;

        reply_to
            .send(result)
            .map_err(|e| eyre!("Failed to send reply: {e}"))?;

        Ok(())
    }

    async fn flush_log(
        &self,
        state: &mut State<Ctx>,
        reply_to: WalReply<()>,
    ) -> Result<(), ActorProcessingErr> {
        let (tx, rx) = oneshot::channel();

        state
            .wal_sender
            .send(self::thread::WalMsg::Flush(tx))
            .await?;

        let result = rx.await?;

        reply_to
            .send(result)
            .map_err(|e| eyre!("Failed to send reply: {e}"))?;

        Ok(())
    }
}

#[async_trait]
impl<Ctx, Codec> Actor for Wal<Ctx, Codec>
where
    Ctx: Context,
    Codec: WalCodec<Ctx>,
{
    type Msg = Msg<Ctx>;
    type Arguments = Args<Codec>;
    type State = State<Ctx>;

    #[tracing::instrument(
        name = "wal.pre_start",
        parent = &self.span,
        skip_all,
    )]
    async fn pre_start(
        &self,
        _myself: WalRef<Ctx>,
        args: Self::Arguments,
    ) -> Result<Self::State, ActorProcessingErr> {
        let log = wal::Log::open(&args.path)?;
        info!("Opened WAL at {}", args.path.display());

        // The open keeps the file up to its last whole entry and cuts what follows. A cut
        // loses entries, so it is said and counted here, where the log is opened.
        let cut = log.bytes_cut_at_open();

        if cut > 0 {
            count_fault_at_start();

            error!(
                "the engine log {} ended in {cut} bytes that held no whole entry: they were cut \
                 when the log was opened, and the {} entries before them are kept. The node goes \
                 on from those and follows the chain. This seat may sign nothing new at the \
                 height it was in and signs again at the next one. Leave the log and \
                 sign_record.bin in place: the sign record covers the safety part of a log fault \
                 when it was live for every signature of the height",
                args.path.display(),
                log.len()
            );
        }

        let (tx, rx) = mpsc::channel(100);

        // Spawn a system thread to perform blocking WAL operations.
        let handle = self::thread::spawn(self.span.clone(), log, args.codec, rx);

        Ok(State {
            height: Ctx::Height::ZERO,
            wal_sender: tx,
            _handle: handle,
        })
    }

    #[tracing::instrument(
        name = "wal",
        parent = &self.span,
        skip_all,
        fields(height = %span_height(state.height, &msg)),
    )]
    async fn handle(
        &self,
        myself: WalRef<Ctx>,
        msg: Self::Msg,
        state: &mut Self::State,
    ) -> Result<(), ActorProcessingErr> {
        if let Err(e) = self.handle_msg(myself, msg, state).await {
            error!("Failed to handle WAL message: {e}");
        }

        Ok(())
    }

    #[tracing::instrument(
        name = "wal.post_stop",
        parent = &self.span,
        skip_all,
        fields(height = %state.height),
    )]
    async fn post_stop(
        &self,
        _: WalRef<Ctx>,
        state: &mut Self::State,
    ) -> Result<(), ActorProcessingErr> {
        info!("Shutting down WAL");

        let _ = state.wal_sender.send(self::thread::WalMsg::Shutdown).await;

        Ok(())
    }
}

/// Use the height we are about to start instead of the current height
/// for the tracing span of the WAL actor when starting a new height.
fn span_height<Ctx: Context>(height: Ctx::Height, msg: &Msg<Ctx>) -> Ctx::Height {
    if let Msg::StartedHeight(h, _) = msg {
        *h
    } else {
        height
    }
}

/// A log file that ends in zeros, read as the engine reads it before a start
/// (`wal::log::inspect`, which [`check_log`] uses) and opened as the log's actor opens it.
/// No actor runs here.
#[cfg(test)]
mod hk_zero_tail_tests {
    use super::*;

    /// Entries as the engine writes them for a timeout of round 0: the tag, the step, the
    /// round.
    const PROPOSE_TIMEOUT: [u8; 10] = [0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    const PREVOTE_TIMEOUT: [u8; 10] = [0x02, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];

    /// The path of a log in a new folder of its own.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hk_engine_wal_{tag}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch folder");
        dir.join("consensus.wal")
    }

    /// Zeros behind the last entry of a log are no entries. The read before a start counts
    /// the entries before them and says how many bytes follow, and changes nothing; the
    /// open counts the same entries, cuts the zeros and says how many bytes it cut, so the
    /// actor that opens the log reports and counts the cut.
    #[test]
    fn a_log_that_ends_in_zeros_is_read_and_opened_without_them() {
        let path = scratch("zero_tail");

        {
            let mut log = wal::Log::open(&path).expect("a new log opens");
            log.restart(7).expect("the height is written");
            log.append(PROPOSE_TIMEOUT).expect("an entry is written");
            log.append(PREVOTE_TIMEOUT).expect("an entry is written");
            log.flush().expect("the log is flushed");
        }

        let whole = std::fs::read(&path).expect("the log is read");
        let mut with_tail = whole.clone();
        with_tail.resize(whole.len() + 26, 0);
        std::fs::write(&path, &with_tail).expect("the zeros are written");

        match wal::log::inspect(&path).expect("the path of the log can be read") {
            wal::log::Inspected::Holds(log) => {
                assert_eq!(
                    (log.sequence(), log.len(), log.bytes_past_entries()),
                    (7, 2, 26),
                    "two entries, and 26 bytes that hold no whole entry"
                );
            }
            other => panic!("the file has the header of a log: {other:?}"),
        }
        assert_eq!(
            std::fs::read(&path).expect("the log is read"),
            with_tail,
            "the read before a start changes nothing"
        );

        {
            let log = wal::Log::open(&path).expect("the log opens");
            assert_eq!(
                (log.sequence(), log.len(), log.bytes_cut_at_open()),
                (7, 2, 26),
                "the open keeps the two entries and says what it cut"
            );
        }
        assert_eq!(
            std::fs::read(&path).expect("the log is read"),
            whole,
            "the open cut the zeros, and entries are appended behind the last whole entry"
        );

        let _ = std::fs::remove_dir_all(path.parent().expect("the scratch folder"));
    }
}
