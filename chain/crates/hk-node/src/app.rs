//! The consensus↔application message loop — mirrors the engine example's app.rs,
//! driving HkApp (which drives the verified hk-state chain).

use eyre::eyre;
use tracing::{debug, error, info, warn};

use malachitebft_app_channel::app::engine::host::Next;
use malachitebft_app_channel::app::types::core::Round;
use malachitebft_app_channel::app::types::LocallyProposedValue;
use malachitebft_app_channel::{AppMsg, Channels, NetworkMsg};

use hk_consensus::HkContext;

use crate::codec::HkCodec;
use crate::state::HkApp;

pub async fn run(state: &mut HkApp, channels: &mut Channels<HkContext>) -> eyre::Result<()> {
    use malachitebft_codec::Codec;

    while let Some(msg) = channels.consensus.recv().await {
        match msg {
            AppMsg::ConsensusReady { reply, .. } => {
                let start_height = state.start_height();
                info!(%start_height, "Consensus is ready");
                if reply.send((start_height, state.validator_set())).is_err() {
                    error!("Failed to send ConsensusReady reply");
                }
            }

            AppMsg::StartedRound { height, round, proposer, role: _, reply_value } => {
                info!(%height, %round, %proposer, "Started round");
                state.current_height = height;
                state.current_round = round;
                state.current_proposer = Some(proposer);
                // The first round this process is told of starts the stall clock of the
                // seat's reserve (state.rs `started_round`); every later round changes
                // nothing there, and each decision that completes moves it (`note_decided`).
                state.started_round(std::time::Instant::now());

                let undecided = state.undecided_at(height, round);
                if reply_value.send(undecided).is_err() {
                    error!("Failed to send StartedRound reply");
                }
            }

            AppMsg::GetValue { height, round, timeout, reply } => {
                info!(%height, %round, "Consensus requests a value to propose");

                // R15b: the block-time floor — a round-0 proposer waits out the remainder of
                // `HK_MIN_BLOCK_INTERVAL_MS` since its last commit before it builds (clamped
                // to half the propose timeout; rounds > 0 never wait).
                let wait = state.propose_wait(round, timeout);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }

                let proposal = match state.previously_built(height, round) {
                    Some(p) => {
                        info!(value = %p.value.id(), "Re-using previously built value");
                        p
                    }
                    None => state.propose_value(height, round),
                };

                if reply.send(proposal.clone()).is_err() {
                    error!("Failed to send GetValue reply");
                }

                for stream_message in state.stream_proposal(proposal, Round::Nil) {
                    channels
                        .network
                        .send(NetworkMsg::PublishProposalPart(stream_message))
                        .await?;
                }
            }

            AppMsg::ExtendVote { reply, .. } => {
                if reply.send(None).is_err() {
                    error!("Failed to send ExtendVote reply");
                }
            }

            AppMsg::VerifyVoteExtension { reply, .. } => {
                if reply.send(Ok(())).is_err() {
                    error!("Failed to send VerifyVoteExtension reply");
                }
            }

            AppMsg::ReceivedProposalPart { from, part, reply } => {
                // v0.19.12: a received proposal's value is taken from the signed proposal
                // (`ReceivedVerifiedProposal` below), which carries the same bytes under
                // a signature the engine has checked. The parts are dropped on arrival:
                // nothing is buffered, reassembled or stored, and the engine is answered
                // `None`. This node still SENDS its own proposals as streams, for seats on
                // older releases.
                debug!(%from, sequence = %part.sequence, "Proposal part ignored: values come from signed proposals");
                if reply.send(None).is_err() {
                    error!("Failed to send ReceivedProposalPart reply");
                }
            }

            AppMsg::ReceivedVerifiedProposal { height, round, valid_round, proposer, value, reply } => {
                // v0.19.12: the engine verified this proposal under the scheduled
                // proposer's key (the signature, and that the id is the hash of the bytes) and
                // has no value for it yet, or the proposal is this node's OWN signed proposal
                // that reached the engine as an input (read back from its log at a start, or
                // returned by a peer) and was not signed in this run, which the engine hands
                // over although it holds the value, once per round and value id of a height in
                // a run (`malachitebft_core_consensus` `on_proposal`). The proposal carries the
                // whole batch and the signature covers it. The engine writes the answer to its WAL.
                // v0.19.13: the answer is a value the host votes for, or `None`. A value the
                // host keeps but does not vote for is answered `None` like one it does not keep
                // (state.rs `received_verified_proposal`): the engine is handed no value for
                // that proposal, and the line below is written only for a value it is handed.
                let proposed_value =
                    state.received_verified_proposal(height, round, valid_round, proposer, value);
                if let Some(v) = &proposed_value {
                    info!(%height, %round, %proposer, value = %v.value.id(), "Value taken from the signed proposal");
                }
                if reply.send(proposed_value).is_err() {
                    error!("Failed to send ReceivedVerifiedProposal reply");
                }
            }

            AppMsg::Decided { certificate, extensions, reply } => {
                info!(
                    height = %certificate.height,
                    round = %certificate.round,
                    value = %certificate.value_id,
                    "Consensus decided — committing to the chain"
                );

                // v0.19.13: named here, before the certificate moves into `commit`.
                let decided_height = certificate.height;
                let decided_value = certificate.value_id;

                // v0.19.14: `commit` closes the height in this seat's sign record before it
                // does anything else: the seat signs nothing more for a decided height,
                // whether the commit below succeeds or the height is started again.
                match state.commit(certificate, extensions) {
                    Ok(()) => {
                        state.note_decided();
                        if reply
                            .send(Next::Start(state.current_height, state.validator_set()))
                            .is_err()
                        {
                            error!("Failed to send Decided reply");
                        }
                    }
                    Err(e) => {
                        let height = state.current_height;
                        // v0.19.13: the decided value did not commit. A value the store holds
                        // is remembered as refused for this height (the host does not hand it
                        // to the engine again when a round starts or when its proposal
                        // arrives, and does not serve the stored copy as its own proposal),
                        // and the height restarts after a wait that grows with each
                        // consecutive failure at this height, up to a cap
                        // (`state::restart_wait`). The node restarts the height, gets the
                        // value again through the sync arm, and tries the commit again.
                        // v0.19.14: it casts no vote and makes no proposal at this height
                        // meanwhile (`commit` closed the sign record for it).
                        // The failure is also a state an operator can read without the
                        // journal: `commit_failed` hands the error to the commit cell with
                        // the count and the class of its cause (`hk_chainInfo.commit`), and
                        // at the third failure in a row it says what the operator does. The
                        // commit that completes empties the cell.
                        let (failures, wait) = state.commit_failed(decided_height, decided_value, &e);
                        error!(
                            %e,
                            %height,
                            value = %decided_value,
                            failures,
                            wait_ms = wait.as_millis() as u64,
                            "Commit failed — restarting height after the wait"
                        );
                        tokio::time::sleep(wait).await;
                        if reply
                            .send(Next::Restart(height, state.validator_set()))
                            .is_err()
                        {
                            error!("Failed to send Decided restart reply");
                        }
                    }
                }
            }

            AppMsg::ProcessSyncedValue { height, round, proposer, value_bytes, reply } => {
                info!(%height, %round, "Processing synced value");

                match HkCodec.decode(value_bytes) {
                    Ok(decoded) => {
                        let decoded: hk_consensus::HkValue = decoded;
                        // v0.19.10 (the VZ-2 review): a synced value's id is the hash of its
                        // bytes, recomputed HERE — never the id carried inside the wire value.
                        // The commit certificate signs the id, and the engine compares the
                        // value's id with the certificate's; until v0.19.10 that comparison
                        // read the carried field, so a sync peer answering our request could
                        // bind arbitrary bytes to a valid certificate. Rebuilding the value
                        // from its bytes makes the certificate bind the bytes.
                        let value = hk_consensus::HkValue::new(decoded.txs.clone());
                        if value.id != decoded.id {
                            error!(
                                %height, %round, carried = %decoded.id, actual = %value.id,
                                "synced value carries an id that is not the hash of its bytes — refusing"
                            );
                            if reply.send(None).is_err() {
                                error!("Failed to send ProcessSyncedValue reply");
                            }
                        } else {
                            let proposed = malachitebft_app_channel::app::types::ProposedValue {
                                height,
                                round,
                                valid_round: Round::Nil,
                                proposer,
                                value,
                                validity: malachitebft_app_channel::app::types::core::Validity::Valid,
                            };
                            state.store_undecided(proposed.clone());
                            if reply.send(Some(proposed)).is_err() {
                                error!("Failed to send ProcessSyncedValue reply");
                            }
                        }
                    }
                    Err(e) => {
                        error!(%e, "Failed to decode synced value");
                        if reply.send(None).is_err() {
                            error!("Failed to send ProcessSyncedValue reply");
                        }
                    }
                }
            }

            AppMsg::GetDecidedValue { height, reply } => {
                // R10 v2: RAM window first, then the on-disk block log.
                let raw = state.decided_value(height.as_u64());
                if reply.send(raw).is_err() {
                    error!("Failed to send GetDecidedValue reply");
                }
            }

            AppMsg::GetHistoryMinHeight { reply } => {
                if reply.send(state.earliest_height()).is_err() {
                    error!("Failed to send GetHistoryMinHeight reply");
                }
            }

            AppMsg::RestreamProposal { height, round, valid_round, address, value_id } => {
                info!(%height, %round, %valid_round, "Restreaming proposal");

                // v0.19.12: the value is looked up by id under every round of the height, as
                // `commit` does. It is stored under the round of the proposal that first
                // delivered it. A later re-proposal of the same value is completed inside the
                // engine, without the host being asked, when the engine holds the value for
                // its valid round, so the value can be held under an earlier round than
                // either round named here. When it is found, the stream below is built from
                // it for this round; when it is not, nothing is sent and the miss is logged.
                match state.find_undecided_in_height(height, value_id) {
                    Some(p) => {
                        let lpv = LocallyProposedValue { height, round, value: p.value };
                        // v0.19.12: the stream names the proposer who signed the proposal (this
                        // node for its own re-proposal, the original seat otherwise), which is
                        // what seats on older releases expect of a stream.
                        for stream_message in crate::state::proposal_stream(lpv, valid_round, address) {
                            channels
                                .network
                                .send(NetworkMsg::PublishProposalPart(stream_message))
                                .await?;
                        }
                    }
                    None => {
                        warn!(%height, %round, %valid_round, value = %value_id, "Restream asked for a value this node does not hold: no stream sent");
                    }
                }
            }
        }
    }

    Err(eyre!("Consensus channel closed unexpectedly"))
}

/// The engine's log and the height it belongs to: a log names one height and holds the
/// entries of that height only. The restart for a new height cuts the entries and syncs
/// the cut before it writes the height; while a restart is not done nothing is appended;
/// and a read for a replay returns the entries of the log's own height only. No engine
/// runs here: a log is a file in a folder of its own under the OS temp dir, written through
/// the engine's log crate, and a step of the file is made to fail by a file that follows a
/// script.
#[cfg(test)]
mod engine_log_height_tests {
    use std::io::{self, Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use malachitebft_app_channel::app::engine::wal as engine_wal;
    use malachitebft_app_channel::app::engine::wal::{FaultEpisodes, HeightLog, LogCall, LogCheck, MixedLog};
    use malachitebft_app_channel::app::types::core::{NilOrVal, Round, SignedVote, Timeout, TimeoutKind, Validity};
    use malachitebft_app_channel::app::types::{ProposedValue, SignedConsensusMsg};
    use malachitebft_app_channel::app::wal::log::Log;
    use malachitebft_app_channel::app::wal::{Log as EngineLog, Storage};
    use malachitebft_codec::Codec;

    use hk_consensus::{HkAddress, HkContext, HkHeight, HkSig, HkValue, HkVote};
    use hk_crypto::hashsig::CONSENSUS_SIG_LEN;

    use crate::codec::HkCodec;

    /// Entries every reader of the log decodes and that name no height: a timeout of round
    /// 0 (the tag, the step, the round).
    const PROPOSE_TIMEOUT: &[u8] = &[0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    const PREVOTE_TIMEOUT: &[u8] = &[0x02, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
    const PRECOMMIT_TIMEOUT: &[u8] = &[0x02, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
    /// The bytes of the file's header: the version (4), then the height the log names (8).
    const HEADER: usize = 12;
    /// The steps of a restart of the log, in their order: the entries are cut, the cut is
    /// synced, the height's place in the header is sought, the height is written, the
    /// height is synced.
    const RESTART_STEPS: [&str; 5] = ["truncate", "sync", "seek", "write", "sync"];

    /// The path of a log in a new folder of its own.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hk_engine_log_height_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("consensus.wal")
    }

    fn remove(path: &Path) {
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The header of a log that names `sequence`.
    fn header(sequence: u64) -> Vec<u8> {
        let mut bytes = 1u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes
    }

    /// A log of height `sequence` with `entries`, written at `path` through the engine's
    /// log crate and closed.
    fn write_log(path: &Path, sequence: u64, entries: &[&[u8]]) {
        let _ = std::fs::remove_file(path);
        let mut log = EngineLog::open(path).expect("a new log opens");
        log.restart(sequence).expect("the height is written");
        for entry in entries {
            log.append(*entry).expect("an entry is written");
        }
        log.flush().expect("the log is flushed");
    }

    /// What the next open of the file finds: the height it names and its whole entries.
    fn next_open(path: &Path) -> (u64, usize) {
        let log = EngineLog::open(path).expect("the file opens as a log");
        assert_eq!(log.bytes_cut_at_open(), 0, "every byte of the file belongs to the header or a whole entry");
        (log.sequence(), log.len())
    }

    fn check(path: &Path) -> LogCheck {
        engine_wal::check_log::<HkContext, HkCodec>(path, &HkCodec).expect("the path of the log can be read")
    }

    fn mixed(path: &Path) -> Option<MixedLog> {
        engine_wal::check_log_heights::<HkContext, HkCodec>(path, &HkCodec).expect("the path of the log can be read")
    }

    fn replay(path: &Path) -> Vec<engine_wal::WalEntry<HkContext>> {
        let mut log = EngineLog::open(path).expect("the file opens as a log");
        engine_wal::fetch_entries::<HkContext, HkCodec, _>(&mut log, &HkCodec).expect("the log is read")
    }

    fn seat() -> HkAddress {
        HkAddress::new([7u8; HkAddress::LENGTH])
    }

    /// An entry as the engine writes it for a message: the tag, the length of the message,
    /// the message.
    fn entry(tag: u8, message: &[u8]) -> Vec<u8> {
        let mut entry = vec![tag];
        entry.extend_from_slice(&(message.len() as u64).to_be_bytes());
        entry.extend_from_slice(message);
        entry
    }

    /// An entry that holds a prevote of `height` (the signature has the length of one and
    /// is checked by no reader of the log).
    fn vote_of(height: u64) -> Vec<u8> {
        let vote = HkVote::new_prevote(HkHeight::new(height), Round::new(0), NilOrVal::Nil, seat());
        let msg = SignedConsensusMsg::<HkContext>::Vote(SignedVote {
            message: vote,
            signature: HkSig(vec![0xAB; CONSENSUS_SIG_LEN]),
        });
        let message =
            <HkCodec as Codec<SignedConsensusMsg<HkContext>>>::encode(&HkCodec, &msg).expect("a vote encodes");
        entry(0x01, &message)
    }

    /// An entry that holds a proposed value of `height`.
    fn value_of(height: u64) -> Vec<u8> {
        let value = ProposedValue::<HkContext> {
            height: HkHeight::new(height),
            round: Round::new(0),
            valid_round: Round::Nil,
            proposer: seat(),
            value: HkValue::new(Bytes::from_static(b"txs")),
            validity: Validity::Valid,
        };
        let message =
            <HkCodec as Codec<ProposedValue<HkContext>>>::encode(&HkCodec, &value).expect("a value encodes");
        entry(0x04, &message)
    }

    /// What a scripted file was asked to do and what it is told to refuse.
    #[derive(Default)]
    struct Script {
        /// The steps asked of the file since the script was last set, in order: "truncate",
        /// "sync", "seek", "write". A read is no step.
        steps: Vec<&'static str>,
        /// The step that fails, by its place in `steps` (counted from 0).
        fails_at: Option<usize>,
        /// Every step of this name fails.
        refuses: Option<&'static str>,
    }

    type SharedScript = Arc<Mutex<Script>>;

    /// The file of a log that writes down every step asked of it and fails the steps its
    /// script names. A step that fails changes nothing in the file; every other step is done
    /// on the file itself, so what the next open finds is what the steps before the failed
    /// one left.
    struct Scripted {
        file: std::fs::File,
        script: SharedScript,
    }

    impl Scripted {
        fn step(&self, name: &'static str) -> io::Result<()> {
            let mut script = self.script.lock().unwrap();
            let at = script.steps.len();
            script.steps.push(name);
            if script.fails_at == Some(at) || script.refuses == Some(name) {
                return Err(io::Error::other(format!("the file refuses the step ({name})")));
            }
            Ok(())
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.file.read(buf)
        }
    }

    impl Seek for Scripted {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.step("seek")?;
            self.file.seek(pos)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.step("write")?;
            self.file.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    impl Storage for Scripted {
        type OpenOptions = SharedScript;

        fn open_with(path: impl AsRef<Path>, script: SharedScript) -> io::Result<Self> {
            let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
            Ok(Self { file, script })
        }

        fn size_bytes(&self) -> io::Result<u64> {
            self.file.metadata().map(|m| m.len())
        }

        fn truncate_to(&mut self, size: u64) -> io::Result<()> {
            self.step("truncate")?;
            self.file.set_len(size)
        }

        fn sync_all(&mut self) -> io::Result<()> {
            self.step("sync")?;
            self.file.sync_all()
        }
    }

    /// Opens the log at `path` on a scripted file that refuses nothing yet.
    fn open_scripted(path: &Path) -> (Log<Scripted>, SharedScript) {
        let script = SharedScript::default();
        let log = Log::<Scripted>::open_with(path, script.clone()).expect("the log opens");
        (log, script)
    }

    /// Forgets the steps taken so far and sets what fails from here on.
    fn set(script: &SharedScript, fails_at: Option<usize>, refuses: Option<&'static str>) {
        *script.lock().unwrap() = Script { steps: Vec::new(), fails_at, refuses };
    }

    fn steps(script: &SharedScript) -> Vec<&'static str> {
        script.lock().unwrap().steps.clone()
    }

    /// A restart for a new height cuts the entries and syncs the cut before it writes the
    /// height and syncs it; after it the file is a header that names the new height, and
    /// nothing more.
    /// Caught mutant: write the height before the cut, or leave out the sync between the
    /// two, and the assertion on the steps fails.
    #[test]
    fn after_a_restart_for_a_new_height_the_file_names_that_height_and_holds_no_entry() {
        let path = scratch("restart");
        write_log(&path, 6, &[PROPOSE_TIMEOUT; 3]);
        assert_eq!(next_open(&path), (6, 3));

        let (mut log, script) = open_scripted(&path);
        set(&script, None, None);
        log.restart(7).expect("the restart is done");
        assert_eq!(steps(&script), RESTART_STEPS);
        assert_eq!((log.sequence(), log.len()), (7, 0));
        drop(log);

        assert_eq!(std::fs::read(&path).unwrap(), header(7));
        assert_eq!(next_open(&path), (7, 0));
        assert_eq!(check(&path), LogCheck::Holds { sequence: 7, entries: 0, readable: 0, stopped: None, cut_bytes: 0 });
        assert_eq!(mixed(&path), None);
        remove(&path);
    }

    /// A restart that ends at a step that fails leaves a file whose next open finds the
    /// old height with its entries, the old height with no entry, or the new height with
    /// no entry, and never the new height with the old entries. The log in memory says
    /// what the file holds, no step is taken after the one that failed, and a later
    /// restart does all the steps again and is done.
    /// Caught mutant: take the new height in memory before it is written and the
    /// assertion on the log in memory fails; write the height before the cut and the stop
    /// at the cut leaves the new height over the old entries.
    #[test]
    fn a_restart_that_stops_at_any_step_never_leaves_a_height_over_the_entries_of_another() {
        let path = scratch("stops");
        // The step that fails, by its place in `RESTART_STEPS`, and what the file holds then.
        let stops: [(usize, &str, (u64, usize)); 5] = [
            (0, "the cut of the entries fails", (6, 3)),
            (1, "the sync of the cut fails", (6, 0)),
            (2, "the height's place in the header cannot be sought", (6, 0)),
            (3, "the write of the height fails", (6, 0)),
            (4, "the sync of the height fails", (7, 0)),
        ];
        for (fails_at, what, holds) in stops {
            write_log(&path, 6, &[PROPOSE_TIMEOUT; 3]);
            let of_six = std::fs::read(&path).unwrap();

            let (mut log, script) = open_scripted(&path);
            set(&script, Some(fails_at), None);
            log.restart(7).expect_err(what);
            assert_eq!(steps(&script), RESTART_STEPS[..=fails_at], "{what}: no step follows the one that failed");
            assert_eq!((log.sequence(), log.len()), holds, "{what}: the log in memory says what the file holds");

            // What a process that ended here would find at its next open.
            let found = next_open(&path);
            assert_eq!(found, holds, "{what}");
            assert!(found == (6, 3) || found == (6, 0) || found == (7, 0), "{what}: {found:?}");
            if fails_at == 0 {
                assert_eq!(std::fs::read(&path).unwrap(), of_six, "{what}: the file is as it was");
            }

            // A later restart does every step again and is done.
            set(&script, None, None);
            log.restart(7).expect("the restart is done");
            assert_eq!(steps(&script), RESTART_STEPS, "{what}");
            assert_eq!((log.sequence(), log.len()), (7, 0), "{what}");
            drop(log);
            assert_eq!(std::fs::read(&path).unwrap(), header(7), "{what}");
        }
        remove(&path);
    }

    /// While a restart of the log is owed nothing is appended: an append and a flush try
    /// the restart first, and when it cannot be done they change nothing in the file and
    /// answer with the error of a log that owes a restart. The next call after the file
    /// takes the steps again does the restart first and then its own work. A restart that
    /// stays owed is one fault episode of its own, whatever is asked of the log meanwhile,
    /// and its answers open no episode of the call they answer. A restart is owed until
    /// one is done, also when only the sync of the height failed.
    /// Caught mutant: append although the restart is owed and the assertions on the file
    /// fail; take a log that names the new height for one that owes nothing and the last
    /// part fails; count every failed try and the assertions on the episodes fail.
    #[test]
    fn while_a_restart_is_owed_nothing_is_appended_and_the_next_call_does_the_restart_first() {
        let path = scratch("owed");
        write_log(&path, 6, &[PROPOSE_TIMEOUT; 2]);
        let of_six = std::fs::read(&path).unwrap();

        let episodes = FaultEpisodes::new();
        let (log, script) = open_scripted(&path);
        let mut log = HeightLog::new(log, &episodes);
        assert!(log.is_at(6) && !log.is_at(7));
        assert_eq!(log.owed(), None);

        // The entries cannot be cut: the restart for height 7 is owed.
        set(&script, None, Some("truncate"));
        let e = log.restart(7).expect_err("the cut is refused");
        assert_eq!(engine_wal::restart_owed(&e).map(|owed| owed.height), Some(7), "{e}");
        assert_eq!(log.owed(), Some(7));
        assert!(!log.is_at(6) && !log.is_at(7), "nothing of a log that owes a restart is replayed");
        assert_eq!(episodes.count(), 1);

        // An append tries the restart first, writes nothing, and answers with its error.
        set(&script, None, Some("truncate"));
        let e = log.append(PRECOMMIT_TIMEOUT).expect_err("nothing is appended while the restart is owed");
        assert_eq!(engine_wal::restart_owed(&e).map(|owed| owed.height), Some(7), "{e}");
        assert!(engine_wal::says_restart_owed(&e.to_string()), "{e}");
        assert_eq!(steps(&script), ["truncate"], "the restart is tried first, and no write follows it");
        assert_eq!(std::fs::read(&path).unwrap(), of_six, "the file is as it was");

        // So does a flush.
        set(&script, None, Some("truncate"));
        let flushed = log.flush().expect_err("nothing is flushed while the restart is owed");
        assert!(engine_wal::restart_owed(&flushed).is_some(), "{flushed}");
        assert_eq!(steps(&script), ["truncate"]);
        assert_eq!(std::fs::read(&path).unwrap(), of_six);
        assert_eq!((log.owed(), log.sequence(), log.log().len()), (Some(7), 6, 2));

        // One episode for the restart, and none for the calls it answered.
        assert_eq!(episodes.count(), 1, "the tries that follow the first failed restart are not counted");
        let appends = FaultEpisodes::new();
        let answer: Result<Result<(), io::Error>, &'static str> = Ok(Err(e));
        assert!(matches!(engine_wal::log_call(answer, &appends), LogCall::Fault { first: false, .. }));
        assert_eq!(appends.count(), 0, "the answer of a log that owes a restart opens no episode of the call");
        let answer: Result<Result<(), io::Error>, &'static str> = Ok(Err(io::Error::other("no space left on device")));
        assert!(matches!(engine_wal::log_call(answer, &appends), LogCall::Fault { first: true, .. }));
        assert_eq!(appends.count(), 1, "every other error of the log opens one");

        // The file takes the steps again: the next append does the restart, then is written.
        set(&script, None, None);
        log.append(PRECOMMIT_TIMEOUT).expect("the restart is done and the entry is written");
        let taken = steps(&script);
        assert_eq!(taken[..RESTART_STEPS.len()], RESTART_STEPS, "the restart comes first: {taken:?}");
        let after = &taken[RESTART_STEPS.len()..];
        assert!(after.contains(&"write") && !after.contains(&"truncate"), "then the entry is written: {taken:?}");
        assert_eq!((log.owed(), log.sequence(), log.log().len()), (None, 7, 1));
        assert!(log.is_at(7));
        log.flush().expect("the log is flushed");
        assert_eq!(episodes.count(), 1);
        drop(log);

        assert_eq!(next_open(&path), (7, 1));
        let replayed = replay(&path);
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].as_timeout(), Some(&Timeout::new(Round::new(0), TimeoutKind::Precommit)));

        // The height is written and its sync fails: the log names the new height, and the
        // restart is owed all the same. It is a second episode.
        let (log, script) = open_scripted(&path);
        let mut log = HeightLog::new(log, &episodes);
        set(&script, Some(4), None);
        let e = log.restart(8).expect_err("the sync of the height is refused");
        assert_eq!(engine_wal::restart_owed(&e).map(|owed| owed.height), Some(8), "{e}");
        assert_eq!((log.owed(), log.sequence(), log.log().len()), (Some(8), 8, 0));
        assert!(!log.is_at(8), "a log that owes a restart takes no entry and replays none");
        assert_eq!(episodes.count(), 2);

        set(&script, None, Some("sync"));
        log.append(PROPOSE_TIMEOUT).expect_err("nothing is appended while the restart is owed");
        assert_eq!(steps(&script), ["truncate", "sync"], "the restart is tried from its first step");
        assert_eq!(std::fs::read(&path).unwrap(), header(8), "the file holds no entry");
        assert_eq!(episodes.count(), 2);

        // A flush that finds the file working does the restart first.
        set(&script, None, None);
        log.flush().expect("the restart is done and the log is flushed");
        let taken = steps(&script);
        assert_eq!(taken[..RESTART_STEPS.len()], RESTART_STEPS, "{taken:?}");
        assert_eq!(log.owed(), None);
        assert!(log.is_at(8));
        log.append(PREVOTE_TIMEOUT).expect("the log takes entries again");
        log.flush().expect("the log is flushed");
        drop(log);
        assert_eq!(next_open(&path), (8, 1));
        assert_eq!(episodes.count(), 2);
        remove(&path);
    }

    /// A file that names height 7 and holds entries of height 6 before those of height 7
    /// is read back as the entries of height 7 only: the vote and the value of height 6
    /// and the timeouts that stand among them are not replayed. The read counts one fault
    /// of the log, the check before the engine counts the same entries as the replay
    /// uses, and the finding of its own answers that the log is mixed. None of the checks
    /// changes the file.
    /// Caught mutant: replay every entry that reads and the assertions on the replay
    /// fail; keep the timeouts that follow the last entry of height 6 and they fail too.
    #[test]
    fn entries_of_another_height_than_the_log_names_are_not_replayed_and_the_log_is_found_mixed() {
        let path = scratch("mixed");
        let (vote6, value6, vote7, value7) = (vote_of(6), value_of(6), vote_of(7), value_of(7));

        // A log of height 6, made by hand to name height 7 in its header, which then takes
        // entries of height 7.
        write_log(&path, 6, &[&vote6[..], PROPOSE_TIMEOUT, &value6[..], PREVOTE_TIMEOUT]);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4..HEADER].copy_from_slice(&7u64.to_be_bytes());
        std::fs::write(&path, &bytes).unwrap();
        {
            let mut log = EngineLog::open(&path).expect("the file opens as a log");
            assert_eq!((log.sequence(), log.len()), (7, 4));
            for entry in [&vote7[..], PRECOMMIT_TIMEOUT, &value7[..]] {
                log.append(entry).expect("an entry is written");
            }
            log.flush().expect("the log is flushed");
        }
        let as_it_stands = std::fs::read(&path).unwrap();

        // The check before the engine counts what the replay uses.
        let LogCheck::Holds { sequence, entries, readable, stopped, cut_bytes } = check(&path) else {
            panic!("the log has a header that reads");
        };
        assert_eq!((sequence, entries, readable, cut_bytes), (7, 7, 3, 0));
        let why = stopped.expect("the check says why fewer entries are replayed than the file holds");
        assert!(why.contains("4 entries are not replayed") && why.contains("another height"), "{why}");
        assert_eq!(mixed(&path), Some(MixedLog { sequence: 7, not_replayed: 4, replayed: 3 }));
        assert_eq!(std::fs::read(&path).unwrap(), as_it_stands, "the checks change nothing in the file");

        // The read at the start of height 7.
        let faults_before = engine_wal::log_faults();
        let replayed = replay(&path);
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed[0].as_consensus_msg().map(|msg| msg.height()), Some(HkHeight::new(7)));
        assert_eq!(replayed[1].as_timeout(), Some(&Timeout::new(Round::new(0), TimeoutKind::Precommit)));
        assert_eq!(replayed[2].as_proposed_value().map(|value| value.height), Some(HkHeight::new(7)));
        assert!(replayed.iter().all(|entry| engine_wal::entry_height(entry) != Some(6)));
        assert!(
            engine_wal::log_faults() >= faults_before + 1,
            "entries that are not replayed count as one fault of the log"
        );
        assert_eq!(std::fs::read(&path).unwrap(), as_it_stands, "the read changes nothing in the file");
        remove(&path);
    }

    /// The rule for the entries of a log's own height, on the heights the entries name
    /// (`None` for a timeout): everything up to the last entry of another height is
    /// dropped, with the entries behind it that name no height, up to the first entry of
    /// the log's height; a log of one height is kept whole, timeouts included.
    /// Caught mutant: keep the entries before the last entry of another height and the
    /// third case fails; drop only the entries that name another height and the first
    /// case fails.
    #[test]
    fn of_a_log_the_entries_from_its_own_height_after_the_last_of_another_height_are_kept() {
        let rule = |sequence: u64, heights: &[Option<u64>]| {
            let kept = engine_wal::entries_of_height(sequence, heights.to_vec(), |height: &Option<u64>| *height);
            (kept.entries, kept.dropped)
        };
        assert_eq!(rule(8, &[Some(7), None, None, Some(8), None]), (vec![Some(8), None], 3));
        assert_eq!(rule(8, &[None, Some(8), None, Some(8)]), (vec![None, Some(8), None, Some(8)], 0));
        assert_eq!(rule(8, &[Some(8), None, Some(7), None, Some(8)]), (vec![Some(8)], 4));
        assert_eq!(rule(8, &[Some(7), None]), (vec![], 2));
        assert_eq!(rule(8, &[Some(9), Some(8)]), (vec![Some(8)], 1));
        assert_eq!(rule(8, &[None, None]), (vec![None, None], 0));
        assert_eq!(rule(8, &[]), (vec![], 0));
    }

    /// A log whose entries all belong to the height it names is replayed whole, in order,
    /// and is not found mixed: its votes, its values and its timeouts, also a timeout that
    /// stands before the first vote. A log of timeouts only, an empty log and a path
    /// without a file are not mixed either.
    /// Caught mutant: drop the entries that name no height, or answer "mixed" for every
    /// log that names a height, and the assertions on the first log fail.
    #[test]
    fn a_log_of_one_height_is_replayed_whole_and_is_not_found_mixed() {
        let path = scratch("oneheight");
        assert_eq!(mixed(&path), None, "no file");

        let (vote7, value7) = (vote_of(7), value_of(7));
        write_log(&path, 7, &[PROPOSE_TIMEOUT, &vote7[..], PREVOTE_TIMEOUT, &value7[..], PRECOMMIT_TIMEOUT]);
        assert_eq!(check(&path), LogCheck::Holds { sequence: 7, entries: 5, readable: 5, stopped: None, cut_bytes: 0 });
        assert_eq!(mixed(&path), None);
        let replayed = replay(&path);
        assert_eq!(replayed.len(), 5);
        assert_eq!(replayed[0].as_timeout(), Some(&Timeout::new(Round::new(0), TimeoutKind::Propose)));
        assert_eq!(replayed[1].as_consensus_msg().map(|msg| msg.height()), Some(HkHeight::new(7)));
        assert_eq!(replayed[2].as_timeout(), Some(&Timeout::new(Round::new(0), TimeoutKind::Prevote)));
        assert_eq!(replayed[3].as_proposed_value().map(|value| value.height), Some(HkHeight::new(7)));
        assert_eq!(replayed[4].as_timeout(), Some(&Timeout::new(Round::new(0), TimeoutKind::Precommit)));

        write_log(&path, 7, &[PROPOSE_TIMEOUT; 3]);
        assert_eq!(check(&path), LogCheck::Holds { sequence: 7, entries: 3, readable: 3, stopped: None, cut_bytes: 0 });
        assert_eq!(mixed(&path), None, "timeouts only");
        assert_eq!(replay(&path).len(), 3);

        write_log(&path, 7, &[]);
        assert_eq!(mixed(&path), None, "no entry");
        assert!(replay(&path).is_empty());

        std::fs::write(&path, b"").unwrap();
        assert_eq!(mixed(&path), None, "a file of no bytes");
        remove(&path);
    }
}

/// The replies to inbound sync requests and the bound on sync streams. A reply for a
/// request that is not held is counted and is no error of the engine's network actor; the
/// requests held for their reply are let go only above their bound and only when older
/// than their age; a limited log line is written once per interval; and two nodes that ask
/// each other for ranges stay inside the stream bound of their connection. No engine and
/// no connection runs here: the rules are the functions that the engine's network actor
/// and the sync behaviour use.
#[cfg(test)]
mod sync_reply_and_stream_bound_tests {
    use std::time::{Duration, Instant};

    use malachitebft_app_channel::app::engine::network as engine_network;
    use malachitebft_app_channel::app::engine::network::{HkInboundRequests, HkLogLimit};
    use malachitebft_sync::{Behaviour as SyncBehaviour, Config as SyncConfig, InboundRequestId};

    fn id(n: usize) -> InboundRequestId {
        InboundRequestId::new(n)
    }

    /// The step of the handler that finds where a reply goes answers `Ok` for a request
    /// that was never held and for a second reply to one request: nothing is sent, the
    /// reply is counted, and the requests that are held stay as they were. A held request
    /// is taken once, for its own target.
    /// Caught mutant: answer an error for a request that is not held, or leave the count
    /// as it was, and the assertions on the step fail.
    #[test]
    fn a_reply_for_a_request_that_is_not_held_is_counted_and_is_no_error_of_the_actor() {
        let now = Instant::now();
        let mut held = HkInboundRequests::<u32>::new();
        assert_eq!(held.hold(id(1), 11, now), 0);
        assert_eq!(held.hold(id(2), 22, now), 0);
        let before = engine_network::hk_gone_replies();

        // A request that was never held.
        let step = engine_network::hk_take_for_reply(&mut held, &id(3));
        assert!(matches!(step, Ok(None)), "the handler goes on: {step:?}");
        assert_eq!((held.gone_replies(), held.len()), (1, 2), "counted, and the held requests are as they were");

        // A held request is taken once, for its own target.
        let step = engine_network::hk_take_for_reply(&mut held, &id(2));
        assert!(matches!(step, Ok(Some(22))), "{step:?}");
        assert_eq!((held.gone_replies(), held.len()), (1, 1));

        // A second reply for the same request.
        let step = engine_network::hk_take_for_reply(&mut held, &id(2));
        assert!(matches!(step, Ok(None)), "the handler goes on: {step:?}");
        assert_eq!((held.gone_replies(), held.len()), (2, 1));

        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(1)), Ok(Some(11))));
        assert!(held.is_empty());
        assert!(engine_network::hk_gone_replies() >= before + 2, "the process counts them too");
    }

    /// At the bound nothing is let go, however old the held requests are. One request
    /// above the bound, those older than the age are let go and the others stay; a
    /// request of exactly the age stays. A reply that comes for a request that was let go
    /// is counted and is no error, and the requests that stayed are answered.
    /// Caught mutant: let go at the bound, let go a request of exactly the age, or let go
    /// the younger requests too, and the counts fail.
    #[test]
    fn held_requests_are_let_go_only_above_their_bound_and_only_when_older_than_their_age() {
        let kept = engine_network::HK_INBOUND_REQUESTS_KEPT;
        let age = engine_network::HK_INBOUND_REQUEST_AGE;
        let start = Instant::now();
        let tick = Duration::from_millis(1);

        // At the bound: all but the last are older than the age, and all are held.
        let mut held = HkInboundRequests::<usize>::new();
        for n in 0..kept - 1 {
            assert_eq!(held.hold(id(n), n, start), 0);
        }
        assert_eq!(held.hold(id(kept - 1), kept - 1, start + age + tick), 0);
        assert_eq!((held.len(), held.let_go()), (kept, 0));

        // One above the bound: the older ones go, the two that just came stay.
        let before = engine_network::hk_inbound_requests_let_go();
        assert_eq!(held.hold(id(kept), kept, start + age + tick), kept - 1);
        assert_eq!((held.len(), held.let_go()), (2, (kept - 1) as u64));
        assert!(engine_network::hk_inbound_requests_let_go() >= before + (kept - 1) as u64);

        // A reply for a request that was let go, then the replies for the two that stayed.
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(0)), Ok(None)));
        assert_eq!(held.gone_replies(), 1);
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(kept - 1)), Ok(Some(n)) if n == kept - 1));
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(kept)), Ok(Some(n)) if n == kept));
        assert!(held.is_empty());

        // Above the bound a request of exactly the age stays; one tick later it goes.
        let mut held = HkInboundRequests::<usize>::new();
        for n in 0..kept {
            assert_eq!(held.hold(id(n), n, start), 0);
        }
        assert_eq!(held.hold(id(kept), kept, start + age), 0, "exactly the age is not older than the age");
        assert_eq!(held.len(), kept + 1);
        assert_eq!(held.hold(id(kept + 1), kept + 1, start + age + tick), kept);
        assert_eq!((held.len(), held.let_go()), (2, kept as u64));

        // Requests of two ages above the bound: only the older ones go.
        let (older, younger) = (kept / 2 + 100, kept / 2);
        let mut held = HkInboundRequests::<usize>::new();
        for n in 0..older {
            assert_eq!(held.hold(id(n), n, start), 0);
        }
        for n in older..older + younger {
            assert_eq!(held.hold(id(n), n, start + age / 2), 0, "no request is older than the age yet");
        }
        assert_eq!(held.hold(id(older + younger), older + younger, start + age + tick), older);
        assert_eq!(held.len(), younger + 1);
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(older - 1)), Ok(None)));
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(older)), Ok(Some(n)) if n == older));
    }

    /// A request that is held again under its id is held once and answers for the later
    /// target, and it keeps the time of the later call: requests that come after it do
    /// not let it go before its own age.
    /// Caught mutant: keep the earlier time of a request that is held again and the
    /// request is let go with the first call above the bound.
    #[test]
    fn a_request_held_again_under_its_id_is_held_once_with_the_later_target_and_time() {
        let kept = engine_network::HK_INBOUND_REQUESTS_KEPT;
        let start = Instant::now();
        let later = start + engine_network::HK_INBOUND_REQUEST_AGE + Duration::from_millis(1);

        let mut held = HkInboundRequests::<&str>::new();
        assert_eq!(held.hold(id(0), "first", start), 0);
        assert_eq!(held.hold(id(0), "second", later), 0);
        assert_eq!(held.len(), 1);

        for n in 1..=kept {
            assert_eq!(held.hold(id(n), "other", later), 0, "no held request is older than the age");
        }
        assert_eq!((held.len(), held.let_go()), (kept + 1, 0));
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(0)), Ok(Some("second"))));
        assert!(matches!(engine_network::hk_take_for_reply(&mut held, &id(0)), Ok(None)));
        assert_eq!(held.len(), kept);
    }

    /// A limited line is written at its first cause and then once per interval, however
    /// often its cause occurs; the line that is written says how often it was held back.
    /// Each line has a state of its own.
    /// Caught mutant: write every line, or write again one tick before the interval ends,
    /// and the assertions fail; lose the number held back and the fourth one fails.
    #[test]
    fn a_limited_line_is_written_once_per_interval_and_says_how_often_it_was_held_back() {
        let every = engine_network::HK_LOG_LINE_EVERY;
        let start = Instant::now();
        let tick = Duration::from_millis(1);
        let line = HkLogLimit::new();

        assert_eq!(line.admit_at(start), Some(0), "the first line is written");
        for n in 1..=5u32 {
            assert_eq!(line.admit_at(start + tick * n), None);
        }
        assert_eq!(line.admit_at(start + every - tick), None, "one tick before the interval ends");
        assert_eq!(line.admit_at(start + every), Some(6), "written again, with the number held back");
        assert_eq!(line.admit_at(start + every + tick), None, "the interval starts again");
        assert_eq!(line.admit_at(start + every + every), Some(1));

        let other = HkLogLimit::new();
        assert_eq!(other.admit_at(start + tick), Some(0), "another line is not held back by this one");
    }

    /// Two nodes that each hold their parallel sync requests in flight with the other
    /// stay inside the stream bound of their connection up to half of the bound each, and
    /// the default number of parallel requests is inside it.
    /// Caught mutant: count one direction only and the case one above the edge fails.
    #[test]
    fn the_parallel_requests_of_two_nodes_fit_the_stream_bound_up_to_half_of_it_each() {
        let bound = SyncBehaviour::HK_MAX_CONCURRENT_STREAMS as u64;
        assert!(SyncBehaviour::hk_parallel_requests_fit(SyncConfig::default().parallel_requests), "the default");
        assert!(SyncBehaviour::hk_parallel_requests_fit(0));
        assert!(SyncBehaviour::hk_parallel_requests_fit(bound / 2), "at the edge both directions fill the bound");
        assert!(!SyncBehaviour::hk_parallel_requests_fit(bound / 2 + 1), "one more each way is above the bound");
        assert!(!SyncBehaviour::hk_parallel_requests_fit(bound));
        assert!(!SyncBehaviour::hk_parallel_requests_fit(u64::MAX));
    }

    /// The numbers of this module, each as it is settled: sync streams per connection,
    /// inbound sync requests held before the old ones are let go, the age above which they
    /// are let go, and the interval of a limited log line.
    #[test]
    fn the_stream_bound_the_held_requests_bound_its_age_and_the_line_interval_are_the_settled_numbers() {
        assert_eq!(SyncBehaviour::HK_MAX_CONCURRENT_STREAMS, 16);
        assert_eq!(engine_network::HK_INBOUND_REQUESTS_KEPT, 1024);
        assert_eq!(engine_network::HK_INBOUND_REQUEST_AGE, Duration::from_secs(60));
        assert_eq!(engine_network::HK_LOG_LINE_EVERY, Duration::from_secs(10));
    }
}

/// Whose status sets the sync target, and which peers are asked for values. Until a peer's
/// class is given, every peer's status sets the target. From then on the highest tip of the
/// dialled peers is the target; the other peers are asked only when no dialled tip is above
/// this node's tip and the tip stood still for one status interval (up to two heights above
/// the dialled tips), or when no dialled peer can serve the next height for one status
/// interval; a peer that is not dialled is set aside after failed requests and is still
/// asked when nobody else covers a range. No engine and no connection runs here: the rules
/// are the functions of the vendored sync crate, and the sync state machine is driven
/// through the crate's own `process!` door with a handler that records the requests it
/// sends.
///
/// Run: `cargo test --offline -p hk-node sync_status_rule -- --nocapture`
#[cfg(test)]
mod sync_status_rule_tests {
    use std::time::{Duration, Instant};

    use hk_consensus::{HkContext, HkHeight};
    use malachitebft_sync::handle::{
        self as rules, HkAsk, HkClassFeed, HkLogLimit, HkOthersWhy, HkOutcome, HkPeerClass, HkPeerView, HkSyncPlan,
    };
    use malachitebft_sync::{
        Config as SyncConfig, Effect, HeightStartType, Input, Metrics, OutboundRequestId, PeerId, Resume, State, Status,
    };

    /// The status interval of the rule cases, one step of time, and an interval no test
    /// run reaches.
    const INTERVAL: Duration = Duration::from_secs(10);
    const TICK: Duration = Duration::from_millis(1);
    const HOUR: Duration = Duration::from_secs(3600);

    fn h(height: u64) -> HkHeight {
        HkHeight::new(height)
    }

    /// A peer id from a tag byte: a sha2-256 multihash (code 0x12, 32 bytes).
    fn peer(tag: u8) -> PeerId {
        let mut mh = vec![0x12u8, 0x20];
        mh.extend(std::iter::repeat(tag).take(32));
        PeerId::from_bytes(&mh).expect("a sha2-256 multihash is a valid peer id")
    }

    fn view(class: HkPeerClass, tip: u64, history_min: u64) -> HkPeerView {
        HkPeerView { class, tip, history_min, set_aside: false }
    }

    fn dialled(tip: u64) -> HkPeerView {
        view(HkPeerClass::Dialled, tip, 1)
    }

    fn listed(tip: u64) -> HkPeerView {
        view(HkPeerClass::Listed, tip, 1)
    }

    fn public(tip: u64) -> HkPeerView {
        view(HkPeerClass::Public, tip, 1)
    }

    /// The rule with the classes known and the status interval of these cases.
    fn plan(our_tip: u64, peers: &[HkPeerView], now: Instant, tip_moved_at: Instant, gap_since: Option<Instant>) -> HkSyncPlan {
        rules::hk_sync_plan(true, our_tip, peers, now, tip_moved_at, gap_since, INTERVAL)
    }

    fn from_dialled(up_to: u64) -> HkSyncPlan {
        HkSyncPlan { up_to: Some(up_to), ask: HkAsk::Dialled }
    }

    fn from_others(up_to: u64, why: HkOthersWhy) -> HkSyncPlan {
        HkSyncPlan { up_to: Some(up_to), ask: HkAsk::DialledThenOthers(why) }
    }

    fn sync_state(batch_size: usize, interval: Duration) -> State<HkContext> {
        let mut state = State::new(Box::new(rand::rngs::OsRng), SyncConfig::default().with_batch_size(batch_size));
        state.hk_set_status_interval(interval);
        state
    }

    fn status(peer_id: PeerId, tip: u64, history_min: u64) -> Status<HkContext> {
        Status { peer_id, tip_height: h(tip), history_min_height: h(history_min) }
    }

    /// The value requests the machine sent: the peer, the first and the last height.
    type Asked = Vec<(PeerId, u64, u64)>;

    /// The requests a case expects, each as the tag of its peer, the first and the last
    /// height.
    fn requests(expected: &[(u8, u64, u64)]) -> Asked {
        expected.iter().map(|(tag, first, last)| (peer(*tag), *first, *last)).collect()
    }

    /// The effect handler of the tests: it records a sent request and resumes the machine. A
    /// sent request gets the id `out-<first height>`.
    fn record(asked: &mut Asked, effect: Effect<HkContext>) -> Result<Resume<HkContext>, String> {
        Ok(match effect {
            Effect::SendValueRequest(to, request, _) => {
                let first = request.range.start().as_u64();
                asked.push((to, first, request.range.end().as_u64()));
                Resume::ValueRequestId(Some(OutboundRequestId::new(format!("out-{first}"))))
            }
            _ => Resume::default(),
        })
    }

    /// One input through the sync state machine, as the engine's sync actor runs it.
    fn drive(
        state: &mut State<HkContext>,
        metrics: &Metrics,
        input: Input<HkContext>,
        asked: &mut Asked,
    ) -> Result<(), malachitebft_sync::Error<HkContext>> {
        malachitebft_sync::process!(
            input: input,
            state: state,
            metrics: metrics,
            with: effect => record(asked, effect)
        )
    }

    /// Consensus starts the height after `tip`.
    fn start_at_tip(state: &mut State<HkContext>, metrics: &Metrics, tip: u64, asked: &mut Asked) {
        drive(state, metrics, Input::StartedHeight(h(tip + 1), HeightStartType::Start), asked)
            .expect("the start of a height is taken");
    }

    fn take_status(state: &mut State<HkContext>, metrics: &Metrics, status: Status<HkContext>, asked: &mut Asked) {
        drive(state, metrics, Input::Status(status), asked).expect("the status is taken");
    }

    /// Until a peer's class is given, the answer is the one of a node without classes: the
    /// highest tip of any peer is the target, anyone is asked, at once, and no peer's
    /// standing is kept.
    /// Caught mutant: apply the rules of the classes before a class was given and the
    /// request of the machine is not sent.
    #[test]
    fn until_a_peer_class_is_given_every_peers_tip_is_followed_at_once() {
        let t0 = Instant::now();
        for tip in [101u64, 1_000_000, u64::MAX] {
            assert_eq!(
                rules::hk_sync_plan(false, 100, &[public(tip), dialled(100)], t0, t0, None, INTERVAL),
                HkSyncPlan { up_to: Some(tip), ask: HkAsk::Anyone },
                "a tip of {tip}"
            );
        }
        assert_eq!(
            rules::hk_sync_plan(false, 100, &[public(100), public(7)], t0, t0, None, INTERVAL),
            HkSyncPlan { up_to: None, ask: HkAsk::Anyone },
            "no peer is above"
        );

        // The machine: a status above the tip is answered with a request to that peer.
        let mut state = sync_state(100, HOUR);
        let metrics = Metrics::new();
        let mut asked = Asked::new();
        assert!(!state.hk_classes_known());
        assert!(!state.hk_take_followed_classes(), "a state reads the feed of the process only when it was told to");
        start_at_tip(&mut state, &metrics, 50, &mut asked);
        take_status(&mut state, &metrics, status(peer(1), 150, 1), &mut asked);
        assert_eq!(asked, requests(&[(1, 51, 150)]));

        // A feed that was given no class leaves the state as it is.
        let feed = HkClassFeed::new();
        feed.set_persistent_configured(3);
        assert!(!state.hk_take_classes(&feed));
        assert!(!state.hk_classes_known());

        // No standing is kept.
        for _ in 0..5 {
            assert!(!state.hk_note_result(peer(1), HkOutcome::Failed, t0));
        }
        assert!(!state.hk_note_result(peer(1), HkOutcome::Invalid, t0));
        assert!(!state.hk_is_set_aside(&peer(1), t0));
    }

    /// A dialled tip above ours is the target, whatever the other peers claim, and only
    /// dialled peers are asked.
    /// Caught mutant: take the highest tip of all peers and the target is the far claim.
    #[test]
    fn a_dialled_tip_above_ours_is_the_target_and_a_public_tip_is_not() {
        let t0 = Instant::now();
        let mut peers = vec![dialled(100)];
        peers.extend((0..10).map(|_| public(1_000_000)));
        peers.push(listed(u64::MAX));
        for now in [t0, t0 + INTERVAL, t0 + HOUR] {
            assert_eq!(plan(50, &peers, now, t0, None), from_dialled(100));
            assert_eq!(plan(50, &peers, now, t0, Some(t0)), from_dialled(100));
        }
        // Of two dialled tips the higher one.
        assert_eq!(plan(50, &[dialled(100), dialled(103), public(500)], t0, t0, None), from_dialled(103));

        // The machine: the public status starts nothing, the dialled one starts requests to
        // the dialled peer, up to its tip.
        let mut state = sync_state(100, HOUR);
        let metrics = Metrics::new();
        let mut asked = Asked::new();
        assert!(state.hk_set_peer_class(peer(1), HkPeerClass::Dialled));
        assert!(state.hk_classes_known());
        start_at_tip(&mut state, &metrics, 50, &mut asked);
        take_status(&mut state, &metrics, status(peer(2), 1_000_000, 1), &mut asked);
        assert!(asked.is_empty(), "a public status sets no target: {asked:?}");
        take_status(&mut state, &metrics, status(peer(1), 100, 1), &mut asked);
        assert_eq!(asked, requests(&[(1, 51, 100)]));
        take_status(&mut state, &metrics, status(peer(2), 2_000_000, 1), &mut asked);
        assert_eq!(asked, requests(&[(1, 51, 100)]), "nothing is asked above the dialled tip");
        assert_eq!(state.hk_fallback_lines(), 0);
    }

    /// With no dialled tip above ours, the other peers are not asked while our tip moved
    /// inside one status interval. After one interval without movement they are asked, up to
    /// the highest dialled tip plus two and not beyond.
    /// Caught mutants: ask before the interval ended; drop the cap; count the cap from our
    /// tip.
    #[test]
    fn with_no_dialled_tip_above_ours_the_others_are_asked_after_a_still_interval_up_to_two_heights_above() {
        let t0 = Instant::now();
        let why = HkOthersWhy::AboveDialledTips;
        let level = [dialled(100), dialled(100), dialled(97), public(101)];

        // Our tip moved at t0.
        assert_eq!(plan(100, &level, t0, t0, None), HkSyncPlan::nothing());
        assert_eq!(plan(100, &level, t0 + INTERVAL - TICK, t0, None), HkSyncPlan::nothing());
        assert_eq!(plan(100, &level, t0 + INTERVAL, t0, None), from_others(101, why));
        assert_eq!(plan(100, &level, t0 + HOUR, t0, None), from_others(101, why));
        // It moved again later: the interval starts again.
        assert_eq!(plan(100, &level, t0 + HOUR, t0 + HOUR - TICK, None), HkSyncPlan::nothing());

        // A far claim is cut to the highest dialled tip plus two.
        for claim in [102u64, 103, 1_000_000, u64::MAX] {
            let peers = [dialled(100), public(claim), listed(claim)];
            assert_eq!(plan(100, &peers, t0 + INTERVAL, t0, None), from_others(102, why), "a claim of {claim}");
        }
        // The cap is counted from the dialled tip, not from ours.
        assert_eq!(plan(100, &[dialled(99), public(1_000_000)], t0 + INTERVAL, t0, None), from_others(101, why));
        assert_eq!(plan(100, &[dialled(98), public(1_000_000)], t0 + INTERVAL, t0, None), HkSyncPlan::nothing());
        // No sum wraps at the top of the number range.
        assert_eq!(plan(u64::MAX - 1, &[dialled(u64::MAX - 1), public(u64::MAX)], t0 + INTERVAL, t0, None), from_others(u64::MAX, why));
        assert_eq!(plan(u64::MAX, &[dialled(u64::MAX), public(u64::MAX)], t0 + INTERVAL, t0, None), HkSyncPlan::nothing());
        // Nobody is above: nothing is asked.
        assert_eq!(plan(100, &[dialled(100), public(100)], t0 + HOUR, t0, None), HkSyncPlan::nothing());

        // The machine, inside the interval: nothing is asked.
        let metrics = Metrics::new();
        let mut state = sync_state(100, HOUR);
        let mut asked = Asked::new();
        state.hk_set_peer_class(peer(1), HkPeerClass::Dialled);
        start_at_tip(&mut state, &metrics, 100, &mut asked);
        take_status(&mut state, &metrics, status(peer(1), 100, 1), &mut asked);
        take_status(&mut state, &metrics, status(peer(2), 1_000_000, 1), &mut asked);
        assert!(asked.is_empty(), "{asked:?}");

        // The machine, after the interval (an interval of no length has always passed): the
        // public peer is asked for the two heights above the dialled tip.
        let mut state = sync_state(100, Duration::ZERO);
        let mut asked = Asked::new();
        state.hk_set_peer_class(peer(1), HkPeerClass::Dialled);
        start_at_tip(&mut state, &metrics, 100, &mut asked);
        take_status(&mut state, &metrics, status(peer(1), 100, 1), &mut asked);
        assert!(asked.is_empty(), "no peer is above yet: {asked:?}");
        take_status(&mut state, &metrics, status(peer(2), 1_000_000, 1), &mut asked);
        assert_eq!(asked, requests(&[(2, 101, 102)]));
        assert_eq!(state.hk_fallback_lines(), 1, "one line says that a peer this node did not dial was asked");
    }

    /// After a restart of all dialled peers at once: a node behind them levels at the highest
    /// dialled tip, and a height that only a public peer holds is asked from it after one
    /// status interval.
    #[test]
    fn dialled_peers_level_at_their_highest_tip_and_one_more_height_comes_from_a_public_peer() {
        let t0 = Instant::now();
        let peers = [dialled(98), dialled(100), dialled(99), public(101)];

        // Behind the dialled peers: their highest tip is the target at once.
        assert_eq!(plan(97, &peers, t0, t0, None), from_dialled(100));
        // Level with them (the tip moved at t0): the public peer's height after one interval.
        assert_eq!(plan(100, &peers, t0 + INTERVAL - TICK, t0, None), HkSyncPlan::nothing());
        assert_eq!(plan(100, &peers, t0 + INTERVAL, t0, None), from_others(101, HkOthersWhy::AboveDialledTips));
        // With that height taken, nobody is above and nothing is asked.
        assert_eq!(plan(101, &peers, t0 + HOUR, t0 + INTERVAL, None), HkSyncPlan::nothing());
    }

    /// With no dialled peer at all, the other peers are asked after one status interval, at
    /// most a thousand heights ahead, and one limited line says so.
    /// Caught mutants: ask at once; drop the look-ahead; write the line every time.
    #[test]
    fn with_no_dialled_peer_the_others_are_asked_after_one_interval_and_one_line_says_so() {
        let t0 = Instant::now();
        let why = HkOthersWhy::NoDialledPeer;

        // Since when no dialled peer can serve the next height: it keeps its first instant.
        assert!(rules::hk_dialled_gap(&[], 100));
        assert!(rules::hk_dialled_gap(&[public(500), listed(500)], 100));
        assert!(!rules::hk_dialled_gap(&[dialled(100), public(500)], 100), "the dialled peers stand at our tip");
        assert_eq!(rules::hk_gap_since(None, true, t0), Some(t0));
        assert_eq!(rules::hk_gap_since(Some(t0), true, t0 + HOUR), Some(t0));
        assert_eq!(rules::hk_gap_since(Some(t0), false, t0 + HOUR), None);
        assert_eq!(rules::hk_gap_since(None, false, t0), None);

        // The rule.
        for claim in [1_101u64, 1_000_000, u64::MAX] {
            let peers = [public(claim), listed(101)];
            assert_eq!(plan(100, &peers, t0 + HOUR, t0, None), HkSyncPlan::nothing(), "no interval was waited");
            assert_eq!(plan(100, &peers, t0 + INTERVAL - TICK, t0, Some(t0)), HkSyncPlan::nothing());
            assert_eq!(plan(100, &peers, t0 + INTERVAL, t0, Some(t0)), from_others(1_100, why), "a claim of {claim}");
        }
        assert_eq!(plan(100, &[public(300)], t0 + INTERVAL, t0, Some(t0)), from_others(300, why));
        // The tip may move meanwhile: the wait is counted from the first instant without a
        // dialled peer.
        assert_eq!(plan(100, &[public(300)], t0 + INTERVAL, t0 + INTERVAL, Some(t0)), from_others(300, why));
        // No sum wraps at the top of the number range.
        assert_eq!(plan(u64::MAX - 5, &[public(u64::MAX)], t0 + INTERVAL, t0, Some(t0)), from_others(u64::MAX, why));
        assert_eq!(plan(u64::MAX, &[public(u64::MAX)], t0 + INTERVAL, t0, Some(t0)), HkSyncPlan::nothing());

        // The state keeps the first instant by itself.
        let mut state = sync_state(100, INTERVAL);
        state.hk_set_peer_class(peer(9), HkPeerClass::Public);
        assert!(state.hk_classes_known(), "a class was given, whatever it is");
        state.update_status(status(peer(2), 5_000, 1));
        state.tip_height = h(100);
        assert_eq!(state.hk_plan(t0), HkSyncPlan::nothing());
        assert_eq!(state.hk_plan(t0 + INTERVAL - TICK), HkSyncPlan::nothing());
        assert_eq!(state.hk_plan(t0 + INTERVAL), from_others(1_100, why));

        // The line: the first, then one per interval with the number held back.
        assert_eq!(state.hk_admit_fallback_line(t0), Some(0));
        assert_eq!(state.hk_admit_fallback_line(t0 + TICK), None);
        assert_eq!(state.hk_admit_fallback_line(t0 + rules::HK_LOG_LINE_EVERY - TICK), None);
        assert_eq!(state.hk_fallback_lines(), 1);
        assert_eq!(state.hk_admit_fallback_line(t0 + rules::HK_LOG_LINE_EVERY), Some(2));
        assert_eq!(state.hk_fallback_lines(), 2);

        // The machine, after the interval: the public peer is asked, a thousand heights
        // ahead and no further, and the line is written once for the whole round.
        let metrics = Metrics::new();
        let mut state = sync_state(500, Duration::ZERO);
        let mut asked = Asked::new();
        state.hk_set_peer_class(peer(9), HkPeerClass::Public);
        start_at_tip(&mut state, &metrics, 100, &mut asked);
        take_status(&mut state, &metrics, status(peer(2), 1_000_000, 1), &mut asked);
        assert_eq!(asked, requests(&[(2, 101, 600), (2, 601, 1_100)]));
        assert_eq!(state.hk_fallback_lines(), 1);

        // The machine, inside the interval: nothing is asked.
        let mut state = sync_state(500, HOUR);
        let mut asked = Asked::new();
        state.hk_set_peer_class(peer(9), HkPeerClass::Public);
        start_at_tip(&mut state, &metrics, 100, &mut asked);
        take_status(&mut state, &metrics, status(peer(2), 1_000_000, 1), &mut asked);
        assert!(asked.is_empty(), "{asked:?}");
        assert_eq!(state.hk_fallback_lines(), 0);
    }

    /// When a dialled tip is above ours and no dialled peer serves the next height, the
    /// dialled tip stays the target; after one status interval the other peers are asked for
    /// what no dialled peer covers, and a range a dialled peer covers still goes to it.
    /// Caught mutants: ask the others at once; follow the public tip; send a covered range
    /// to a public peer.
    #[test]
    fn when_no_dialled_peer_covers_the_next_height_the_others_are_asked_after_one_interval() {
        let t0 = Instant::now();
        let why = HkOthersWhy::NoDialledPeerCovers;
        let peers = [view(HkPeerClass::Dialled, 200, 150), public(300)];

        assert!(rules::hk_dialled_gap(&peers, 100));
        assert!(!rules::hk_dialled_gap(&peers, 149), "the dialled peer serves height 150");
        assert!(rules::hk_dialled_serves(&peers, 150) && rules::hk_dialled_serves(&peers, 200));
        assert!(!rules::hk_dialled_serves(&peers, 149) && !rules::hk_dialled_serves(&peers, 201));

        assert_eq!(plan(100, &peers, t0 + HOUR, t0, None), from_dialled(200));
        assert_eq!(plan(100, &peers, t0 + INTERVAL - TICK, t0, Some(t0)), from_dialled(200));
        assert_eq!(plan(100, &peers, t0 + INTERVAL, t0, Some(t0)), from_others(200, why));
        // A dialled peer serves the next height: dialled peers only, however long it lasted.
        assert_eq!(plan(149, &peers, t0 + HOUR, t0, Some(t0)), from_dialled(200));

        // The state: the wait, then the choice of the peer per range.
        let mut state = sync_state(20, INTERVAL);
        assert!(state.hk_set_peer_class(peer(1), HkPeerClass::Dialled));
        state.update_status(status(peer(1), 200, 150));
        state.update_status(status(peer(2), 300, 1));
        state.tip_height = h(100);
        assert_eq!(state.hk_plan(t0), from_dialled(200));
        assert_eq!(state.hk_plan(t0 + INTERVAL - TICK), from_dialled(200));
        assert_eq!(state.hk_plan(t0 + INTERVAL), from_others(200, why));

        let low = h(101)..=h(120);
        let high = h(150)..=h(169);
        let others = HkAsk::DialledThenOthers(why);
        assert!(state.hk_peer_for(&low, HkAsk::Dialled, t0).is_none(), "no dialled peer covers it");
        for _ in 0..20 {
            assert_eq!(state.hk_peer_for(&low, others, t0).map(|(peer, _)| peer), Some(peer(2)));
            assert_eq!(state.hk_peer_for(&high, others, t0).map(|(peer, _)| peer), Some(peer(1)), "a dialled peer covers it");
            assert_eq!(state.hk_peer_for(&high, HkAsk::Dialled, t0).map(|(peer, _)| peer), Some(peer(1)));
        }
        assert!(state.hk_peer_for(&low, HkAsk::Anyone, t0).is_some());

        // With the heights below the dialled peer's history taken, the wait is over.
        state.tip_height = h(149);
        assert_eq!(state.hk_plan(t0 + HOUR), from_dialled(200));
    }

    /// A listed peer sets no target: its tip is followed like a public peer's, after the
    /// wait and under the caps, and it is asked like a public peer in good standing.
    /// Caught mutant: count a listed peer among the dialled ones and its tip is the target
    /// at once.
    #[test]
    fn a_listed_peer_sets_no_target_and_is_asked_as_a_public_peer() {
        let t0 = Instant::now();

        assert_eq!(rules::hk_highest_dialled_tip(&[listed(1_000), public(2_000)]), None);
        assert_eq!(rules::hk_highest_dialled_tip(&[listed(1_000), dialled(100), dialled(90)]), Some(100));
        assert!(!rules::hk_dialled_serves(&[listed(1_000)], 101));

        // Beside a dialled peer at our tip.
        let peers = [dialled(100), listed(1_000)];
        assert_eq!(plan(100, &peers, t0, t0, None), HkSyncPlan::nothing());
        assert_eq!(plan(100, &peers, t0 + INTERVAL, t0, None), from_others(102, HkOthersWhy::AboveDialledTips));
        // Alone.
        assert_eq!(plan(100, &[listed(1_000)], t0 + HOUR, t0, None), HkSyncPlan::nothing());
        assert_eq!(plan(100, &[listed(1_000)], t0 + INTERVAL, t0, Some(t0)), from_others(1_000, HkOthersWhy::NoDialledPeer));
        // The same tip from a dialled peer is the target at once.
        assert_eq!(plan(100, &[dialled(100), dialled(1_000)], t0, t0, None), from_dialled(1_000));

        // The machine: the status of a listed peer starts nothing.
        let metrics = Metrics::new();
        let mut state = sync_state(100, HOUR);
        let mut asked = Asked::new();
        assert!(state.hk_set_peer_class(peer(3), HkPeerClass::Listed));
        assert_eq!(state.hk_class_of(&peer(3)), HkPeerClass::Listed);
        start_at_tip(&mut state, &metrics, 100, &mut asked);
        take_status(&mut state, &metrics, status(peer(3), 1_000, 1), &mut asked);
        assert!(asked.is_empty(), "{asked:?}");

        // The choice of a peer: a listed peer is among the others.
        let range = h(101)..=h(102);
        assert!(state.hk_peer_for(&range, HkAsk::Dialled, t0).is_none());
        let others = HkAsk::DialledThenOthers(HkOthersWhy::AboveDialledTips);
        assert_eq!(state.hk_peer_for(&range, others, t0).map(|(peer, _)| peer), Some(peer(3)));
    }

    /// A peer's new class holds for the next choice: no status of the peer is waited for.
    /// The same through a feed: a state takes the classes when the feed changed.
    /// Caught mutant: keep the class a peer had at its last status and the target stays
    /// unset after the change.
    #[test]
    fn a_peers_new_class_holds_for_the_next_choice() {
        let t0 = Instant::now();

        let mut state = sync_state(100, INTERVAL);
        state.hk_set_peer_class(peer(9), HkPeerClass::Public);
        state.update_status(status(peer(1), 200, 1));
        state.tip_height = h(100);
        assert_eq!(state.hk_class_of(&peer(1)), HkPeerClass::Public);
        assert_eq!(state.hk_plan(t0), HkSyncPlan::nothing(), "a public peer's status");

        assert!(state.hk_set_peer_class(peer(1), HkPeerClass::Dialled));
        assert!(!state.hk_set_peer_class(peer(1), HkPeerClass::Dialled), "the same class again changes nothing");
        assert_eq!(state.hk_plan(t0), from_dialled(200), "the same status, now of a dialled peer");

        assert!(state.hk_set_peer_class(peer(1), HkPeerClass::Public));
        assert_eq!(state.hk_plan(t0), HkSyncPlan::nothing());

        // Through a feed.
        let feed = HkClassFeed::new();
        let mut state = sync_state(100, INTERVAL);
        state.update_status(status(peer(1), 200, 1));
        state.tip_height = h(100);
        assert!(!state.hk_take_classes(&feed), "nothing was given to the feed");
        assert!(!state.hk_classes_known());

        assert!(feed.set_peer_class(peer(1), HkPeerClass::Dialled));
        assert!(!feed.set_peer_class(peer(1), HkPeerClass::Dialled), "the same class again changes nothing");
        assert!(state.hk_take_classes(&feed));
        assert!(!state.hk_take_classes(&feed), "the feed did not change since");
        assert!(state.hk_classes_known());
        assert_eq!(state.hk_class_of(&peer(1)), HkPeerClass::Dialled);
        assert_eq!(state.hk_plan(t0), from_dialled(200));

        assert!(feed.set_peer_class(peer(1), HkPeerClass::Public));
        assert!(feed.set_peer_class(peer(3), HkPeerClass::Listed));
        assert!(state.hk_take_classes(&feed));
        assert_eq!(state.hk_class_of(&peer(1)), HkPeerClass::Public);
        assert_eq!(state.hk_class_of(&peer(3)), HkPeerClass::Listed);
        assert_eq!(state.hk_plan(t0), HkSyncPlan::nothing());

        // The first class a feed is given changes it, also when it is "public".
        let feed = HkClassFeed::new();
        assert_eq!(feed.version(), 0);
        assert!(feed.set_peer_class(peer(7), HkPeerClass::Public));
        assert!(!feed.set_peer_class(peer(7), HkPeerClass::Public));
        let snapshot = feed.snapshot();
        assert!(snapshot.class_given && snapshot.classes.is_empty());
        let mut state = sync_state(100, INTERVAL);
        assert!(state.hk_take_classes(&feed));
        assert!(state.hk_classes_known());

        // A peer that becomes dialled is in good standing at once.
        let mut state = sync_state(100, INTERVAL);
        state.hk_set_peer_class(peer(9), HkPeerClass::Public);
        assert!(state.hk_note_result(peer(2), HkOutcome::Invalid, t0));
        assert!(state.hk_is_set_aside(&peer(2), t0));
        assert!(state.hk_set_peer_class(peer(2), HkPeerClass::Dialled));
        assert!(!state.hk_is_set_aside(&peer(2), t0));
    }

    /// A peer that is not dialled is set aside for ten minutes after three failed requests in
    /// a row, or at once for a value that does not verify; an answer ends the row. A dialled
    /// peer is never set aside. A peer that is set aside is asked only when no peer in good
    /// standing covers the range, and then it is asked.
    /// Caught mutants: set a dialled peer aside; keep the row across an answer; answer
    /// nobody when every covering peer is set aside.
    #[test]
    fn a_peer_that_is_not_dialled_is_set_aside_after_three_failed_requests_in_a_row() {
        let t0 = Instant::now();
        let time = rules::HK_SET_ASIDE_TIME;

        assert_eq!(rules::hk_strikes_after(0, HkOutcome::Failed), (1, false));
        assert_eq!(rules::hk_strikes_after(1, HkOutcome::Failed), (2, false));
        assert_eq!(rules::hk_strikes_after(2, HkOutcome::Failed), (0, true));
        assert_eq!(rules::hk_strikes_after(2, HkOutcome::Answered), (0, false));
        assert_eq!(rules::hk_strikes_after(0, HkOutcome::Invalid), (0, true));
        assert_eq!(rules::hk_strikes_after(u32::MAX, HkOutcome::Failed), (0, true));

        let mut state = sync_state(100, INTERVAL);
        state.hk_set_peer_class(peer(1), HkPeerClass::Dialled);
        state.hk_set_peer_class(peer(3), HkPeerClass::Listed);
        for (tag, tip) in [(1u8, 300u64), (2, 300), (3, 300), (4, 300)] {
            state.update_status(status(peer(tag), tip, 1));
        }

        // Two failures, an answer, two failures: in good standing. The third in a row sets
        // the peer aside, for its time and no longer.
        for outcome in [HkOutcome::Failed, HkOutcome::Failed, HkOutcome::Answered, HkOutcome::Failed, HkOutcome::Failed] {
            assert!(!state.hk_note_result(peer(2), outcome, t0));
        }
        assert!(!state.hk_is_set_aside(&peer(2), t0));
        assert!(state.hk_note_result(peer(2), HkOutcome::Failed, t0));
        assert!(state.hk_is_set_aside(&peer(2), t0));
        assert!(state.hk_is_set_aside(&peer(2), t0 + time - TICK));
        assert!(!state.hk_is_set_aside(&peer(2), t0 + time));

        // A dialled peer never; a listed peer as a public one.
        for _ in 0..10 {
            assert!(!state.hk_note_result(peer(1), HkOutcome::Failed, t0));
        }
        assert!(!state.hk_note_result(peer(1), HkOutcome::Invalid, t0));
        assert!(!state.hk_is_set_aside(&peer(1), t0));
        assert!(state.hk_note_result(peer(3), HkOutcome::Invalid, t0));
        assert!(state.hk_is_set_aside(&peer(3), t0));

        // What the rules read of the peers.
        let views = state.hk_peer_views(t0);
        assert_eq!(views.iter().filter(|view| view.set_aside).count(), 2);
        assert_eq!(views.iter().filter(|view| view.class == HkPeerClass::Dialled).count(), 1);
        // Of the tips of the others, one in good standing counts before one set aside.
        let aside = HkPeerView { set_aside: true, ..public(900) };
        assert_eq!(rules::hk_highest_other_tip(&[aside, public(500), dialled(1_000)], 100), Some(500));
        assert_eq!(rules::hk_highest_other_tip(&[aside, public(100), dialled(1_000)], 100), Some(900));
        assert_eq!(rules::hk_highest_other_tip(&[dialled(1_000)], 100), None);

        // The choice above the dialled peer's tip: the peer in good standing, every time.
        state.update_status(status(peer(1), 100, 1));
        let range = h(101)..=h(110);
        let others = HkAsk::DialledThenOthers(HkOthersWhy::AboveDialledTips);
        for _ in 0..50 {
            assert_eq!(state.hk_peer_for(&range, others, t0).map(|(peer, _)| peer), Some(peer(4)));
        }
        // With no peer in good standing left, a peer that is set aside is asked.
        state.peers.remove(&peer(4));
        for _ in 0..50 {
            let asked = state.hk_peer_for(&range, others, t0).map(|(peer, _)| peer);
            assert!(asked == Some(peer(2)) || asked == Some(peer(3)), "{asked:?}");
        }
        // When its time ended it is in good standing again; an answer ends it earlier.
        assert!(!state.hk_is_set_aside(&peer(3), t0 + time));
        assert!(!state.hk_note_result(peer(3), HkOutcome::Answered, t0));
        assert!(!state.hk_is_set_aside(&peer(3), t0));

        // Nothing is kept of a peer without a connection.
        state.hk_peer_disconnected(&peer(2));
        assert!(!state.hk_is_set_aside(&peer(2), t0));
        assert!(state.hk_note_result(peer(4), HkOutcome::Invalid, t0));
        state.hk_forget_expired(t0);
        assert!(!state.hk_is_set_aside(&peer(4), t0), "peer 4 has no status any more");
    }

    /// A limited line is written at its first cause and then once per interval, however
    /// often its cause occurs; the line that is written says how often it was held back.
    /// Caught mutants: write every line; lose the number held back.
    #[test]
    fn a_limited_sync_line_is_written_first_and_then_once_per_interval_with_the_number_held_back() {
        let every = rules::HK_LOG_LINE_EVERY;
        let start = Instant::now();
        let line = HkLogLimit::new();

        assert_eq!(line.admit_at(start), Some(0), "the first line is written");
        for n in 1..=5u32 {
            assert_eq!(line.admit_at(start + TICK * n), None);
        }
        assert_eq!(line.admit_at(start + every - TICK), None, "one tick before the interval ends");
        assert_eq!(line.admit_at(start + every), Some(6), "written again, with the number held back");
        assert_eq!(line.admit_at(start + every + TICK), None, "the interval starts again");
        assert_eq!(line.admit_at(start + every + every), Some(1));

        let other = HkLogLimit::new();
        assert_eq!(other.admit_at(start + TICK), Some(0), "another line is not held back by this one");
    }

    /// Once, a minute after its start, a node says how many persistent peers it was given
    /// and how many of them are connected as dialled peers: the number given is handed in,
    /// and a dialled peer counts when it has a status.
    /// Caught mutants: write the line twice; count a public peer, or a dialled peer without
    /// a status.
    #[test]
    fn the_start_line_counts_the_persistent_peers_configured_and_connected_once() {
        let after = rules::HK_START_LINE_AFTER;
        assert!(!rules::hk_start_line_due(None, false, HOUR), "no number was handed in");
        assert!(!rules::hk_start_line_due(Some(3), false, after - TICK));
        assert!(rules::hk_start_line_due(Some(3), false, after));
        assert!(rules::hk_start_line_due(Some(0), false, HOUR));
        assert!(!rules::hk_start_line_due(Some(3), true, HOUR), "it was written");

        let mut state = sync_state(100, INTERVAL);
        let made = state.hk_made_at();
        assert_eq!(state.hk_start_line(made + HOUR), None, "no number was handed in");

        state.hk_set_persistent_configured(3);
        for tag in [1u8, 5, 6] {
            state.hk_set_peer_class(peer(tag), HkPeerClass::Dialled);
        }
        state.update_status(status(peer(1), 100, 1));
        state.update_status(status(peer(5), 100, 1));
        state.update_status(status(peer(2), 100, 1));
        assert_eq!(state.hk_start_line(made + after - TICK), None);
        assert_eq!(state.hk_start_line(made + after), Some((3, 2)));
        assert_eq!(state.hk_start_line(made + after), None);
        assert_eq!(state.hk_start_line(made + HOUR), None);

        // The number reaches a state through a feed too, also before any class was given.
        let feed = HkClassFeed::new();
        feed.set_persistent_configured(4);
        let mut state = sync_state(100, INTERVAL);
        let made = state.hk_made_at();
        assert!(!state.hk_take_classes(&feed), "no class was given");
        assert_eq!(state.hk_start_line(made + after), Some((4, 0)));
    }

    /// The numbers of this module, each as it is settled.
    #[test]
    fn the_numbers_of_the_status_rules_are_the_settled_ones() {
        assert_eq!(rules::HK_ABOVE_DIALLED_TIP, 2);
        assert_eq!(rules::HK_LOOK_AHEAD_WITHOUT_DIALLED, 1_000);
        assert_eq!(rules::HK_STRIKES_SET_ASIDE, 3);
        assert_eq!(rules::HK_SET_ASIDE_TIME, Duration::from_secs(600));
        assert_eq!(rules::HK_STATUS_INTERVAL_DEFAULT, Duration::from_secs(10));
        assert_eq!(rules::HK_START_LINE_AFTER, Duration::from_secs(60));
        assert_eq!(rules::HK_LOG_LINE_EVERY, Duration::from_secs(10));
        assert_eq!(sync_state(100, INTERVAL).hk_status_interval(), INTERVAL);
    }
}
