//! hk-consensus — HashKinetics' Malachite BFT integration (plan §7.1/§7.2).
//!
//! STATUS: HkContext slice — all consensus datatypes + signing provider, mirrored
//! faithfully from the engine's reference implementation (vendor/external/malachite/
//! code/crates/test/src/*), minus the protobuf codec layer (we use manual
//! deterministic sign-bytes with hk/v1 domain tags; a wire codec arrives with the
//! app-channel wiring, template: vendor/external/malachite/code/examples/channel).
//!
//! STATUS (0.9.1): consensus votes are hash-based (`HkContext::SigningScheme =
//! HkHashScheme`, LMS/HSS over SHAKE-256) — quantum-secure, live on the 4-validator
//! devnet. Operational state is persisted (reserve-then-sign). `rotation` adds the
//! SLH-DSA-192s root + RotationCert so operational trees rotate before exhaustion; the
//! live validator-set swap is the remaining integration step (docs/MAINNET-KEY-MANAGEMENT.md).
//! Ed25519 survives ONLY as libp2p transport identity, never ledger security.

pub mod context;
/// HK-R5.2: the dedicated verification thread pool (32 MiB stacks — hbs-lms needs them).
pub mod par;
pub mod provider;
/// Hash-based consensus signing scheme (LMS/HSS over SHAKE-256) — LIVE as
/// `HkContext::SigningScheme`.
pub mod hashsig_scheme;
/// SCMS validator key rotation — the stateless SLH-DSA-192s root certifies fresh
/// stateful operational trees before they exhaust (docs/MAINNET-KEY-MANAGEMENT.md).
pub mod rotation;
/// V1: validator-set changes on a running chain — a seat admitted or removed by a
/// supermajority of the current seats' roots (docs/V1-VALIDATOR-SET-CHANGES.md).
pub mod setchange;
/// The node-local memory of the set-change bodies a node saw apply, each kept until its
/// window closes, and the one rule that reads it. No rule of commit or replay.
pub mod set_memory;
/// v0.19.14: the durable record of what this seat has signed, asked before every vote and
/// proposal signature.
pub mod sign_record;

pub use context::*;
pub use hashsig_scheme::{op_seed, HkHashScheme, HkPriv, HkPub, HkSig};
pub use provider::HkSigningProvider;
pub use sign_record::SignRecord;
pub use rotation::RotationCert;
pub use setchange::{apply_set_change, quorum_power, reweight_roots, Approval, SetChange, SetChangeBody, SetChangeCert};
pub use set_memory::{SetMemory, SetMemoryView, SetReplay, SharedSetMemory};

/// The stateless SLH-DSA-192s validator root (re-exported for the node's genesis + rotation
/// issuance). Certifies operational trees; never exhausts (docs/MAINNET-KEY-MANAGEMENT.md).
pub use hk_crypto::slhdsa_adapter::RootSecret;

// ── What the node tells the signing provider about a seat that signs from its reserve ──────
//
// A seat whose main cursor cannot sign may sign from the reserve of its tree, under the rules
// of `provider` (`provider::reserve_rule`). Two of those rules need a word of the node: which
// values carry this seat's own rotation certificate (the marks), and how long the node has
// decided nothing (the stall clock). Both are shared handles: the node writes, the provider
// only reads. Each starts in the state in which its rule never applies: no mark, and a clock
// that was never started.

/// How many (height, value id) pairs the marks hold at most ([`OwnMarks`]).
pub const OWN_MARKS_MAX: usize = 1024;

/// THE MARKS: the values that carry this seat's own rotation certificate, as (height, value
/// id) pairs. The node sets a mark where it hands such a value to the engine (its own value
/// for a round, and a received value it accepted) and empties the marks at a commit that
/// completes; the signing provider only reads them (`is_marked`). A value is marked for one
/// height: the same id at another height is not marked.
///
/// Clones share the set. A new set is empty: nothing is marked until the node marks it. The
/// set is bounded ([`OWN_MARKS_MAX`]): at the bound a mark of a lower height than the new
/// one makes room, and when there is none the new mark is not taken (a value that is not
/// marked is only signed for more slowly, never wrongly).
#[derive(Clone, Debug, Default)]
pub struct OwnMarks {
    inner: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<(u64, HkValueId)>>>,
}

impl OwnMarks {
    /// An empty set of marks.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<(u64, HkValueId)>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mark `value` at `height`. Answers whether the pair is marked when the call returns:
    /// `false` only when the set is at its bound and holds no mark of a lower height to make
    /// room.
    pub fn mark(&self, height: u64, value: HkValueId) -> bool {
        let mut marks = self.lock();
        if marks.contains(&(height, value)) {
            return true;
        }
        if marks.len() >= OWN_MARKS_MAX {
            // The set is ordered by height first: its first pair has the lowest height held.
            let lowest = marks.iter().next().copied();
            match lowest {
                Some(lowest) if lowest.0 < height => {
                    marks.remove(&lowest);
                }
                _ => return false,
            }
        }
        marks.insert((height, value))
    }

    /// Is `value` marked at `height`? Read-only.
    pub fn is_marked(&self, height: u64, value: &HkValueId) -> bool {
        self.lock().contains(&(height, *value))
    }

    /// Empty the marks: the node calls this at a commit that completes.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Drop every mark of a height at or below `height`, and keep the marks above it.
    pub fn forget_through(&self, height: u64) {
        self.lock().retain(|(marked_at, _)| *marked_at > height);
    }

    /// How many pairs are marked.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Is nothing marked?
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// The shortest stall time ([`stall_time`]): 12 seconds, whatever the configured step
/// timeouts are.
pub const STALL_TIME_FLOOR: std::time::Duration = std::time::Duration::from_secs(12);

/// THE STALL TIME: how long a node must have decided nothing before its seat signs the
/// votes of a standing chain from its reserve. A pure function of the three configured step
/// timeouts: the higher of [`STALL_TIME_FLOOR`] and twice their sum. Nothing overflows: a
/// sum or a product past what a duration holds is the longest duration.
pub fn stall_time(
    timeout_propose: std::time::Duration,
    timeout_prevote: std::time::Duration,
    timeout_precommit: std::time::Duration,
) -> std::time::Duration {
    timeout_propose
        .saturating_add(timeout_prevote)
        .saturating_add(timeout_precommit)
        .saturating_mul(2)
        .max(STALL_TIME_FLOOR)
}

/// What a [`StallClock`] holds.
#[derive(Debug, Default)]
struct StallState {
    last_decision: Option<std::time::Instant>,
    stall_time: Option<std::time::Duration>,
}

/// THE STALL CLOCK: the monotonic instant of the node's last decision, and the stall time it
/// is measured against. The node starts the clock when it sees its first round after a
/// start and moves it at every decision (`decided_at`), and it sets the stall time once from
/// its configured step timeouts (`set_stall_time` with [`stall_time`]); the signing provider
/// only reads (`stands_at`).
///
/// Clones share the clock. A new clock is NOT started and has no stall time: `stands_at`
/// answers `false` for every instant until the node has given it both, so a seat whose node
/// feeds no clock never signs for a standing chain. The clock holds instants of the
/// monotonic clock (`std::time::Instant`), never wall-clock time: a step of the system time
/// neither opens nor closes it.
#[derive(Clone, Debug, Default)]
pub struct StallClock {
    inner: std::sync::Arc<std::sync::Mutex<StallState>>,
}

impl StallClock {
    /// A clock that is not started and has no stall time.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StallState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The node decided at `at` (or, for the first call of a process, saw its first round
    /// at `at`). The clock only moves forward: an instant before the one it holds changes
    /// nothing.
    pub fn decided_at(&self, at: std::time::Instant) {
        let mut state = self.lock();
        state.last_decision = Some(match state.last_decision {
            Some(held) if held > at => held,
            _ => at,
        });
    }

    /// Set the stall time; a value below [`STALL_TIME_FLOOR`] is the floor.
    pub fn set_stall_time(&self, stall_time: std::time::Duration) {
        self.lock().stall_time = Some(stall_time.max(STALL_TIME_FLOOR));
    }

    /// The instant of the last decision the clock was told of; `None` while it is not
    /// started.
    pub fn last_decision(&self) -> Option<std::time::Instant> {
        self.lock().last_decision
    }

    /// The stall time as it was set (never below the floor); `None` while none was set.
    pub fn stall_time(&self) -> Option<std::time::Duration> {
        self.lock().stall_time
    }

    /// Does the chain STAND for this node as of `now`: has it decided nothing for the stall
    /// time? `false` while the clock is not started, while no stall time is set, and for a
    /// `now` that lies before the last decision. Read-only.
    pub fn stands_at(&self, now: std::time::Instant) -> bool {
        let state = self.lock();
        match (state.last_decision, state.stall_time) {
            (Some(last), Some(stall)) => now.checked_duration_since(last).map_or(false, |waited| waited >= stall),
            _ => false,
        }
    }
}

#[cfg(test)]
mod reserve_input_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn id(n: u8) -> HkValueId {
        HkValueId::new([n; 32])
    }

    /// A mark holds for its height and its value only, clones share the set, and the node
    /// empties it. A new set marks nothing.
    /// Caught mutant: look a mark up by the value alone (the same id is marked at the next
    /// height); let `forget_through` drop the marks above its height.
    #[test]
    fn a_mark_holds_for_one_height_and_one_value_and_ends_when_the_node_empties_the_marks() {
        let marks = OwnMarks::new();
        let reader = marks.clone();
        assert!(reader.is_empty() && !reader.is_marked(7, &id(1)));
        assert!(marks.mark(7, id(1)));
        assert!(marks.mark(7, id(1)), "marking twice is one mark");
        assert_eq!(reader.len(), 1);
        assert!(reader.is_marked(7, &id(1)));
        assert!(!reader.is_marked(8, &id(1)), "the same value at the next height is not marked");
        assert!(!reader.is_marked(6, &id(1)));
        assert!(!reader.is_marked(7, &id(2)), "another value at that height is not marked");

        assert!(marks.mark(8, id(2)) && marks.mark(9, id(3)));
        marks.forget_through(8);
        assert!(!reader.is_marked(7, &id(1)) && !reader.is_marked(8, &id(2)));
        assert!(reader.is_marked(9, &id(3)), "a mark above the height stays");
        marks.clear();
        assert!(reader.is_empty() && !reader.is_marked(9, &id(3)));
    }

    /// The marks are bounded: at the bound a mark of a lower height makes room for a new
    /// one, a mark of the lowest height held is not taken, and a pair that is marked already
    /// stays marked.
    /// Caught mutant: no bound (the count passes `OWN_MARKS_MAX`); drop a mark of a higher
    /// height to make room.
    #[test]
    fn the_marks_are_bounded_and_a_lower_height_makes_room() {
        let marks = OwnMarks::new();
        for n in 0..OWN_MARKS_MAX {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
            assert!(marks.mark(50, HkValueId::new(bytes)));
        }
        assert_eq!(marks.len(), OWN_MARKS_MAX);
        assert!(!marks.mark(50, id(0xEE)), "no mark of a lower height is there to make room");
        assert!(!marks.mark(49, id(0xEE)));
        assert_eq!(marks.len(), OWN_MARKS_MAX);
        assert!(marks.mark(50, HkValueId::new([0u8; 32])), "a pair that is marked stays marked");
        assert!(marks.mark(51, id(0xEE)), "a mark of height 50 makes room for one of height 51");
        assert_eq!(marks.len(), OWN_MARKS_MAX);
        assert!(marks.is_marked(51, &id(0xEE)));
    }

    /// The stall time is the higher of 12 s and twice the sum of the three step timeouts,
    /// and nothing overflows.
    /// Caught mutant: the sum without the factor (2 s each gives 6 s, below the floor either
    /// way, and 3 s each gives 9 s where 18 s is due); no floor (1 s each gives 6 s).
    #[test]
    fn the_stall_time_is_the_higher_of_twelve_seconds_and_twice_the_sum_of_the_step_timeouts() {
        let s = Duration::from_secs;
        assert_eq!(STALL_TIME_FLOOR, s(12));
        assert_eq!(stall_time(s(2), s(2), s(2)), s(12));
        assert_eq!(stall_time(s(1), s(1), s(1)), s(12), "never below the floor");
        assert_eq!(stall_time(Duration::ZERO, Duration::ZERO, Duration::ZERO), s(12));
        assert_eq!(stall_time(s(3), s(3), s(3)), s(18));
        assert_eq!(stall_time(s(2), s(3), s(4)), s(18));
        assert_eq!(stall_time(Duration::from_millis(2_500), Duration::from_millis(2_500), Duration::from_millis(1_001)), Duration::from_millis(12_002));
        assert_eq!(stall_time(Duration::MAX, s(1), s(1)), Duration::MAX);
        assert_eq!(stall_time(Duration::MAX / 2, Duration::MAX / 2, s(5)), Duration::MAX);
    }

    /// The stall clock says that the chain stands only when it was started, has a stall
    /// time, and that time has passed since the last decision it was told of. A decision
    /// moves it; an earlier instant does not set it back; a stall time below the floor is
    /// the floor. Clones share it. Every instant is handed in.
    /// Caught mutant: answer `true` for a clock that was never started; compare with `>`
    /// (the instant exactly at the stall time reads as not standing); let an earlier instant
    /// set the clock back.
    #[test]
    fn the_stall_clock_stands_only_after_it_was_started_and_the_stall_time_has_passed() {
        let s = Duration::from_secs;
        let clock = StallClock::new();
        let reader = clock.clone();
        let t0 = Instant::now();
        assert_eq!((reader.last_decision(), reader.stall_time()), (None, None));
        assert!(!reader.stands_at(t0 + s(3_600)), "a clock that was never started");

        clock.decided_at(t0);
        assert!(!reader.stands_at(t0 + s(3_600)), "started, and no stall time is set");
        clock.set_stall_time(s(1));
        assert_eq!(reader.stall_time(), Some(s(12)), "a stall time below the floor is the floor");
        assert!(!reader.stands_at(t0));
        assert!(!reader.stands_at(t0 + Duration::from_millis(11_999)));
        assert!(reader.stands_at(t0 + s(12)));
        assert!(reader.stands_at(t0 + s(13)));

        clock.decided_at(t0 + s(20));
        assert!(!reader.stands_at(t0 + s(13)), "an instant before the last decision");
        assert!(!reader.stands_at(t0 + s(31)));
        assert!(reader.stands_at(t0 + s(32)));
        clock.decided_at(t0 + s(5));
        assert_eq!(reader.last_decision(), Some(t0 + s(20)), "the clock is not set back");

        clock.set_stall_time(s(18));
        assert!(!reader.stands_at(t0 + s(37)));
        assert!(reader.stands_at(t0 + s(38)));

        // A stall time alone opens nothing.
        let unstarted = StallClock::new();
        unstarted.set_stall_time(s(12));
        assert!(!unstarted.stands_at(t0 + s(3_600)));
    }
}
