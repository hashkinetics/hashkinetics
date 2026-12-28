//! A limiter for repeated log lines.
//!
//! A line that a remote peer can cause sits behind a [`LogLimit`]: it is written the first
//! time its cause occurs, and after that at most once per interval for the whole process,
//! however often the cause occurs. Every written line carries the number of times it was
//! held back since the line before it, so nothing is lost but the repetition.
//!
//! ```ignore
//! static LINE: LogLimit = LogLimit::new();
//!
//! if let Some(held_back) = LINE.admit() {
//!     tracing::warn!(held_back, "...");
//! }
//! ```

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The interval of a limited line, unless the line names its own.
pub const LOG_LIMIT_INTERVAL: Duration = Duration::from_secs(10);

/// The longest piece of a peer's own text that a log line carries, in characters.
pub const PEER_TEXT_MAX: usize = 96;

/// The state of one limited log line. Each such line has a `static` of its own.
#[derive(Debug)]
pub struct LogLimit {
    /// The shortest time between two written lines.
    interval: Duration,
    /// When the line was last written, and how often it was held back since then.
    state: Mutex<(Option<Instant>, u64)>,
}

impl LogLimit {
    /// A line that is written at most once per [`LOG_LIMIT_INTERVAL`].
    pub const fn new() -> Self {
        Self::with_interval(LOG_LIMIT_INTERVAL)
    }

    /// A line that is written at most once per `interval`.
    pub const fn with_interval(interval: Duration) -> Self {
        Self {
            interval,
            state: Mutex::new((None, 0)),
        }
    }

    /// Returns `Some` when the line may be written now, with the number of times it was held
    /// back since it was last written, and `None` when it is held back.
    pub fn admit(&self) -> Option<u64> {
        self.admit_at(Instant::now())
    }

    /// [`LogLimit::admit`] for a given time.
    pub fn admit_at(&self, now: Instant) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let due = match state.0 {
            Some(last) => now.saturating_duration_since(last) >= self.interval,
            None => true,
        };

        if due {
            let held_back = state.1;
            *state = (Some(now), 0);
            Some(held_back)
        } else {
            state.1 = state.1.saturating_add(1);
            None
        }
    }
}

impl Default for LogLimit {
    fn default() -> Self {
        Self::new()
    }
}

/// A peer's own text made fit for one log line: at most [`PEER_TEXT_MAX`] characters of it,
/// and every character that is not printable ASCII replaced by `?`. The result holds no line
/// break and no control character, whatever the peer sent.
pub fn peer_text(text: &str) -> String {
    text.chars()
        .take(PEER_TEXT_MAX)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    #[test]
    fn the_first_line_is_written_and_carries_no_held_back_count() {
        let line = LogLimit::new();
        let start = Instant::now();

        assert_eq!(line.admit_at(start), Some(0));
    }

    #[test]
    fn lines_inside_the_interval_are_held_back_and_counted() {
        let line = LogLimit::new();
        let start = Instant::now();

        assert_eq!(line.admit_at(start), Some(0));
        for secs in 0..10 {
            assert_eq!(line.admit_at(after(start, secs)), None);
        }

        // The next interval: one line, with the number that were held back.
        assert_eq!(line.admit_at(after(start, 10)), Some(10));
        // The count starts again with the written line.
        assert_eq!(line.admit_at(after(start, 11)), None);
        assert_eq!(line.admit_at(after(start, 19)), None);
        assert_eq!(line.admit_at(after(start, 20)), Some(2));
    }

    #[test]
    fn a_quiet_line_is_written_at_once_when_its_cause_returns() {
        let line = LogLimit::new();
        let start = Instant::now();

        assert_eq!(line.admit_at(start), Some(0));
        assert_eq!(line.admit_at(after(start, 3_600)), Some(0));
    }

    #[test]
    fn a_line_keeps_its_own_interval_and_its_own_count() {
        let short = LogLimit::with_interval(Duration::from_secs(2));
        let long = LogLimit::with_interval(Duration::from_secs(600));
        let start = Instant::now();

        assert_eq!(short.admit_at(start), Some(0));
        assert_eq!(long.admit_at(start), Some(0));

        assert_eq!(short.admit_at(after(start, 1)), None);
        assert_eq!(short.admit_at(after(start, 2)), Some(1));

        assert_eq!(long.admit_at(after(start, 2)), None);
        assert_eq!(long.admit_at(after(start, 599)), None);
        assert_eq!(long.admit_at(after(start, 600)), Some(2));
    }

    #[test]
    fn a_peer_text_is_one_line_of_at_most_96_printable_characters() {
        let plain = "hashkinetics/1/genesis/00ff/hk-node/v0.1.0";
        assert_eq!(peer_text(plain), plain);

        let long = "a".repeat(500);
        assert_eq!(peer_text(&long), "a".repeat(PEER_TEXT_MAX));

        let broken = "agent\nsecond line\r\t\u{1b}[31m\u{202e}\u{2028}end";
        let cleaned = peer_text(broken);
        assert_eq!(cleaned, "agent?second line???[31m??end");
        assert!(cleaned.chars().all(|c| c.is_ascii_graphic() || c == ' '));

        // The cut counts characters, so a text of wide characters stays inside the bound.
        let wide = "\u{00e9}".repeat(500);
        assert_eq!(peer_text(&wide), "?".repeat(PEER_TEXT_MAX));
    }
}
