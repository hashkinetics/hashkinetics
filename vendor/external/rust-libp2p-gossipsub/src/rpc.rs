// Copyright 2020 Sigma Prime Pty Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, PoisonError,
    },
    task::{Context, Poll},
};

use futures::{stream::Peekable, Stream, StreamExt};
use web_time::Instant;

use crate::types::RpcOut;

// HK v0.19.13: at most this many GRAFT, PRUNE, SUBSCRIBE and UNSUBSCRIBE messages wait for one
// peer at a time. A peer that takes its messages has a handful waiting. At the bound a further
// one is not queued, as with a full queue.
pub(crate) const MAX_PENDING_CONTROL: usize = 1_024;

// HK: the payload bytes of the `Forward` messages that wait for one peer stay at or under this
// bound. It is measured against the largest frame the node's network takes (32 MiB as the node
// configures it): one relayed frame of the largest size can wait behind the frame that is being
// sent. A `Forward` that would pass the bound is not queued, as with a full queue. A `Forward`
// that finds no other `Forward` waiting is queued whatever its size.
pub(crate) const MAX_PENDING_FORWARD_BYTES: usize = 32 * 1024 * 1024;

// HK: the payload bytes of the `Publish` messages that wait for one peer stay at or under this
// bound, which is their own: the `Forward` messages that wait never count against it. It is
// measured against three blocks of the largest size (3 x 32 MiB): a proposer publishes each
// block twice, once as a part and once inside its signed proposal, and its votes follow. A
// `Publish` that would pass the bound is not queued, as with a full queue. A `Publish` that
// finds no other `Publish` waiting is queued whatever its size.
pub(crate) const MAX_PENDING_PUBLISH_BYTES: usize = 96 * 1024 * 1024;

/// HK: whether a message of `bytes` payload bytes may wait beside `held` waiting bytes of its
/// kind under `bound`.
fn fits(held: usize, bytes: usize, bound: usize) -> bool {
    held == 0 || held.saturating_add(bytes) <= bound
}

/// HK: for a `Publish` or a `Forward`: whether it is a `Publish`, and its payload bytes. These
/// are the two kinds that are weighed and that count as waiting for a peer.
fn weight(rpc: &RpcOut) -> Option<(bool, usize)> {
    match rpc {
        RpcOut::Publish { message, .. } => Some((true, message.data.len())),
        RpcOut::Forward { message, .. } => Some((false, message.data.len())),
        _ => None,
    }
}

/// HK v0.19.13: the numbers of messages that wait in the priority queue of one peer. A number
/// is raised when a message is queued and lowered when a connection handler takes it.
///
/// HK: it also holds the weight of what waits for the peer in both queues, and the measure of
/// a peer that takes nothing. All of it is shared by the `Sender` and every `Receiver` of the
/// peer.
#[derive(Debug, Default)]
pub(crate) struct PriorityQueueLen {
    /// `Publish` messages.
    publish: AtomicUsize,
    /// GRAFT, PRUNE, SUBSCRIBE and UNSUBSCRIBE messages.
    control: AtomicUsize,
    /// HK: the payload bytes of the `Publish` messages that wait.
    publish_bytes: AtomicUsize,
    /// HK: the payload bytes of the `Forward` messages that wait.
    forward_bytes: AtomicUsize,
    /// HK: the number of `Publish` and `Forward` messages that wait. No other kind of entry
    /// counts as waiting.
    waiting: AtomicUsize,
    /// HK: the number of entries that were handed to a stream of the peer.
    taken: AtomicUsize,
    /// HK: the start of the present wait: the later of the moment the first `Publish` or
    /// `Forward` joined an empty queue and the moment an entry was last handed to a stream.
    /// It has a meaning only while `waiting` is above zero.
    waiting_since: Mutex<Option<Instant>>,
}

impl PriorityQueueLen {
    /// HK: the waiting bytes of one of the two weighed kinds.
    fn bytes_of(&self, publish: bool) -> &AtomicUsize {
        if publish {
            &self.publish_bytes
        } else {
            &self.forward_bytes
        }
    }

    /// HK: a `Publish` or a `Forward` joins the queue. The first one that waits starts the
    /// measure.
    fn joined(&self, publish: bool, bytes: usize) {
        let mut since = self
            .waiting_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.bytes_of(publish).fetch_add(bytes, Ordering::Relaxed);
        if self.waiting.fetch_add(1, Ordering::Relaxed) == 0 {
            *since = Some(Instant::now());
        }
    }

    /// HK: a `Publish` or a `Forward` no longer waits: a handler took it out of the queue, it
    /// was dropped past its timeout, or it did not enter the channel. This lowers the weight
    /// and leaves the measure as it is: only an entry handed to a stream moves the measure.
    fn left(&self, publish: bool, bytes: usize) {
        let _ = self
            .bytes_of(publish)
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                Some(held.saturating_sub(bytes))
            });
        let _ = self
            .waiting
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |waiting| {
                waiting.checked_sub(1)
            });
    }

    /// HK: an entry was handed to a stream of the peer. The peer takes what it is sent, so the
    /// measure starts anew for what still waits.
    fn handed_to_stream(&self) {
        self.taken.fetch_add(1, Ordering::Relaxed);
        // With nothing waiting there is no measure to move: the next `Publish` or `Forward`
        // that joins the queue starts it.
        if self.waiting.load(Ordering::Relaxed) != 0 {
            let mut since = self
                .waiting_since
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *since = Some(Instant::now());
        }
    }

    /// HK: since when a `Publish` or a `Forward` waits and no entry was handed to a stream.
    /// `None` while neither kind waits.
    fn stalled_since(&self) -> Option<Instant> {
        let since = self
            .waiting_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.waiting.load(Ordering::Relaxed) == 0 {
            None
        } else {
            *since
        }
    }
}

/// `RpcOut` sender that is priority aware.
#[derive(Debug)]
pub(crate) struct Sender {
    /// Capacity of the priority channel for `Publish` messages.
    priority_cap: usize,
    len: Arc<PriorityQueueLen>,
    pub(crate) priority_sender: async_channel::Sender<RpcOut>,
    pub(crate) non_priority_sender: async_channel::Sender<RpcOut>,
    priority_receiver: async_channel::Receiver<RpcOut>,
    non_priority_receiver: async_channel::Receiver<RpcOut>,
    /// HK: the number of `Publish` messages that were not queued for the peer because of
    /// `MAX_PENDING_PUBLISH_BYTES`.
    publishes_over_bound: AtomicUsize,
    /// HK: the number of `Forward` messages that were not queued for the peer because of
    /// `MAX_PENDING_FORWARD_BYTES`.
    forwards_over_bound: AtomicUsize,
    /// HK: the number of connection handlers of the peer that reported that they stopped.
    handlers_stopped: AtomicUsize,
}

impl Sender {
    /// Create a RpcSender.
    pub(crate) fn new(cap: usize) -> Sender {
        // We intentionally do not bound the channel, as we still need to send control messages
        // such as `GRAFT`, `PRUNE`, `SUBSCRIBE`, and `UNSUBSCRIBE`.
        // That's also why we define `cap` and divide it by two,
        // to ensure there is capacity for both priority and non_priority messages.
        // HK v0.19.13: `send_message` counts the control messages that wait and holds their
        // number at `MAX_PENDING_CONTROL`.
        let (priority_sender, priority_receiver) = async_channel::unbounded();
        let (non_priority_sender, non_priority_receiver) = async_channel::bounded(cap / 2);
        let len = Arc::new(PriorityQueueLen::default());
        Sender {
            priority_cap: cap / 2,
            len,
            priority_sender,
            non_priority_sender,
            priority_receiver,
            non_priority_receiver,
            publishes_over_bound: AtomicUsize::new(0),
            forwards_over_bound: AtomicUsize::new(0),
            handlers_stopped: AtomicUsize::new(0),
        }
    }

    /// Create a new Receiver to the sender.
    pub(crate) fn new_receiver(&self) -> Receiver {
        Receiver {
            priority_queue_len: ReceiverLen {
                shared: self.len.clone(),
                priority_in_hand: None,
                non_priority_in_hand: None,
            },
            priority: Box::pin(self.priority_receiver.clone().peekable()),
            non_priority: Box::pin(self.non_priority_receiver.clone().peekable()),
        }
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn send_message(&self, rpc: RpcOut) -> Result<(), RpcOut> {
        // HK: the payload bytes of a `Publish` or a `Forward`. Only this `Sender` adds to the
        // waiting bytes, so a bound that holds at the test below still holds when the message
        // is counted.
        let weighed = weight(&rpc);
        if let RpcOut::Publish { .. } = rpc {
            // Update number of publish message in queue.
            let len = self.len.publish.load(Ordering::Relaxed);
            if len >= self.priority_cap {
                return Err(rpc);
            }
            // HK: the bound of the `Publish` messages in bytes. Only `Publish` messages that
            // wait count against it, never a `Forward`.
            if let Some((_, bytes)) = weighed {
                let held = self.len.publish_bytes.load(Ordering::Relaxed);
                if !fits(held, bytes, MAX_PENDING_PUBLISH_BYTES) {
                    self.publishes_over_bound.fetch_add(1, Ordering::Relaxed);
                    return Err(rpc);
                }
            }
            // HK v0.19.13: counted with one atomic step, so a message a handler takes at the
            // same moment is not lost from the count.
            self.len.publish.fetch_add(1, Ordering::Relaxed);
        }
        // HK: the bound of the `Forward` messages in bytes. A `Forward` that would pass it is
        // not queued, as when its queue is full.
        if let RpcOut::Forward { .. } = rpc {
            if let Some((_, bytes)) = weighed {
                let held = self.len.forward_bytes.load(Ordering::Relaxed);
                if !fits(held, bytes, MAX_PENDING_FORWARD_BYTES) {
                    self.forwards_over_bound.fetch_add(1, Ordering::Relaxed);
                    return Err(rpc);
                }
            }
        }
        // HK v0.19.13: at most `MAX_PENDING_CONTROL` control messages wait for the peer.
        if matches!(
            rpc,
            RpcOut::Graft(_) | RpcOut::Prune(_) | RpcOut::Subscribe(_) | RpcOut::Unsubscribe(_)
        ) {
            let pending = self.len.control.load(Ordering::Relaxed);
            if pending >= MAX_PENDING_CONTROL {
                return Err(rpc);
            }
            self.len.control.fetch_add(1, Ordering::Relaxed);
        }
        let sender = match rpc {
            RpcOut::Publish { .. }
            | RpcOut::Graft(_)
            | RpcOut::Prune(_)
            | RpcOut::Subscribe(_)
            | RpcOut::Unsubscribe(_) => &self.priority_sender,
            RpcOut::Forward { .. } | RpcOut::IHave(_) | RpcOut::IWant(_) | RpcOut::IDontWant(_) => {
                &self.non_priority_sender
            }
        };
        // HK: a `Publish` or a `Forward` waits from here on. It is counted before it is in the
        // channel, so a handler that takes it at the same moment finds it counted.
        if let Some((publish, bytes)) = weighed {
            self.len.joined(publish, bytes);
        }
        sender.try_send(rpc).map_err(|err| {
            // HK: a message that did not enter the channel does not wait.
            if let Some((publish, bytes)) = weighed {
                self.len.left(publish, bytes);
            }
            err.into_inner()
        })
    }

    /// HK: the payload bytes of the `Publish` messages that wait for the peer.
    pub(crate) fn hk_publish_bytes(&self) -> usize {
        self.len.publish_bytes.load(Ordering::Relaxed)
    }

    /// HK: the payload bytes of the `Forward` messages that wait for the peer.
    pub(crate) fn hk_forward_bytes(&self) -> usize {
        self.len.forward_bytes.load(Ordering::Relaxed)
    }

    /// HK: since when a `Publish` or a `Forward` waits for the peer and no entry was handed to
    /// one of its streams. `None` while neither kind waits.
    pub(crate) fn hk_stalled_since(&self) -> Option<Instant> {
        self.len.stalled_since()
    }

    /// HK: the number of entries that were handed to a stream of the peer.
    pub(crate) fn hk_taken(&self) -> u64 {
        self.len.taken.load(Ordering::Relaxed) as u64
    }

    /// HK: the number of `Publish` messages that were not queued for the peer because of
    /// `MAX_PENDING_PUBLISH_BYTES`.
    pub(crate) fn hk_publishes_over_bound(&self) -> u64 {
        self.publishes_over_bound.load(Ordering::Relaxed) as u64
    }

    /// HK: the number of `Forward` messages that were not queued for the peer because of
    /// `MAX_PENDING_FORWARD_BYTES`.
    pub(crate) fn hk_forwards_over_bound(&self) -> u64 {
        self.forwards_over_bound.load(Ordering::Relaxed) as u64
    }

    /// HK: the number of connection handlers of the peer that reported that they stopped.
    pub(crate) fn hk_handlers_stopped(&self) -> u64 {
        self.handlers_stopped.load(Ordering::Relaxed) as u64
    }

    /// HK: a connection handler of the peer reported that it stopped.
    pub(crate) fn hk_handler_stopped(&self) {
        self.handlers_stopped.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the current size of the priority queue.
    #[cfg(feature = "metrics")]
    pub(crate) fn priority_queue_len(&self) -> usize {
        self.len.publish.load(Ordering::Relaxed)
    }

    /// Returns the current size of the non-priority queue.
    // HK v0.19.13: also read before an IHAVE is answered, so it is built without the metrics
    // feature too.
    pub(crate) fn non_priority_queue_len(&self) -> usize {
        self.non_priority_sender.len()
    }

    /// HK v0.19.13: the number of control messages that wait for the peer.
    #[cfg(test)]
    pub(crate) fn pending_control(&self) -> usize {
        self.len.control.load(Ordering::Relaxed)
    }
}

/// HK: the share one `Receiver` has in the numbers of its peer's queues: the shared numbers,
/// and the weight of what this `Receiver` holds in hand.
///
/// A message a `Receiver` has looked at is out of the channel and stays with that `Receiver`
/// until it is returned. It counts as waiting all that time. A `Receiver` that goes away with
/// such a message in hand takes the message with it, so the weight of that message leaves the
/// shared numbers at that moment and what waits for the peer is weighed exactly.
#[derive(Debug)]
pub(crate) struct ReceiverLen {
    shared: Arc<PriorityQueueLen>,
    /// The weight of a `Publish` this `Receiver` holds in hand, as `weight` gives it.
    priority_in_hand: Option<(bool, usize)>,
    /// The weight of a `Forward` this `Receiver` holds in hand, as `weight` gives it.
    non_priority_in_hand: Option<(bool, usize)>,
}

impl std::ops::Deref for ReceiverLen {
    type Target = PriorityQueueLen;

    fn deref(&self) -> &PriorityQueueLen {
        &self.shared
    }
}

impl Drop for ReceiverLen {
    fn drop(&mut self) {
        for (publish, bytes) in [self.priority_in_hand, self.non_priority_in_hand]
            .into_iter()
            .flatten()
        {
            self.shared.left(publish, bytes);
        }
    }
}

/// `RpcOut` sender that is priority aware.
#[derive(Debug)]
pub struct Receiver {
    /// HK v0.19.13: the numbers of messages that wait in the priority queue, shared with the
    /// `Sender`, and with them what this receiver holds in hand (`ReceiverLen`).
    pub(crate) priority_queue_len: ReceiverLen,
    /// The priority queue receiver.
    pub(crate) priority: Pin<Box<Peekable<async_channel::Receiver<RpcOut>>>>,
    /// The non priority queue receiver.
    pub(crate) non_priority: Pin<Box<Peekable<async_channel::Receiver<RpcOut>>>>,
}

impl Receiver {
    /// HK: looks at the head of both queues, as `poll_stale` and `poll_is_empty` do, and notes
    /// the weight of what this `Receiver` then holds in hand.
    fn note_in_hand(&mut self, cx: &mut Context<'_>) {
        if let Poll::Ready(Some(rpc)) = self.priority.as_mut().poll_peek(cx) {
            self.priority_queue_len.priority_in_hand = weight(rpc);
        }
        if let Poll::Ready(Some(rpc)) = self.non_priority.as_mut().poll_peek(cx) {
            self.priority_queue_len.non_priority_in_hand = weight(rpc);
        }
    }

    // Peek the next message in the queues and return it if its timeout has elapsed.
    // Returns `None` if there aren't any more messages on the stream or none is stale.
    pub(crate) fn poll_stale(&mut self, cx: &mut Context<'_>) -> Poll<Option<RpcOut>> {
        // HK: both heads are looked at below; what is then in hand is noted first.
        self.note_in_hand(cx);

        // Peek priority queue.
        let priority = match self.priority.as_mut().poll_peek_mut(cx) {
            Poll::Ready(Some(RpcOut::Publish {
                message: _,
                ref mut timeout,
            })) => {
                if Pin::new(timeout).poll(cx).is_ready() {
                    // Return the message.
                    let dropped = futures::ready!(self.priority.poll_next_unpin(cx))
                        .expect("There should be a message");
                    // HK: the message is returned: it is no longer in hand.
                    self.priority_queue_len.priority_in_hand = None;
                    // HK v0.19.13: the publish count follows the queue. A published message
                    // that is taken out of the queue here, past its timeout, no longer counts
                    // as waiting, like one that a handler takes in `poll_next`.
                    self.priority_queue_len
                        .publish
                        .fetch_sub(1, Ordering::Relaxed);
                    // HK: a message dropped past its timeout no longer weighs on the queue.
                    // It was not handed to a stream, so the measure of a peer that takes
                    // nothing stays as it is.
                    if let Some((publish, bytes)) = weight(&dropped) {
                        self.priority_queue_len.left(publish, bytes);
                    }
                    return Poll::Ready(Some(dropped));
                }
                Poll::Ready(None)
            }
            poll => poll,
        };

        let non_priority = match self.non_priority.as_mut().poll_peek_mut(cx) {
            Poll::Ready(Some(RpcOut::Forward {
                message: _,
                ref mut timeout,
            })) => {
                if Pin::new(timeout).poll(cx).is_ready() {
                    // Return the message.
                    let dropped = futures::ready!(self.non_priority.poll_next_unpin(cx))
                        .expect("There should be a message");
                    self.priority_queue_len.non_priority_in_hand = None;
                    // HK: as for a `Publish` above: the weight is lowered, the measure stays.
                    if let Some((publish, bytes)) = weight(&dropped) {
                        self.priority_queue_len.left(publish, bytes);
                    }
                    return Poll::Ready(Some(dropped));
                }
                Poll::Ready(None)
            }
            poll => poll,
        };

        match (priority, non_priority) {
            (Poll::Ready(None), Poll::Ready(None)) => Poll::Ready(None),
            _ => Poll::Pending,
        }
    }

    /// Poll queues and return true if both are empty.
    pub(crate) fn poll_is_empty(&mut self, cx: &mut Context<'_>) -> bool {
        // HK: both heads are looked at below; what is then in hand is noted first.
        self.note_in_hand(cx);

        matches!(
            (
                self.priority.as_mut().poll_peek(cx),
                self.non_priority.as_mut().poll_peek(cx),
            ),
            (Poll::Ready(None), Poll::Ready(None))
        )
    }

    /// HK: to be called by a connection handler when it hands an entry it took from the queue
    /// to its stream. This, and nothing else, is what counts as taken by the peer: an entry
    /// that is dropped past its timeout was not taken.
    pub(crate) fn hk_handed_to_stream(&self) {
        self.priority_queue_len.handed_to_stream();
    }
}

impl Stream for Receiver {
    type Item = RpcOut;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        // The priority queue is first polled.
        if let Poll::Ready(rpc) = Pin::new(&mut self.priority).poll_next(cx) {
            // HK: what this `Receiver` held in hand of the priority queue is returned here.
            self.priority_queue_len.priority_in_hand = None;
            match rpc {
                Some(RpcOut::Publish { ref message, .. }) => {
                    self.priority_queue_len
                        .publish
                        .fetch_sub(1, Ordering::Relaxed);
                    // HK: a message that a handler takes out of the queue no longer weighs on
                    // it. The measure of a peer that takes nothing moves only when the handler
                    // hands the entry to its stream, see `hk_handed_to_stream`.
                    self.priority_queue_len.left(true, message.data.len());
                }
                // HK v0.19.13: a control message that a handler takes no longer waits.
                Some(
                    RpcOut::Graft(_)
                    | RpcOut::Prune(_)
                    | RpcOut::Subscribe(_)
                    | RpcOut::Unsubscribe(_),
                ) => {
                    let _ = self.priority_queue_len.control.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |pending| pending.checked_sub(1),
                    );
                }
                _ => {}
            }
            return Poll::Ready(rpc);
        }
        // Then we poll the non priority.
        let rpc = Pin::new(&mut self.non_priority).poll_next(cx);
        // HK: as for the priority queue above.
        if rpc.is_ready() {
            self.priority_queue_len.non_priority_in_hand = None;
        }
        if let Poll::Ready(Some(RpcOut::Forward { ref message, .. })) = rpc {
            self.priority_queue_len.left(false, message.data.len());
        }
        rpc
    }
}

// HK v0.19.13: a test of the publish count.
#[cfg(test)]
mod hk_tests {
    use std::time::Duration;

    use futures::FutureExt;
    use futures_timer::Delay;

    use super::*;
    use crate::{
        types::{IHave, RawMessage},
        TopicHash,
    };

    /// The publish count follows the queue: a published message that waits past its timeout and
    /// is taken out of the queue no longer counts, and a further one is queued again.
    #[test]
    fn hk_publish_count_follows_messages_dropped_as_stale() {
        let sender = Sender::new(4);
        let mut receiver = sender.new_receiver();
        let publish = || RpcOut::Publish {
            message: RawMessage {
                source: None,
                data: vec![1, 2, 3],
                sequence_number: None,
                topic: TopicHash::from_raw("test"),
                signature: None,
                key: None,
                validated: true,
            },
            timeout: Delay::new(Duration::from_nanos(1)),
        };
        let waiting = |sender: &Sender| sender.len.publish.load(Ordering::Relaxed);

        // The queue takes as many published messages as its bound, and no more.
        let bound = sender.priority_cap;
        assert!(bound > 1);
        for _ in 0..bound {
            assert!(sender.send_message(publish()).is_ok());
        }
        assert!(sender.send_message(publish()).is_err());
        assert_eq!(waiting(&sender), bound);

        // Their timeouts have passed; the timer takes a moment to say so.
        let mut dropped = 0;
        for _ in 0..2_000 {
            if dropped == bound {
                break;
            }
            match std::future::poll_fn(|cx| receiver.poll_stale(cx)).now_or_never() {
                Some(Some(RpcOut::Publish { .. })) => dropped += 1,
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        assert_eq!(
            dropped, bound,
            "every message past its timeout is taken out of the queue"
        );

        // The count is back at zero and a published message is queued again.
        assert_eq!(waiting(&sender), 0);
        assert!(sender.send_message(publish()).is_ok());
        assert_eq!(waiting(&sender), 1);
    }

    // HK: tests of the weight of what waits for a peer and of the measure of a peer that takes
    // nothing.

    /// A timeout that does not pass during a test.
    const LONG: Duration = Duration::from_secs(600);
    /// A timeout that has passed once the timer says so.
    const PAST: Duration = Duration::from_nanos(1);

    /// A message with `bytes` payload bytes.
    fn message(bytes: usize) -> RawMessage {
        RawMessage {
            source: None,
            data: vec![0u8; bytes],
            sequence_number: None,
            topic: TopicHash::from_raw("test"),
            signature: None,
            key: None,
            validated: true,
        }
    }

    fn publish(bytes: usize, timeout: Duration) -> RpcOut {
        RpcOut::Publish {
            message: message(bytes),
            timeout: Delay::new(timeout),
        }
    }

    fn forward(bytes: usize, timeout: Duration) -> RpcOut {
        RpcOut::Forward {
            message: message(bytes),
            timeout: Delay::new(timeout),
        }
    }

    /// What a connection handler does with an entry it sends: it takes the next entry out of
    /// the queue and hands it to its stream.
    fn take(receiver: &mut Receiver) -> Option<RpcOut> {
        let rpc = receiver.next().now_or_never().flatten();
        if rpc.is_some() {
            receiver.hk_handed_to_stream();
        }
        rpc
    }

    /// Waits until one entry at the head of a queue is past its timeout and is dropped.
    fn drop_stale(receiver: &mut Receiver) -> Option<RpcOut> {
        for _ in 0..2_000 {
            match std::future::poll_fn(|cx| receiver.poll_stale(cx)).now_or_never() {
                Some(Some(rpc)) => return Some(rpc),
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        None
    }

    /// With the forwards that wait at their bound, a further forward is not queued, and a
    /// published message is queued all the same and is the first entry a handler takes.
    #[test]
    fn hk_a_publish_is_queued_while_the_forwards_are_at_their_bound() {
        let sender = Sender::new(64);
        let mut receiver = sender.new_receiver();

        let quarter = MAX_PENDING_FORWARD_BYTES / 4;
        for _ in 0..4 {
            assert!(sender.send_message(forward(quarter, LONG)).is_ok());
        }
        assert_eq!(sender.hk_forward_bytes(), MAX_PENDING_FORWARD_BYTES);
        assert!(sender.send_message(forward(1, LONG)).is_err());
        assert_eq!(sender.hk_forwards_over_bound(), 1);

        // A published message of the size of a vote.
        let vote = 10 * 1024;
        assert!(sender.send_message(publish(vote, LONG)).is_ok());
        assert_eq!(sender.hk_publish_bytes(), vote);
        assert_eq!(sender.hk_publishes_over_bound(), 0);

        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Publish { .. })
        ));
        assert_eq!(sender.hk_publish_bytes(), 0);
        assert_eq!(sender.hk_forward_bytes(), MAX_PENDING_FORWARD_BYTES);
    }

    /// The forwards that wait for a peer weigh at most their bound: a forward that fills the
    /// bound to the byte is queued, one byte more is not and is counted, and there is room
    /// again once a handler has taken a forward.
    #[test]
    fn hk_the_forwards_that_wait_weigh_at_most_their_bound() {
        let sender = Sender::new(64);
        let mut receiver = sender.new_receiver();

        assert!(sender
            .send_message(forward(MAX_PENDING_FORWARD_BYTES - 10, LONG))
            .is_ok());
        assert!(sender.send_message(forward(10, LONG)).is_ok());
        assert_eq!(sender.hk_forward_bytes(), MAX_PENDING_FORWARD_BYTES);

        assert!(sender.send_message(forward(1, LONG)).is_err());
        assert_eq!(sender.hk_forwards_over_bound(), 1);
        assert_eq!(sender.hk_forward_bytes(), MAX_PENDING_FORWARD_BYTES);

        // Published messages that wait do not count against the forwards, and no published
        // message was held back.
        assert!(sender.send_message(publish(1_000, LONG)).is_ok());
        assert!(sender.send_message(forward(1, LONG)).is_err());
        assert_eq!(sender.hk_forwards_over_bound(), 2);
        assert_eq!(sender.hk_publishes_over_bound(), 0);

        // A handler takes the published message and the first forward.
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Publish { .. })
        ));
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Forward { .. })
        ));
        assert_eq!(sender.hk_forward_bytes(), 10);
        assert!(sender
            .send_message(forward(MAX_PENDING_FORWARD_BYTES - 10, LONG))
            .is_ok());
        assert!(sender.send_message(forward(1, LONG)).is_err());
        assert_eq!(sender.hk_forwards_over_bound(), 3);
    }

    /// The published messages that wait for a peer weigh at most their own bound: three
    /// messages of a third of it are queued, one byte more is not and is counted, forwards are
    /// queued as before, and there is room again once a handler has taken a published message.
    #[test]
    fn hk_the_publishes_that_wait_weigh_at_most_their_bound() {
        let sender = Sender::new(64);
        let mut receiver = sender.new_receiver();

        let third = MAX_PENDING_PUBLISH_BYTES / 3;
        for _ in 0..3 {
            assert!(sender.send_message(publish(third, LONG)).is_ok());
        }
        assert_eq!(sender.hk_publish_bytes(), MAX_PENDING_PUBLISH_BYTES);

        assert!(sender.send_message(publish(1, LONG)).is_err());
        assert_eq!(sender.hk_publishes_over_bound(), 1);
        assert_eq!(sender.hk_publish_bytes(), MAX_PENDING_PUBLISH_BYTES);
        // A message that is not queued is not in the count of published messages either.
        assert_eq!(sender.len.publish.load(Ordering::Relaxed), 3);

        // The forwards have their own bound.
        assert!(sender
            .send_message(forward(MAX_PENDING_FORWARD_BYTES, LONG))
            .is_ok());
        assert_eq!(sender.hk_forwards_over_bound(), 0);

        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Publish { .. })
        ));
        assert_eq!(sender.hk_publish_bytes(), MAX_PENDING_PUBLISH_BYTES - third);
        assert!(sender.send_message(publish(third, LONG)).is_ok());
        assert!(sender.send_message(publish(1, LONG)).is_err());
        assert_eq!(sender.hk_publishes_over_bound(), 2);
    }

    /// A message that finds no other message of its kind waiting is queued whatever its size,
    /// and the next one of its kind then waits for room.
    #[test]
    fn hk_the_first_message_of_its_kind_is_queued_whatever_its_size() {
        let sender = Sender::new(64);

        assert!(sender
            .send_message(forward(MAX_PENDING_FORWARD_BYTES + 1, LONG))
            .is_ok());
        assert!(sender.send_message(forward(1, LONG)).is_err());
        assert_eq!(sender.hk_forwards_over_bound(), 1);

        assert!(sender
            .send_message(publish(MAX_PENDING_PUBLISH_BYTES + 1, LONG))
            .is_ok());
        assert!(sender.send_message(publish(1, LONG)).is_err());
        assert_eq!(sender.hk_publishes_over_bound(), 1);
    }

    /// A forward that finds its queue full by the number of its entries does not count as
    /// waiting and leaves no weight behind.
    #[test]
    fn hk_a_forward_that_finds_its_queue_full_leaves_no_weight() {
        // Room for one entry in the queue of the forwards.
        let sender = Sender::new(2);
        let mut receiver = sender.new_receiver();

        assert!(sender.send_message(forward(5, LONG)).is_ok());
        assert!(sender.send_message(forward(6, LONG)).is_err());
        assert_eq!(sender.hk_forward_bytes(), 5);
        assert_eq!(sender.hk_forwards_over_bound(), 0);

        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Forward { .. })
        ));
        assert_eq!(sender.hk_forward_bytes(), 0);
        assert_eq!(sender.hk_stalled_since(), None);
    }

    /// A message that one receiver of a peer holds in hand counts as waiting, and when that
    /// receiver goes away with it, its weight goes too: what the other receiver of the peer
    /// can still take is weighed exactly, and once that is taken nothing waits.
    #[test]
    fn hk_a_receiver_that_goes_away_takes_the_weight_of_what_it_held() {
        let sender = Sender::new(64);
        let mut first = sender.new_receiver();
        let mut second = sender.new_receiver();

        assert!(sender.send_message(publish(100, LONG)).is_ok());
        assert!(sender.send_message(forward(50, LONG)).is_ok());
        assert!(sender.send_message(publish(7, LONG)).is_ok());

        // The first receiver looks at the head of both queues, as a handler does at each poll.
        let empty = std::future::poll_fn(|cx| Poll::Ready(first.poll_is_empty(cx))).now_or_never();
        assert_eq!(empty, Some(false));
        assert_eq!(sender.hk_publish_bytes(), 107);
        assert_eq!(sender.hk_forward_bytes(), 50);
        assert!(sender.hk_stalled_since().is_some());

        drop(first);
        assert_eq!(sender.hk_publish_bytes(), 7);
        assert_eq!(sender.hk_forward_bytes(), 0);
        assert!(sender.hk_stalled_since().is_some());

        assert!(matches!(
            take(&mut second),
            Some(RpcOut::Publish { .. })
        ));
        assert!(take(&mut second).is_none());
        assert_eq!(sender.hk_publish_bytes(), 0);
        assert_eq!(sender.hk_stalled_since(), None);
    }

    /// A message that is dropped past its timeout lowers the weight of what waits and is not
    /// taken: the measure of a peer that takes nothing stays where it was. The same holds for
    /// an entry that leaves the queue and is not handed to a stream.
    #[test]
    fn hk_a_message_dropped_past_its_timeout_lowers_the_weight_and_is_not_taken() {
        let sender = Sender::new(64);
        let mut receiver = sender.new_receiver();

        assert!(sender.send_message(publish(100, PAST)).is_ok());
        assert!(sender.send_message(publish(7, LONG)).is_ok());
        assert!(sender.send_message(forward(50, PAST)).is_ok());
        assert!(sender.send_message(forward(3, LONG)).is_ok());
        assert_eq!(sender.hk_publish_bytes(), 107);
        assert_eq!(sender.hk_forward_bytes(), 53);
        let since = sender.hk_stalled_since();
        assert!(since.is_some());

        // The head of each queue is past its timeout and is dropped, in either order.
        let mut publishes = 0;
        let mut forwards = 0;
        for _ in 0..2 {
            match drop_stale(&mut receiver) {
                Some(RpcOut::Publish { .. }) => publishes += 1,
                Some(RpcOut::Forward { .. }) => forwards += 1,
                other => panic!("a message past its timeout is dropped, got {other:?}"),
            }
        }
        assert_eq!((publishes, forwards), (1, 1));

        assert_eq!(sender.hk_publish_bytes(), 7);
        assert_eq!(sender.hk_forward_bytes(), 3);
        assert_eq!(sender.hk_taken(), 0);
        assert_eq!(sender.hk_stalled_since(), since);

        // An entry that leaves the queue and is not handed to a stream: the weight follows,
        // the measure stays.
        let left = receiver.next().now_or_never().flatten();
        assert!(matches!(left, Some(RpcOut::Publish { .. })));
        assert_eq!(sender.hk_publish_bytes(), 0);
        assert_eq!(sender.hk_taken(), 0);
        assert_eq!(sender.hk_stalled_since(), since);

        // The last message that waits is handed to a stream: nothing waits any more.
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Forward { .. })
        ));
        assert_eq!(sender.hk_forward_bytes(), 0);
        assert_eq!(sender.hk_taken(), 1);
        assert_eq!(sender.hk_stalled_since(), None);
    }

    /// The measure of a peer that takes nothing: it starts when the first published or
    /// forwarded message waits, stays while nothing is handed to a stream, starts anew with an
    /// entry that is handed to a stream, and ends when nothing waits. Control and gossip
    /// entries do not count as waiting.
    #[test]
    fn hk_the_measure_starts_with_the_first_message_that_waits_and_ends_with_a_take() {
        let sender = Sender::new(64);
        let mut receiver = sender.new_receiver();
        assert_eq!(sender.hk_stalled_since(), None);

        // A control entry and a gossip entry wait: no measure. They are taken: no measure.
        let topic = TopicHash::from_raw("test");
        assert!(sender.send_message(RpcOut::Subscribe(topic.clone())).is_ok());
        assert!(sender
            .send_message(RpcOut::IHave(IHave {
                topic_hash: topic,
                message_ids: Vec::new(),
            }))
            .is_ok());
        assert_eq!(sender.hk_stalled_since(), None);
        assert!(matches!(take(&mut receiver), Some(RpcOut::Subscribe(_))));
        assert!(matches!(take(&mut receiver), Some(RpcOut::IHave(_))));
        assert_eq!(sender.hk_taken(), 2);
        assert_eq!(sender.hk_stalled_since(), None);

        // The first published message that waits starts the measure.
        let before = Instant::now();
        assert!(sender.send_message(publish(10, LONG)).is_ok());
        let after = Instant::now();
        let first = sender
            .hk_stalled_since()
            .expect("a published message waits");
        assert!(before <= first && first <= after);

        // It stays while nothing is taken, whatever joins the queue.
        assert!(sender.send_message(publish(10, LONG)).is_ok());
        assert!(sender.send_message(forward(10, LONG)).is_ok());
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(sender.hk_stalled_since(), Some(first));

        // An entry is handed to a stream: the measure starts anew for what still waits.
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Publish { .. })
        ));
        let second = sender
            .hk_stalled_since()
            .expect("two messages still wait");
        assert!(second >= first + Duration::from_millis(5));

        // The rest is taken: nothing waits, no measure.
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Publish { .. })
        ));
        assert!(matches!(
            take(&mut receiver),
            Some(RpcOut::Forward { .. })
        ));
        assert_eq!(sender.hk_taken(), 5);
        assert_eq!(sender.hk_stalled_since(), None);

        // The next message that waits starts a measure of its own.
        assert!(sender.send_message(forward(1, LONG)).is_ok());
        let third = sender
            .hk_stalled_since()
            .expect("a forwarded message waits");
        assert!(third >= second);
    }
}
