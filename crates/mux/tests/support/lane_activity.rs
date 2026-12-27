//! Polls of joined healthy transfers, not runtime task counts or context switches.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};

pub(super) trait Observe: Clone + Send + 'static {
    fn observe<F: Future + Send>(self, joined: F) -> impl Future<Output = F::Output> + Send;
}

// The ordinary isolation and timing tests poll the original future directly.
impl Observe for () {
    fn observe<F: Future + Send>(self, joined: F) -> impl Future<Output = F::Output> + Send {
        joined
    }
}

#[derive(Default)]
struct Counts {
    polls: usize,
    pending_returns: usize,
    pending_peak: usize,
    wake_calls: usize,
    completed: usize,
    cancelled: usize,
    pending: usize,
}

#[derive(Clone, Default)]
pub(super) struct Activity(Arc<Mutex<Counts>>);

struct Forward {
    counts: Arc<Mutex<Counts>>,
    parent: Mutex<Option<Waker>>,
}

impl Wake for Forward {
    fn wake(self: Arc<Self>) {
        self.counts.lock().unwrap().wake_calls += 1;
        // A wake never changes the lane's last poll result. Forward outside
        // both locks, including when the child wakes itself during a poll.
        let parent = self.parent.lock().unwrap().clone();
        if let Some(parent) = parent {
            parent.wake();
        }
    }
}

// The future owns this guard. Copies of its waker may outlive cancellation.
struct Lane {
    relay: Arc<Forward>,
    pending: bool,
}

impl Drop for Lane {
    fn drop(&mut self) {
        self.relay.parent.lock().unwrap().take();
        if self.pending {
            let mut counts = self.relay.counts.lock().unwrap();
            counts.pending -= 1;
            counts.cancelled += 1;
        }
    }
}

impl Observe for Activity {
    async fn observe<F: Future + Send>(self, joined: F) -> F::Output {
        let mut joined = pin!(joined);
        let mut lane = Lane {
            relay: Arc::new(Forward {
                counts: Arc::clone(&self.0),
                parent: Mutex::new(None),
            }),
            pending: false,
        };
        let waker = Waker::from(Arc::clone(&lane.relay));
        poll_fn(|cx| {
            *lane.relay.parent.lock().unwrap() = Some(cx.waker().clone());
            let result = joined.as_mut().poll(&mut Context::from_waker(&waker));
            let mut counts = self.0.lock().unwrap();
            counts.polls += 1;
            if result.is_pending() {
                counts.pending_returns += 1;
                if !lane.pending {
                    counts.pending += 1;
                    counts.pending_peak = counts.pending_peak.max(counts.pending);
                }
            } else {
                counts.completed += 1;
                counts.pending -= usize::from(lane.pending);
            }
            lane.pending = result.is_pending();
            result
        })
        .await
    }
}

impl Activity {
    pub(super) fn report(&self, lanes: u8, healthy_bytes: usize, recovered_bytes: usize) {
        let c = self.0.lock().unwrap();
        assert_eq!(c.polls, c.pending_returns + c.completed);
        assert_eq!(c.completed, usize::from(lanes));
        assert!(c.pending_peak <= c.completed);
        assert_eq!((c.cancelled, c.pending), (0, 0));
        println!(
            "mux_lane_activity lanes={lanes} blocked=1 polls={} pending_returns={} \
             pending_peak={} wake_calls={} completed={} cancelled={} pending_final={} \
             healthy_bytes={healthy_bytes} recovered_bytes={recovered_bytes}",
            c.polls,
            c.pending_returns,
            c.pending_peak,
            c.wake_calls,
            c.completed,
            c.cancelled,
            c.pending
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::task::Poll;

    #[derive(Default)]
    struct Parent(AtomicUsize);

    impl Wake for Parent {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    #[test]
    fn two_wakes_one_pending_return() {
        let activity = Activity::default();
        let parent = Arc::new(Parent::default());
        let waker = Waker::from(Arc::clone(&parent));
        let mut cx = Context::from_waker(&waker);
        let mut first = true;
        let joined = poll_fn(|cx| {
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        });
        let mut lane = pin!(activity.clone().observe(joined));
        assert!(lane.as_mut().poll(&mut cx).is_pending());
        assert_eq!(parent.0.load(Relaxed), 2);
        assert_eq!(activity.0.lock().unwrap().pending, 1);
        assert!(lane.as_mut().poll(&mut cx).is_ready());
        let c = activity.0.lock().unwrap();
        assert_eq!((c.polls, c.pending_returns, c.wake_calls), (2, 1, 2));
        assert_eq!((c.pending, c.completed, c.cancelled), (0, 1, 0));
    }

    #[test]
    fn saved_waker_tracks_current_parent_and_detaches_on_cancel() {
        let activity = Activity::default();
        let parent = Arc::new(Parent::default());
        let waker = Waker::from(Arc::clone(&parent));
        let saved = Mutex::new(None);
        let joined = poll_fn(|cx| {
            saved
                .lock()
                .unwrap()
                .get_or_insert_with(|| cx.waker().clone());
            Poll::<()>::Pending
        });
        let mut lane = Box::pin(activity.clone().observe(joined));
        for current in [Waker::noop(), &waker] {
            assert!(lane
                .as_mut()
                .poll(&mut Context::from_waker(current))
                .is_pending());
        }
        let stale = saved.lock().unwrap().take().unwrap();
        stale.wake_by_ref();
        assert_eq!(parent.0.load(Relaxed), 1);
        drop(lane);
        stale.wake();
        assert_eq!(parent.0.load(Relaxed), 1);
        let c = activity.0.lock().unwrap();
        assert_eq!((c.pending_returns, c.pending_peak, c.pending), (2, 1, 0));
        assert_eq!((c.completed, c.cancelled, c.wake_calls), (0, 1, 2));
    }
}
