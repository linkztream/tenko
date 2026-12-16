//! The join table (recursion plan section 2.1): identical client queries in flight (the
//! same name, type, class and view: the answer cache's key) share one resolution, so that a
//! burst of one name costs one resolution and an attacker cannot have many identical
//! queries outstanding at once (the birthday attack on outstanding queries). It lives on
//! the runtime: the worker hands queries over as before and never sees it.
//!
//! A resolution's result is shared, its leader's stop is not: when the leader ends on a
//! limit of its own (the `shared` test of [`Joins::run`] says no) or is dropped, the key
//! stays in the table and the lead passes to the first waiter in line, which resolves under
//! its own limits while the rest wait on it. So no query leads in between, one resolution
//! of a key is in flight at a time, and a stop starts one new resolution, not one per
//! waiter.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::sync::oneshot;

/// What a waiter gets: the shared outcome or the lead.
enum Turn<T> {
    Done(Arc<T>),
    Lead(Lead<T>),
}

/// The resolutions in flight by key, each with the line of queries waiting for it.
type Waiting<T> = HashMap<Box<[u8]>, VecDeque<oneshot::Sender<Turn<T>>>>;

fn lock<T>(waiting: &Mutex<Waiting<T>>) -> MutexGuard<'_, Waiting<T>> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The table; `T` is the shared outcome.
pub struct Joins<T> {
    waiting: Arc<Mutex<Waiting<T>>>,
}

impl<T> std::fmt::Debug for Joins<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Joins")
            .field("in_flight", &self.len())
            .finish()
    }
}

impl<T> Default for Joins<T> {
    fn default() -> Self {
        Self {
            waiting: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// The lead of a key. Dropped without [`Lead::share`] (a stop of the leader's own, a
/// dropped task, a waiter that left with the lead unread), it passes to the next waiter
/// still in line, or takes the key out of the table when the line is empty.
struct Lead<T> {
    waiting: Arc<Mutex<Waiting<T>>>,
    key: Box<[u8]>,
    held: bool,
}

impl<T> Lead<T> {
    /// Gives `outcome` to every waiter and takes the key out of the table.
    fn share(mut self, outcome: &Arc<T>) {
        self.held = false;
        let line = lock(&self.waiting).remove(&self.key).unwrap_or_default();
        for waiter in line {
            let _ = waiter.send(Turn::Done(Arc::clone(outcome)));
        }
    }
}

impl<T> Drop for Lead<T> {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let mut waiting = lock(&self.waiting);
        loop {
            let Some(next) = waiting.get_mut(&self.key).and_then(VecDeque::pop_front) else {
                waiting.remove(&self.key);
                return;
            };
            let lead = Lead {
                waiting: Arc::clone(&self.waiting),
                key: self.key.clone(),
                held: true,
            };
            // A waiter that left the line gives the lead back: the next one gets it.
            match next.send(Turn::Lead(lead)) {
                Ok(()) => return,
                Err(Turn::Lead(mut lead)) => lead.held = false,
                Err(Turn::Done(_)) => {}
            }
        }
    }
}

impl<T> Joins<T> {
    /// Queries in flight.
    pub fn len(&self) -> usize {
        lock(&self.waiting).len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Runs `resolve` for `key`, or waits in line for the resolution of `key` in flight.
    /// An outcome that `shared` accepts goes to every waiter; any other is the leader's
    /// alone, and the lead passes on. Returns the outcome and whether this query waited in
    /// line (also when the lead then passed to it).
    pub async fn run<F>(
        &self,
        key: &[u8],
        resolve: impl FnOnce() -> F,
        shared: impl FnOnce(&T) -> bool,
    ) -> (Arc<T>, bool)
    where
        F: Future<Output = T>,
    {
        let receiver = {
            let mut waiting = lock(&self.waiting);
            if let Some(line) = waiting.get_mut(key) {
                let (sender, receiver) = oneshot::channel();
                line.push_back(sender);
                Some(receiver)
            } else {
                waiting.insert(key.into(), VecDeque::new());
                None
            }
        };
        let joined = receiver.is_some();
        let lead = match receiver {
            None => Lead {
                waiting: Arc::clone(&self.waiting),
                key: key.into(),
                held: true,
            },
            Some(receiver) => match receiver.await {
                Ok(Turn::Done(outcome)) => return (outcome, true),
                Ok(Turn::Lead(lead)) => lead,
                // The table is gone: resolve without it.
                Err(_) => return (Arc::new(resolve().await), false),
            },
        };
        let outcome = Arc::new(resolve().await);
        if shared(&outcome) {
            lead.share(&outcome);
        }
        (outcome, joined)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[tokio::test]
    async fn identical_queries_share_one_resolution() {
        let joins: Arc<Joins<u32>> = Arc::new(Joins::default());
        let runs = Arc::new(AtomicU32::new(0));
        let (release, released) = tokio::sync::watch::channel(false);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let joins = Arc::clone(&joins);
            let runs = Arc::clone(&runs);
            let mut released = released.clone();
            tasks.push(tokio::spawn(async move {
                joins
                    .run(
                        b"key",
                        || async move {
                            runs.fetch_add(1, Ordering::Relaxed);
                            let _ = released.wait_for(|go| *go).await;
                            42
                        },
                        |_| true,
                    )
                    .await
            }));
        }
        while lock(&joins.waiting)
            .get(&b"key"[..])
            .map_or(0, VecDeque::len)
            < 7
        {
            tokio::task::yield_now().await;
        }
        let _ = release.send(true);
        let mut joined = 0;
        for task in tasks {
            let (outcome, was_joined) = task.await.expect("task");
            assert_eq!(*outcome, 42);
            joined += usize::from(was_joined);
        }
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        assert_eq!(joined, 7);
        assert!(joins.is_empty());
    }

    /// Waits until `waiters` wait in the line of `key`.
    async fn in_line(joins: &Joins<u32>, waiters: usize) {
        while lock(&joins.waiting)
            .get(&b"key"[..])
            .map_or(0, VecDeque::len)
            < waiters
        {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_dropped_leader_passes_the_lead_to_the_first_waiter() {
        let joins: Arc<Joins<u32>> = Arc::new(Joins::default());
        let leader = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move {
                joins
                    .run(b"key", std::future::pending::<u32>, |_| true)
                    .await
            })
        };
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        let waiter = |outcome: u32| {
            let joins = Arc::clone(&joins);
            tokio::spawn(
                async move { joins.run(b"key", || async move { outcome }, |_| true).await },
            )
        };
        // The first in line leaves it (its clock ended) before the lead comes.
        let (gone, first, second) = (waiter(6), waiter(7), waiter(8));
        in_line(&joins, 3).await;
        gone.abort();
        assert!(gone.await.is_err_and(|error| error.is_cancelled()));
        leader.abort();
        let first = first.await.expect("first");
        let second = second.await.expect("second");
        assert_eq!((*first.0, first.1), (7, true));
        assert_eq!(
            (*second.0, second.1),
            (7, true),
            "the second shares the first's"
        );
        assert!(joins.is_empty());
    }

    #[tokio::test]
    async fn a_stop_of_the_leader_s_own_is_not_shared() {
        // Odd outcomes are a leader's own stop; the line resolves in turn until one is shared.
        let joins: Arc<Joins<u32>> = Arc::new(Joins::default());
        let (release, released) = tokio::sync::watch::channel(false);
        let query = |outcome: u32| {
            let joins = Arc::clone(&joins);
            let mut released = released.clone();
            tokio::spawn(async move {
                joins
                    .run(
                        b"key",
                        || async move {
                            let _ = released.wait_for(|go| *go).await;
                            outcome
                        },
                        |outcome| outcome % 2 == 0,
                    )
                    .await
            })
        };
        let leader = query(1);
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        let line = [query(3), query(4), query(6)];
        in_line(&joins, 3).await;
        let _ = release.send(true);
        assert_eq!(*leader.await.expect("leader").0, 1);
        let mut outcomes = Vec::new();
        for waiter in line {
            outcomes.push(*waiter.await.expect("waiter").0);
        }
        assert_eq!(
            outcomes,
            [3, 4, 4],
            "its own stop, its own answer, the shared one"
        );
        assert!(joins.is_empty());
    }
}
