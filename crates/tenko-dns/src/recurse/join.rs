//! The join table (recursion plan section 2.1): identical client queries in flight (the
//! same name, type, class and view: the answer cache's key) share one resolution, so that a
//! burst of one name costs one resolution and an attacker cannot have many identical
//! queries outstanding at once (the birthday attack on outstanding queries). It lives on
//! the runtime: the worker hands queries over as before and never sees it.
//!
//! A resolution's result is shared, its leader's stop is not: when the leader ends on a
//! limit of its own (the `shared` test of [`Joins::run`] says no) or is dropped, the key
//! stays in the table and the lead passes to the waiter of the highest rank (the first in
//! line among equals), which resolves under its own limits while the rest wait on it. So no
//! query leads in between, one resolution of a key is in flight at a time, and a stop starts
//! one new resolution, not one per waiter. The engine ranks by what a waiter has left to
//! resolve with: the one whose clock ends last, so a stop of a leader by its own clock means
//! every waiter that was in line has as little time or less.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::sync::oneshot;

/// What a waiter gets: the shared outcome or the lead.
enum Turn<T, R: Ord> {
    Done(Arc<T>),
    Lead(Lead<T, R>),
}

/// The resolutions in flight by key, each with the line of queries waiting for it, in the
/// order they came, with their ranks.
type Waiting<T, R> = HashMap<Box<[u8]>, Vec<(R, oneshot::Sender<Turn<T, R>>)>>;

fn lock<T, R: Ord>(waiting: &Mutex<Waiting<T, R>>) -> MutexGuard<'_, Waiting<T, R>> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The table; `T` is the shared outcome, `R` the rank that decides who takes over a lead.
pub struct Joins<T, R: Ord> {
    waiting: Arc<Mutex<Waiting<T, R>>>,
}

impl<T, R: Ord> std::fmt::Debug for Joins<T, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Joins")
            .field("in_flight", &self.len())
            .finish()
    }
}

impl<T, R: Ord> Default for Joins<T, R> {
    fn default() -> Self {
        Self {
            waiting: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// The lead of a key. Dropped without [`Lead::share`] (a stop of the leader's own, a
/// dropped task, a waiter that left with the lead unread), it passes to the waiter still in
/// line of the highest rank, or takes the key out of the table when the line is empty.
struct Lead<T, R: Ord> {
    waiting: Arc<Mutex<Waiting<T, R>>>,
    key: Box<[u8]>,
    held: bool,
}

impl<T, R: Ord> Lead<T, R> {
    /// Gives `outcome` to every waiter and takes the key out of the table.
    fn share(mut self, outcome: &Arc<T>) {
        self.held = false;
        let line = lock(&self.waiting).remove(&self.key).unwrap_or_default();
        for (_, waiter) in line {
            let _ = waiter.send(Turn::Done(Arc::clone(outcome)));
        }
    }
}

impl<T, R: Ord> Drop for Lead<T, R> {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let mut waiting = lock(&self.waiting);
        loop {
            let Some((_, next)) = waiting.get_mut(&self.key).and_then(|line| {
                // `max_by` keeps the last of equals: over the line reversed, the first in it.
                let at = (0..line.len())
                    .rev()
                    .max_by(|a, b| line[*a].0.cmp(&line[*b].0))?;
                Some(line.remove(at))
            }) else {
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

impl<T, R: Ord> Joins<T, R> {
    /// Queries in flight.
    pub fn len(&self) -> usize {
        lock(&self.waiting).len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Runs `resolve` for `key`, or waits in line for the resolution of `key` in flight with
    /// `rank`. An outcome that `shared` accepts goes to every waiter; any other is the
    /// leader's alone, and the lead passes on. Returns the outcome and whether this query
    /// waited in line (also when the lead then passed to it).
    pub async fn run<F>(
        &self,
        key: &[u8],
        rank: R,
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
                line.push((rank, sender));
                Some(receiver)
            } else {
                waiting.insert(key.into(), Vec::new());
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
                // A sender leaves the line only to be sent to, and a lead in flight holds the
                // table.
                Err(_) => unreachable!("a waiter's sender is dropped unsent"),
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
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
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
                        0,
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
        while lock(&joins.waiting).get(&b"key"[..]).map_or(0, Vec::len) < 7 {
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
    async fn in_line(joins: &Joins<u32, u32>, waiters: usize) {
        while lock(&joins.waiting).get(&b"key"[..]).map_or(0, Vec::len) < waiters {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_dropped_leader_passes_the_lead_to_the_first_waiter() {
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
        let leader = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move {
                joins
                    .run(b"key", 0, std::future::pending::<u32>, |_| true)
                    .await
            })
        };
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        let waiter = |outcome: u32| {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move {
                joins
                    .run(b"key", 0, || async move { outcome }, |_| true)
                    .await
            })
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
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
        let (release, released) = tokio::sync::watch::channel(false);
        let query = |outcome: u32| {
            let joins = Arc::clone(&joins);
            let mut released = released.clone();
            tokio::spawn(async move {
                joins
                    .run(
                        b"key",
                        0,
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
    #[tokio::test]
    async fn a_lead_sent_to_a_waiter_that_then_left_passes_on() {
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
        let (release, released) = tokio::sync::watch::channel(false);
        let leader = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move {
                joins
                    .run(
                        b"key",
                        0,
                        || async move {
                            let mut released = released;
                            let _ = released.wait_for(|go| *go).await;
                            1
                        },
                        |_| false,
                    )
                    .await
            })
        };
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        // A waiter polled once, so it stands in line, and then never again: the lead goes
        // into its channel unread and is dropped with it.
        let mut gone = Box::pin({
            let joins = Arc::clone(&joins);
            async move { joins.run(b"key", 0, || async { 6 }, |_| true).await }
        });
        assert!(futures::poll!(gone.as_mut()).is_pending());
        let next = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move { joins.run(b"key", 0, || async { 8 }, |_| true).await })
        };
        in_line(&joins, 2).await;
        let _ = release.send(true);
        assert_eq!(*leader.await.expect("leader").0, 1);
        wait_line(&joins, 1).await;
        drop(gone);
        let next = next.await.expect("next");
        assert_eq!((*next.0, next.1), (8, true));
        assert!(joins.is_empty());
    }

    #[tokio::test]
    async fn a_leader_that_panics_passes_the_lead_on() {
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
        let (release, released) = tokio::sync::watch::channel(false);
        let leader = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move {
                joins
                    .run(
                        b"key",
                        0,
                        || async move {
                            let mut released = released;
                            let _ = released.wait_for(|go| *go).await;
                            panic!("the resolution panics")
                        },
                        |_| true,
                    )
                    .await
            })
        };
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        let waiter = {
            let joins = Arc::clone(&joins);
            tokio::spawn(async move { joins.run(b"key", 0, || async { 7 }, |_| true).await })
        };
        in_line(&joins, 1).await;
        let _ = release.send(true);
        assert!(leader.await.is_err_and(|error| error.is_panic()));
        let waiter = waiter.await.expect("waiter");
        assert_eq!((*waiter.0, waiter.1), (7, true));
        assert!(joins.is_empty());
    }

    /// Waits until the line of `key` is down to `waiters`.
    async fn wait_line(joins: &Joins<u32, u32>, waiters: usize) {
        while lock(&joins.waiting).get(&b"key"[..]).map_or(0, Vec::len) > waiters {
            tokio::task::yield_now().await;
        }
    }

    /// The answer, shared; a stop of a leader's own is any other outcome.
    const ANSWER: u32 = 0;

    /// A leader whose clock ends at `first` stops; `line` waits on it, each waiter ranked by
    /// the time its own clock ends, in the order they came. A resolution needs `needs` from
    /// its hand-off: a leader with less time left stops at the end of its clock, and the time
    /// goes on from there (a logical clock, no wall time). Returns the resolutions run and
    /// each waiter's outcome.
    async fn chain(first: u32, line: &[u32], needs: u32) -> (u32, Vec<u32>) {
        let joins: Arc<Joins<u32, u32>> = Arc::new(Joins::default());
        let now = Arc::new(AtomicU32::new(first));
        let runs = Arc::new(AtomicU32::new(0));
        let (release, released) = tokio::sync::watch::channel(false);
        let query = |ends: u32, released: Option<tokio::sync::watch::Receiver<bool>>| {
            let (joins, now, runs) = (Arc::clone(&joins), Arc::clone(&now), Arc::clone(&runs));
            tokio::spawn(async move {
                let resolve = || async move {
                    runs.fetch_add(1, Ordering::Relaxed);
                    if let Some(mut released) = released {
                        let _ = released.wait_for(|go| *go).await;
                    }
                    let start = now.load(Ordering::Relaxed);
                    if ends.saturating_sub(start) >= needs {
                        now.store(start + needs, Ordering::Relaxed);
                        ANSWER
                    } else {
                        now.store(ends.max(start), Ordering::Relaxed);
                        1
                    }
                };
                *joins
                    .run(b"key", ends, resolve, |outcome| *outcome == ANSWER)
                    .await
                    .0
            })
        };
        let leader = query(first, Some(released));
        while joins.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut waiters = Vec::new();
        for (at, ends) in line.iter().enumerate() {
            waiters.push(query(*ends, None));
            in_line(&joins, at + 1).await;
        }
        let _ = release.send(true);
        assert_ne!(leader.await.expect("leader"), ANSWER, "the leader stops");
        let mut outcomes = Vec::new();
        for waiter in waiters {
            outcomes.push(waiter.await.expect("waiter"));
        }
        assert!(joins.is_empty());
        (runs.load(Ordering::Relaxed), outcomes)
    }

    #[tokio::test]
    async fn a_steady_stream_of_equal_clocks_ends_the_chain_at_the_first_hand_over() {
        // 50 queries a second (one each 20 ms), a clock of 2 s each, an answer that takes
        // 1 s: the queries of the last 2 s wait on a leader whose clock ends now (2,000).
        let line: Vec<u32> = (1..=100).map(|n| n * 20 + 2_000).collect();
        let (runs, outcomes) = chain(2_000, &line, 1_000).await;
        assert_eq!(runs, 2, "the stopped leader and the newest query");
        assert!(
            outcomes.iter().all(|outcome| *outcome == ANSWER),
            "{outcomes:?}"
        );
    }

    #[tokio::test]
    async fn attackers_spaced_closer_than_the_answer_never_starve_the_client_between_them() {
        // Full clocks of 2 s, one each 500 ms against an answer of 1 s; the client came at
        // 1,200 between two of them.
        let line = [2_500, 3_000, 3_200, 3_500, 4_000];
        let (runs, outcomes) = chain(2_000, &line, 1_000).await;
        assert_eq!(runs, 2);
        assert_eq!(outcomes[2], ANSWER, "the client: {outcomes:?}");
    }

    #[tokio::test]
    async fn a_fetch_with_a_shorter_clock_last_in_line_does_not_take_the_lead() {
        // Two clients, then a validator fetch whose client query has 300 ms left.
        let (runs, outcomes) = chain(2_000, &[3_000, 3_500, 2_200], 1_000).await;
        assert_eq!(runs, 2);
        assert_eq!(outcomes, [ANSWER; 3]);
    }
}
