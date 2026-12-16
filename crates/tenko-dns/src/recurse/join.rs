//! The join table (recursion plan section 2.1): identical queries in flight (the same name,
//! type, class and view: the answer cache's key) share one resolution, so that a burst of
//! one name costs one resolution and an attacker cannot have many identical queries
//! outstanding at once (the birthday attack on outstanding queries). It lives on the
//! runtime: the worker hands queries over as before and never sees it.
//!
//! A shared resolution belongs to the node, not to a client: it runs in a task of its own
//! (a *run*), and every query of its key subscribes to it, the one that started it as well.
//! A query waits for the run's result or for the end of its own clock, never for another
//! query's; the run goes on when every query left, to its result or its own clock. A run
//! that ends in any way (a result, a panic, an abort, the runtime's stop) takes its key out
//! of the table, so one run of a key is in flight at a time and none outlives its task.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::sync::watch;

/// A run's result as its subscribers see it: `None` until it is there.
type Subscription<T> = watch::Receiver<Option<Arc<T>>>;

type Table<T> = HashMap<Box<[u8]>, Subscription<T>>;

fn lock<T>(table: &Mutex<Table<T>>) -> MutexGuard<'_, Table<T>> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The table of runs in flight by key; `T` is a run's result.
pub struct Runs<T> {
    table: Arc<Mutex<Table<T>>>,
}

impl<T> std::fmt::Debug for Runs<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runs")
            .field("in_flight", &self.len())
            .finish()
    }
}

impl<T> Default for Runs<T> {
    fn default() -> Self {
        Self {
            table: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Takes a run's key out of the table when its task ends in any way.
struct Ended<T> {
    table: Arc<Mutex<Table<T>>>,
    key: Box<[u8]>,
}

impl<T> Drop for Ended<T> {
    fn drop(&mut self) {
        lock(&self.table).remove(&self.key);
    }
}

/// A subscription to a run, and whether the run was in flight before (joined).
pub struct Entered<T> {
    subscription: Subscription<T>,
    /// Whether the query subscribed to a run another query started.
    pub joined: bool,
}

impl<T> Entered<T> {
    /// The run's result; `None` when the run ended without one (a panic, an abort).
    pub async fn result(mut self) -> Option<Arc<T>> {
        self.subscription
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|result| result.clone())
    }
}

impl<T> Runs<T> {
    /// Runs in flight.
    pub fn len(&self) -> usize {
        lock(&self.table).len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: Send + Sync + 'static> Runs<T> {
    /// Subscribes to the run of `key` in flight; else starts the run `start` gives in a task
    /// of its own and subscribes to it; `None` when there is none and `start` gives none.
    /// `start` is called under the table's lock: it must not wait. The task is spawned after
    /// the lock is released: a runtime that is stopping drops it at once, and its end takes
    /// the same lock.
    pub fn enter<F>(&self, key: &[u8], start: impl FnOnce() -> Option<F>) -> Option<Entered<T>>
    where
        F: Future<Output = T> + Send + 'static,
    {
        let mut table = lock(&self.table);
        if let Some(subscription) = table.get(key) {
            return Some(Entered {
                subscription: subscription.clone(),
                joined: true,
            });
        }
        let run = start()?;
        let (result, subscription) = watch::channel(None);
        table.insert(key.into(), subscription.clone());
        let ended = Ended {
            table: Arc::clone(&self.table),
            key: key.into(),
        };
        drop(table);
        tokio::spawn(async move {
            let _ended = ended;
            result.send_replace(Some(Arc::new(run.await)));
        });
        Some(Entered {
            subscription,
            joined: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Waits until the table holds `count` runs.
    async fn in_flight(runs: &Runs<u32>, count: usize) {
        tenko_core::testing::wait_until_async("the runs in flight", async || runs.len() == count)
            .await;
    }

    #[tokio::test]
    async fn identical_queries_share_one_run() {
        let runs: Arc<Runs<u32>> = Arc::new(Runs::default());
        let started = Arc::new(AtomicU32::new(0));
        let (release, released) = watch::channel(false);
        let mut entered = Vec::new();
        for _ in 0..8 {
            let (started, mut released) = (Arc::clone(&started), released.clone());
            entered.push(runs.enter(b"key", || {
                Some(async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    let _ = released.wait_for(|go| *go).await;
                    42
                })
            }));
        }
        let _ = release.send(true);
        let mut joined = 0;
        for entered in entered {
            let entered = entered.expect("entered");
            joined += usize::from(entered.joined);
            assert_eq!(entered.result().await.as_deref(), Some(&42));
        }
        assert_eq!((started.load(Ordering::Relaxed), joined), (1, 7));
        in_flight(&runs, 0).await;
    }

    #[tokio::test]
    async fn a_run_goes_on_when_its_starter_left_and_answers_a_late_query() {
        let runs: Arc<Runs<u32>> = Arc::new(Runs::default());
        let (release, released) = watch::channel(false);
        let starter = runs
            .enter(b"key", || {
                let mut released = released;
                Some(async move {
                    let _ = released.wait_for(|go| *go).await;
                    7
                })
            })
            .expect("started");
        drop(starter);
        let late = runs
            .enter(b"key", || Some(async { 8 }))
            .expect("subscribed");
        assert!(late.joined);
        let _ = release.send(true);
        assert_eq!(late.result().await.as_deref(), Some(&7));
        in_flight(&runs, 0).await;
    }

    #[tokio::test]
    async fn a_query_that_cannot_start_and_finds_no_run_gets_none() {
        let runs: Runs<u32> = Runs::default();
        assert!(
            runs.enter(b"key", || None::<std::future::Ready<u32>>)
                .is_none()
        );
        assert!(runs.is_empty());
    }

    #[tokio::test]
    async fn a_run_that_panics_takes_its_key_out_and_its_subscribers_get_none() {
        let runs: Arc<Runs<u32>> = Arc::new(Runs::default());
        let (release, released) = watch::channel(false);
        let entered = runs
            .enter(b"key", || {
                let mut released = released;
                Some(async move {
                    let _ = released.wait_for(|go| *go).await;
                    panic!("the run panics")
                })
            })
            .expect("started");
        let _ = release.send(true);
        assert_eq!(entered.result().await, None);
        in_flight(&runs, 0).await;
        let next = runs.enter(b"key", || Some(async { 9 })).expect("started");
        assert!(!next.joined, "a new run");
        assert_eq!(next.result().await.as_deref(), Some(&9));
    }

    #[test]
    fn a_run_the_runtime_s_stop_drops_takes_its_key_out() {
        let runs: Runs<u32> = Runs::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let entered = runtime.block_on(async {
            runs.enter(b"key", || Some(std::future::pending::<u32>()))
                .expect("started")
        });
        assert_eq!(runs.len(), 1);
        drop(runtime);
        assert!(runs.is_empty());
        let after = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        assert_eq!(after.block_on(entered.result()), None);
    }

    #[test]
    fn a_run_started_while_the_runtime_stops_ends_and_takes_its_key_out() {
        // The runtime's stop drops a task whose drop starts a run: the stopping runtime drops
        // the new run's task at once, on the same thread.
        struct StartsOnDrop(Arc<Runs<u32>>);
        impl Drop for StartsOnDrop {
            fn drop(&mut self) {
                let _ = self.0.enter(b"key", || Some(async { 5 }));
            }
        }
        let runs: Arc<Runs<u32>> = Arc::new(Runs::default());
        let starts = StartsOnDrop(Arc::clone(&runs));
        let (stopped, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime");
            runtime.spawn(async move {
                let _starts = starts;
                std::future::pending::<()>().await;
            });
            drop(runtime);
            let _ = stopped.send(());
        });
        ended
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the runtime's stop ends");
        assert!(runs.is_empty());
    }
}
