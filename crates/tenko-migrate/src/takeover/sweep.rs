//! The sweep of `migrate.takeover_images`: the before-images of a takeover job are read by
//! nothing once the job has succeeded, so a timer deletes them, and only them.
//!
//! One [`Sweeper::tick`] scans the table from the sweeper's resume key, skips the whole
//! prefix of a job whose record is not `Succeeded` (or is missing), and deletes the images of
//! succeeded jobs in at most 16 batches of at most
//! [`CHUNK_IMAGES`](super::images::CHUNK_IMAGES) deletes. A tick reads at most 4 096 job
//! prefixes, then stops and keeps its position. At the table's end the key wraps to the start.
//!
//! The resume key lives in memory only: no cursor is stored, and a new sweeper (a restart)
//! begins at the table's start.

use std::sync::{Arc, Mutex};

use tenko_core::Timestamp;
use tenko_store::Store;

/// What one tick did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tick {
    /// The images the tick's landed batches deleted.
    pub deleted: usize,
    /// Whether the store refused a batch; the tick wrote nothing after it.
    pub dropped: bool,
    /// Whether this tick logged the warn line of a refused batch (at most once per 60 s).
    pub warned: bool,
}

/// Deletes the images of succeeded takeover jobs, one tick at a time, from an in-memory
/// resume key (none at first: the table's start).
pub struct Sweeper {
    store: Arc<dyn Store>,
    /// When the warn line of a refused batch was last logged.
    warned_at: Mutex<Option<Timestamp>>,
}

impl Sweeper {
    /// A sweeper over `store` that begins at the table's start and has not warned yet.
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            warned_at: Mutex::new(None),
        }
    }

    /// Runs one tick at `now` (the time the warn limit is counted on) and says what it did.
    /// A refused batch is dropped and ends the tick; the resume key stays at the refused
    /// batch's first key, so the next tick reads those images again in a new view.
    pub async fn tick(&self, now: Timestamp) -> Tick {
        let _ = (&self.store, &self.warned_at, now);
        // The contract's tests run against this body first: it deletes nothing.
        tokio::task::yield_now().await;
        Tick::default()
    }
}
