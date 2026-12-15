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

use std::{
    ops::Bound,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use tenko_core::{
    Principal, Revision, SystemComponent, Timestamp,
    codec::{encode_key, key::prefix_successor},
    migrate::tables::TAKEOVER_IMAGES,
};
use tenko_jobs::{JobState, tables::JOBS};
use tenko_store::{
    KeyRange, ReadConsistency, ReadView, ReadViewExt as _, Store, StoreError, WriteBatch,
};

use super::images::CHUNK_IMAGES;

/// Batches per tick.
const BATCHES: usize = 16;

/// Job prefixes one tick reads at most.
const PREFIXES: usize = 4_096;

/// The least time between two warn lines of a refused batch.
const WARN_EVERY: Duration = Duration::from_secs(60);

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
    /// Where the next tick starts reading the table.
    resume: Mutex<Bound<Bytes>>,
}

/// One batch's deletes, planned in one view: each image's key and the revision read.
struct Planned {
    deletes: Vec<(Bytes, Revision)>,
    /// Where the scan goes on after this batch.
    next: Bound<Bytes>,
    /// Whether the tick may plan another batch: false at the table's end (`next` is then
    /// the table's start) or when the tick has read its job prefixes.
    more: bool,
}

impl Sweeper {
    /// A sweeper over `store` that begins at the table's start and has not warned yet.
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            warned_at: Mutex::new(None),
            resume: Mutex::new(Bound::Unbounded),
        }
    }

    /// Runs one tick at `now` (the time the warn limit is counted on) and says what it did.
    /// A refused batch is dropped and ends the tick; the resume key stays at the refused
    /// batch's first key, so the next tick reads those images again in a new view.
    pub async fn tick(&self, now: Timestamp) -> Tick {
        let mut done = Tick::default();
        let mut at = self
            .resume
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut prefixes = 0;
        for _ in 0..BATCHES {
            let planned = match self.store.read(ReadConsistency::Linearizable).await {
                Ok(view) => plan(view.as_ref(), at.clone(), &mut prefixes),
                Err(error) => Err(error),
            };
            let Planned {
                deletes,
                next,
                more,
            } = match planned {
                Ok(planned) => planned,
                Err(error) => {
                    done.warned = self.warn(now, &error);
                    break;
                }
            };
            let Some((first, _)) = deletes.first() else {
                at = next;
                break;
            };
            let first = first.clone();
            let mut batch = WriteBatch::new(Principal::system(SystemComponent::Jobs), now);
            for (key, revision) in &deletes {
                let table = TAKEOVER_IMAGES.name().clone();
                batch.expect_version(table.clone(), key.clone(), Some(*revision));
                batch.delete(table, key.clone());
            }
            if let Err(error) = self.store.propose(batch).await {
                at = Bound::Included(first);
                done.dropped = true;
                done.warned = self.warn(now, &error);
                break;
            }
            done.deleted += deletes.len();
            at = next;
            if !more {
                break;
            }
        }
        *self.resume.lock().unwrap_or_else(PoisonError::into_inner) = at;
        done
    }

    /// Logs `error` unless the last line is younger than [`WARN_EVERY`]; whether it logged.
    fn warn(&self, now: Timestamp, error: &StoreError) -> bool {
        let mut warned_at = self
            .warned_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let due = warned_at
            .and_then(|last| last.checked_add(WARN_EVERY))
            .is_none_or(|next| now >= next);
        if due {
            *warned_at = Some(now);
            tracing::warn!(%error, "the sweep of the takeover images stopped; the next tick tries again");
        }
        due
    }
}

/// Plans one batch in `view` from `at`: skips the whole prefix of a job whose record is not
/// `Succeeded` or is missing, and takes up to [`CHUNK_IMAGES`] images of succeeded jobs, each
/// with the revision read here. Each job prefix read counts on `prefixes`.
fn plan(
    view: &dyn ReadView,
    mut at: Bound<Bytes>,
    prefixes: &mut usize,
) -> Result<Planned, StoreError> {
    let table = TAKEOVER_IMAGES.name();
    let mut deletes = Vec::new();
    loop {
        if deletes.len() == CHUNK_IMAGES || *prefixes == PREFIXES {
            let more = deletes.len() == CHUNK_IMAGES;
            return Ok(Planned {
                deletes,
                next: at,
                more,
            });
        }
        let from = KeyRange {
            start: at.clone(),
            end: Bound::Unbounded,
        };
        let Some((key, _)) = view.scan(table, from, 1, false)?.into_iter().next() else {
            return Ok(Planned {
                deletes,
                next: Bound::Unbounded,
                more: false,
            });
        };
        *prefixes += 1;
        let (job, ..) = TAKEOVER_IMAGES.decode_key(&key)?;
        // The first key after every image of the job; none past the table's end.
        let end = prefix_successor(&encode_key(&(job,))).map(Bytes::from);
        let after = end.clone().map_or(Bound::Unbounded, Bound::Included);
        let succeeded = (view.get_typed(&JOBS, &job)?)
            .is_some_and(|(record, _)| record.state == JobState::Succeeded);
        if !succeeded {
            if end.is_none() {
                return Ok(Planned {
                    deletes,
                    next: Bound::Unbounded,
                    more: false,
                });
            }
            at = after;
            continue;
        }
        let want = CHUNK_IMAGES - deletes.len();
        let range = KeyRange {
            start: Bound::Included(key),
            end: end.clone().map_or(Bound::Unbounded, Bound::Excluded),
        };
        let rows = view.scan(table, range, want, false)?;
        at = match rows.last() {
            Some((last, _)) if rows.len() == want => Bound::Excluded(last.clone()),
            _ => after,
        };
        deletes.extend(rows.into_iter().map(|(key, row)| (key, row.revision)));
        if end.is_none() && deletes.len() < CHUNK_IMAGES {
            return Ok(Planned {
                deletes,
                next: Bound::Unbounded,
                more: false,
            });
        }
    }
}
