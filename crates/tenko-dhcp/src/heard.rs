//! When this node last heard a DHCP request from the network of each scope, on or off
//! (`docs/dhcp.md` section 9.9): what a person who moves a network to Tenko looks at before
//! the scope is switched on.
//!
//! The image holds one cell per scope of either family. A request never makes a cell: the
//! server makes them when it takes an image ([`ConfigImage::adopt_heard`]), and a new image
//! takes the cell of a scope whose network is unchanged, so what was heard outlives a change
//! of the configuration and the switch of the scope. Nothing is stored: a restart begins at
//! [`HeardScope::since`].
//!
//! The engines note a request in one place each, after the relay gate and before the MAC
//! filter: a refused relay never gets there, and a denied device says as much about the way
//! here as another. Noting allocates nothing and waits for nothing: a relaxed load, and once a
//! second and scope a lock that is only tried. A host that forges the address of a trusted
//! relay can set a cell, and under Lab without a relay list any sender can: it is a hint, and
//! nothing decides on it.
//!
//! [`ConfigImage::adopt_heard`]: crate::image::ConfigImage::adopt_heard

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicI64, Ordering},
    },
};

use ipnet::IpNet;
use tenko_core::{PrefixId, Timestamp};

/// What the node heard from the network of one scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeardScope {
    /// The scope.
    pub scope: PrefixId,
    /// Its network.
    pub network: IpNet,
    /// Whether the image serves the scope.
    pub served: bool,
    /// Since when requests of the network are noted: the start of the role, or when the role
    /// took the scope or its new network.
    pub since: Timestamp,
    /// The last request noted; none since [`HeardScope::since`].
    pub last: Option<LastHeard>,
}

/// The last request noted from a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastHeard {
    /// When it reached the node.
    pub at: Timestamp,
    /// The relay that sent it here; none for one that came directly.
    pub relay: Option<IpAddr>,
}

/// What the workers write of one scope.
#[derive(Debug)]
struct Noted {
    /// The second of `last`; no second before the first note.
    second: AtomicI64,
    last: Mutex<Option<LastHeard>>,
}

#[derive(Debug, Clone)]
struct Cell {
    network: IpNet,
    since: Timestamp,
    noted: Arc<Noted>,
}

/// The cells of an image's scopes.
#[derive(Debug, Clone, Default)]
pub struct Heard {
    cells: BTreeMap<PrefixId, Cell>,
}

impl Heard {
    /// A cell for each of `scopes`: the one `previous` holds for the same scope and network,
    /// else a new one since `now`.
    pub fn of(
        scopes: impl Iterator<Item = (PrefixId, IpNet)>,
        previous: Option<&Self>,
        now: Timestamp,
    ) -> Self {
        let cells = scopes.map(|(scope, network)| {
            let kept = previous
                .and_then(|previous| previous.cells.get(&scope))
                .filter(|cell| cell.network == network);
            let cell = kept.cloned().unwrap_or_else(|| Cell {
                network,
                since: now,
                noted: Arc::new(Noted {
                    second: AtomicI64::new(i64::MIN),
                    last: Mutex::new(None),
                }),
            });
            (scope, cell)
        });
        Self {
            cells: cells.collect(),
        }
    }

    /// Notes at `now` a request of the network of `scope` that came through `relay` (none:
    /// directly) when `counts` says that it came the way a request of that network does, which
    /// is asked once a second. A request that finds the lock taken is not noted: the next is.
    pub fn note(
        &self,
        scope: PrefixId,
        relay: Option<IpAddr>,
        now: Timestamp,
        counts: impl FnOnce() -> bool,
    ) {
        let Some(cell) = self.cells.get(&scope) else {
            return;
        };
        let second = i64::try_from(now.unix_nanos().div_euclid(1_000_000_000)).unwrap_or(i64::MAX);
        // Not `<`: a clock that was set back must not hold the old time.
        if cell.noted.second.load(Ordering::Relaxed) == second || !counts() {
            return;
        }
        if let Ok(mut last) = cell.noted.last.try_lock() {
            *last = Some(LastHeard { at: now, relay });
            cell.noted.second.store(second, Ordering::Relaxed);
        }
    }

    /// What was heard of each scope, by network; `served` says whether the image serves it.
    pub fn report(&self, served: impl Fn(PrefixId) -> bool) -> Vec<HeardScope> {
        let mut out: Vec<HeardScope> = (self.cells.iter())
            .map(|(&scope, cell)| HeardScope {
                scope,
                network: cell.network,
                served: served(scope),
                since: cell.since,
                last: *(cell.noted.last.lock()).unwrap_or_else(PoisonError::into_inner),
            })
            .collect();
        out.sort_by_key(|heard| (heard.network, heard.scope));
        out
    }
}

#[cfg(test)]
mod tests {
    use tenko_core::testing::WAIT_LIMIT;

    use super::*;

    /// While the report holds the cell, a worker goes on without a note, and the next request
    /// of the same second is noted.
    #[test]
    fn a_note_does_not_wait_for_the_lock() {
        let (scope, now) = (PrefixId::generate(), Timestamp::now());
        let network = "192.0.2.0/24".parse().expect("a network");
        let heard = Heard::of([(scope, network)].into_iter(), None, now);
        let last = || heard.report(|_| true)[0].last;
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let _held = heard.cells[&scope].noted.last.lock().expect("the lock");
            threads.spawn(|| {
                heard.note(scope, None, now, || true);
                done.send(()).expect("the test waits");
            });
            assert!(ended.recv_timeout(WAIT_LIMIT).is_ok(), "the worker waited");
        });
        assert_eq!(last(), None);
        heard.note(scope, None, now, || true);
        assert_eq!(last().map(|last| last.at), Some(now));
    }
}
