//! The options a full reply leaves out: a configured option without room in the size the
//! client accepts is left out whole, and the administrator is told
//! (`docs/dhcp.md` section 9.5).
//!
//! The engines note the codes in a [`CodeList`] of the worker's buffers while they write a
//! reply. A reply that left any out counts them in [`LEFT_OUT`] and hands them to the node's
//! [`LeftOutLog`], under one lock that is never waited for; every other reply pays one
//! comparison. The log keeps [`MAX_LOGGED`] options, holds nothing a client chose but which of
//! the configured codes it asked for, and starts empty with the role. The health row
//! [`FINDING`] names its first entries.

use std::{
    collections::BTreeMap,
    mem,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use tenko_core::{PrefixId, Timestamp, metrics::CounterVec};
use tenko_ipam::net::Family;

use crate::{
    limits::{MAX_LOGGED, NAMED, gives_way},
    metrics as families,
    relay::RelayWarning,
    v4::{DEFAULT_MAX_LEN, code},
};

/// The health row once a reply left an option out.
pub const FINDING: &str = "dhcp.options.left_out";

/// `tenko_dhcp_options_left_out_total{family}`, in the order of [`Family`].
pub static LEFT_OUT: CounterVec =
    CounterVec::fixed(families::OPTIONS_LEFT_OUT, &[&["v4"], &["v6"]]);

/// Option codes of one reply: the first `N`, and how many there were.
#[derive(Debug, Clone)]
pub struct CodeList<const N: usize> {
    codes: [u16; N],
    total: usize,
}

impl<const N: usize> CodeList<N> {
    /// An empty list.
    pub const fn new() -> Self {
        Self {
            codes: [0; N],
            total: 0,
        }
    }

    /// Empties the list for the next reply.
    pub fn clear(&mut self) {
        self.total = 0;
    }

    /// Adds a code the list does not hold.
    pub fn push(&mut self, code: u16) {
        if let Some(slot) = self.codes.get_mut(self.total) {
            *slot = code;
        }
        self.total += 1;
    }

    /// Adds a code unless the list holds it.
    pub fn add(&mut self, code: u16) {
        if !self.codes().contains(&code) {
            self.push(code);
        }
    }

    /// The codes held.
    pub fn codes(&self) -> &[u16] {
        &self.codes[..self.total.min(N)]
    }

    /// Whether the list holds no further code.
    pub fn is_full(&self) -> bool {
        self.total >= N
    }

    /// The codes added, those past the first `N` included.
    pub fn total(&self) -> usize {
        self.total
    }
}

impl<const N: usize> Default for CodeList<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// An option that replies of a scope left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut {
    /// The scope of the replies.
    pub scope: PrefixId,
    /// The option.
    pub code: u16,
    /// The replies.
    pub count: u64,
    /// The first of them.
    pub first: Timestamp,
    /// The last of them.
    pub last: Timestamp,
}

/// The options the replies of one node left out, by scope and code.
#[derive(Debug)]
pub struct LeftOutLog {
    entries: Mutex<Vec<LeftOut>>,
    unlogged: AtomicU64,
}

impl Default for LeftOutLog {
    /// An empty log with its places reserved, and the metric's cells with them (their first
    /// use allocates, registration does not), so that a reply allocates nothing.
    fn default() -> Self {
        LEFT_OUT.len();
        Self {
            entries: Mutex::new(Vec::with_capacity(MAX_LOGGED)),
            unlogged: AtomicU64::new(0),
        }
    }
}

impl LeftOutLog {
    /// Counts the codes one reply of `scope` left out, and keeps them unless another worker
    /// holds the log. A full log gives up an entry as the limits' log does.
    pub fn note<const N: usize>(
        &self,
        family: Family,
        scope: PrefixId,
        left_out: &CodeList<N>,
        now: Timestamp,
    ) {
        let total = left_out.total() as u64;
        LEFT_OUT.add(family as u16, total);
        let Ok(mut entries) = self.entries.try_lock() else {
            self.unlogged.fetch_add(total, Ordering::Relaxed);
            return;
        };
        let mut unlogged = total - left_out.codes().len() as u64;
        for &code in left_out.codes() {
            if let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.scope == scope && entry.code == code)
            {
                entry.count = entry.count.saturating_add(1);
                entry.last = now;
                continue;
            }
            let entry = LeftOut {
                scope,
                code,
                count: 1,
                first: now,
                last: now,
            };
            if entries.len() < MAX_LOGGED {
                entries.push(entry);
            } else if let Some(weakest) =
                gives_way(&mut entries, now, |entry| (entry.count, entry.last))
            {
                unlogged += mem::replace(weakest, entry).count;
            } else {
                unlogged += 1;
            }
        }
        self.unlogged.fetch_add(unlogged, Ordering::Relaxed);
    }

    /// The entries, the most frequent first, and how many options left out no entry counts.
    pub fn report(&self) -> (Vec<LeftOut>, u64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        entries.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
        (entries, self.unlogged.load(Ordering::Relaxed))
    }
}

/// What a node reports of its [`LeftOutLog`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOutReport {
    /// The entries, the most frequent first, each with its scope's network when the image
    /// has the scope.
    pub options: Vec<(LeftOut, Option<ipnet::IpNet>)>,
    /// How many options left out no entry counts.
    pub unlogged: u64,
}

impl LeftOutReport {
    /// The health row [`FINDING`] once a reply left an option out.
    pub fn warning(&self) -> Option<RelayWarning> {
        if self.options.is_empty() && self.unlogged == 0 {
            return None;
        }
        let scope_text = |(entry, network): &(LeftOut, Option<ipnet::IpNet>)| {
            network.map_or_else(|| entry.scope.to_string(), |network| network.to_string())
        };
        // Whole seconds: a person reads the row.
        let time = |at: Timestamp| at.0.replace_nanosecond(0).map_or(at, Timestamp);
        let named = &self.options[..self.options.len().min(NAMED)];
        let mut parts: Vec<String> = named
            .iter()
            .map(|option| {
                let entry = option.0;
                format!(
                    "option {} in {} ({} time(s), first {}, last {})",
                    entry.code,
                    scope_text(option),
                    entry.count,
                    time(entry.first),
                    time(entry.last)
                )
            })
            .collect();
        let more = self.options.len() - named.len();
        if more > 0 {
            parts.push(format!("{more} more"));
        }
        if self.unlogged > 0 {
            parts.push(format!("{} the log did not keep", self.unlogged));
        }
        let total = self.options.iter().fold(self.unlogged, |sum, (entry, _)| {
            sum.saturating_add(entry.count)
        });
        let codes: Vec<String> = named
            .iter()
            .map(|(entry, _)| entry.code.to_string())
            .collect();
        let scopes: Vec<String> = named.iter().map(scope_text).collect();
        let option_43 = named.iter().any(|(entry, network)| {
            entry.code == u16::from(code::VENDOR_SPECIFIC)
                && matches!(network, Some(ipnet::IpNet::V4(_)))
        });
        let vendor = if option_43 {
            " Option 43 can stand for the values of a vendor space, and a less specific option \
             43 may have gone out in their place."
        } else {
            ""
        };
        Some(RelayWarning {
            code: FINDING,
            detail: format!(
                "replies had no room for every option and left these out: {}; a DHCPv4 client \
                 accepts {DEFAULT_MAX_LEN} octets unless it sends option 57: shorten or remove \
                 this option or another one at a level the scope uses.{vendor} A repaired option \
                 stays here until the role restarts; that its last time no longer moves is the \
                 sign",
                parts.join("; ")
            ),
            params: BTreeMap::from([
                ("left_out".to_owned(), total.to_string()),
                ("options".to_owned(), codes.join(", ")),
                ("scopes".to_owned(), scopes.join(", ")),
            ]),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn at(secs: u64) -> Timestamp {
        let start: Timestamp = "2026-12-22T12:00:00Z".parse().expect("time");
        start.checked_add(Duration::from_secs(secs)).expect("time")
    }

    fn list(codes: impl IntoIterator<Item = u16>) -> CodeList<4> {
        let mut list = CodeList::new();
        codes.into_iter().for_each(|code| list.add(code));
        list
    }

    fn note(log: &LeftOutLog, scope: PrefixId, code: u16, now: Timestamp) {
        log.note(Family::V6, scope, &list([code]), now);
    }

    fn entry(log: &LeftOutLog, code: u16) -> Option<(u64, Timestamp, Timestamp)> {
        let (entries, _) = log.report();
        let entry = entries.iter().find(|entry| entry.code == code)?;
        Some((entry.count, entry.first, entry.last))
    }

    #[test]
    fn a_code_counts_once_until_the_list_is_full() {
        let list = list([7, 8, 7, 9, 10]);
        assert_eq!((list.codes(), list.total()), (&[7, 8, 9, 10][..], 4));
        assert!(list.is_full());
        let mut past = list;
        past.add(7);
        past.add(11);
        assert_eq!((past.codes().len(), past.total()), (4, 5));
        past.clear();
        assert_eq!((past.codes(), past.total()), (&[][..], 0));
    }

    #[test]
    fn a_busy_log_counts_what_it_does_not_keep() {
        let log = LeftOutLog::default();
        let scope = PrefixId::generate();
        let before = LEFT_OUT.get(Family::V6 as u16);
        let held = log.entries.lock().expect("the log");
        log.note(Family::V6, scope, &list([7, 8]), at(0));
        drop(held);
        assert!(LEFT_OUT.get(Family::V6 as u16) >= before + 2);
        assert_eq!(log.report(), (Vec::new(), 2));
        // The row says so also while it can name none.
        let (_, unlogged) = log.report();
        let report = LeftOutReport {
            options: Vec::new(),
            unlogged,
        };
        let row = report.warning().expect("a row");
        assert!(row.detail.contains("2 the log did not keep"), "{row:?}");
        assert_eq!(row.params["left_out"], "2");
        assert_eq!(LeftOutReport::default().warning(), None);
    }

    #[test]
    fn only_a_dhcpv4_option_43_says_that_it_can_stand_for_a_vendor_space() {
        let says = |code, network: &str| {
            let entry = LeftOut {
                scope: PrefixId::generate(),
                code,
                count: 1,
                first: at(0),
                last: at(0),
            };
            let report = LeftOutReport {
                options: vec![(entry, Some(network.parse().expect("a network")))],
                unlogged: 0,
            };
            let row = report.warning().expect("a row");
            row.detail
                .contains("a less specific option 43 may have gone out")
        };
        assert!(says(43, "192.0.2.0/24"));
        assert!(!says(43, "2001:db8:1::/64"));
        assert!(!says(128, "192.0.2.0/24"));
    }

    #[test]
    fn a_full_log_gives_up_an_old_entry_then_one_counted_once_else_none() {
        let log = LeftOutLog::default();
        let scope = PrefixId::generate();
        let last = u16::try_from(MAX_LOGGED).expect("a code");
        // Codes 1 to 32, each counted twice; 1 is the oldest.
        for code in 1..=last {
            note(&log, scope, code, at(u64::from(code)));
            note(&log, scope, code, at(u64::from(code)));
        }
        // None gives way within the hour.
        note(&log, scope, 100, at(60));
        assert_eq!(entry(&log, 100), None);
        assert_eq!(log.report().1, 1);
        // An hour after code 1 was last left out it goes, with the two times it counted.
        note(&log, scope, 100, at(3_601));
        assert_eq!(entry(&log, 1), None);
        assert_eq!(entry(&log, 100), Some((1, at(3_601), at(3_601))));
        assert_eq!(log.report().1, 3);
        // With every other entry counted again, the one counted once goes.
        for code in 2..=last {
            note(&log, scope, code, at(3_602));
        }
        note(&log, scope, 1, at(3_603));
        assert_eq!(entry(&log, 100), None);
        // An entry that comes back starts with a new first time.
        assert_eq!(entry(&log, 1), Some((1, at(3_603), at(3_603))));
        // No option left out is missing from the sum.
        let (entries, unlogged) = log.report();
        assert_eq!(entries.len(), MAX_LOGGED);
        let kept: u64 = entries.iter().map(|entry| entry.count).sum();
        assert_eq!(kept + unlogged, 64 + 1 + 1 + 31 + 1);
        assert_eq!(entries.capacity(), MAX_LOGGED);
    }

    #[test]
    fn one_code_in_two_scopes_is_two_entries() {
        let log = LeftOutLog::default();
        let (one, two) = (PrefixId::generate(), PrefixId::generate());
        note(&log, one, 7, at(0));
        note(&log, two, 7, at(1));
        note(&log, two, 7, at(2));
        let (entries, unlogged) = log.report();
        let counts: Vec<_> = entries.iter().map(|e| (e.scope, e.count)).collect();
        assert_eq!((counts, unlogged), (vec![(two, 2), (one, 1)], 0));
    }
}
