//! The clock guard of this node (`tenko_core::clock`), for the controller's process and for the
//! process of a node without the controller role alike: `<data dir>/clock.json` carries its
//! state across a restart, a sampler looks every second, and on a controller a hold raises its
//! finding.
//!
//! The file holds the wall time of the last look, minus the wait left while destruction is held,
//! and the hold, if any. It is written with the store's private-file helper at the first look, at
//! the look after a change of the hold, every ten seconds in a wait that ends by itself and every
//! minute otherwise, and at a clean stop. A write that fails is tried again at every look while the
//! node runs. At start a missing file is a new installation, which starts trusted; a file that
//! exists and cannot be read or parsed starts a hold of destruction and issuing that a person ends,
//! with a warning.
//!
//! The findings of a controller: `sys.clock.jumped` (a warning) while a hold of destruction ends
//! by itself; `sys.clock.held` (to act on) while a person must confirm the clock: after a jump,
//! time stopped or a wait left of more than a day, after an unreadable file, and after a wait
//! that ended while issuing is still held. A start gap that ends by itself with issuing free is
//! the downtime of a restart: one line in the log, no finding. In a log that takes info lines the
//! last clock line is true at every look, also after a restart.
//!
//! How a hold ends without the confirm in the web UI: a hold that needs no person ends by itself
//! after the wait. One that needs a person ends on Linux also by hand, on a controller whose UI
//! cannot be reached and on every node without the controller role (which has no API): root first
//! sets the host's time right, because a start without the file trusts the clock as it is, then
//! stops the service, has the service account delete `<data dir>/clock.json` (ADR 0023, I2) and
//! starts it. On Windows only the confirm in the web UI ends such a hold, and nobody deletes the
//! file by hand; a Windows node without the controller role has no way out in this version.

use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use tenko_api::{dto::system::StatusWarning, state::AppState};
use tenko_core::{
    Timestamp,
    clock::{self, Held, Reason, Release, Saved, SavedHold},
};
use tokio::sync::watch;

/// The file in the data directory.
pub(super) const FILE: &str = "clock.json";

/// How often the file is written while nothing changes.
const WRITE_EVERY: Duration = Duration::from_secs(60);

/// The same in a wait that ends by itself: a crash loses the time waited since the last write.
const WRITE_EVERY_IN_A_WAIT: Duration = Duration::from_secs(10);

/// How often a start reads the file while the system refuses it, and the pause between two reads.
const READS: u32 = 5;
const READ_AGAIN_AFTER: Duration = Duration::from_millis(250);

/// How early a look still counts as the one a write is due at.
const EARLY: Duration = Duration::from_millis(500);

/// Restores the guard from the file of `data_dir`; called before any round can run. `api`
/// says whether this process serves the confirm (a controller). Returns the hold it logged, for
/// [`run`] to go on from.
pub(crate) fn restore(data_dir: &Path, api: bool) -> Option<Now> {
    let path = data_dir.join(FILE);
    clock::restore(read(&path));
    let now = current();
    if now.is_none() {
        tracing::info!("the clock is not held at the start");
    }
    log_change(None, now.as_ref(), &way_out(&path, api, cfg!(windows)));
    now
}

/// A hold as the sampler sees it: the hold, whether it holds destruction and issuing, and whether
/// its jump is a step that this process saw, so that a text may show the size.
pub(crate) type Now = (Held, bool, bool, bool);

/// The hold now; the hold of destruction when there is one, else that of issuing alone.
fn current() -> Option<Now> {
    let issuing = clock::plausible_now().err();
    match clock::trusted_now() {
        Err(held) => Some((held, true, issuing.is_some(), clock::stepped())),
        Ok(_) => issuing.map(|held| (held, false, true, false)),
    }
}

/// Whether a hold ends by itself with nothing for a person to see: a start gap whose wait
/// holds destruction alone.
fn quiet((held, destroy, issue, _): &Now) -> bool {
    *destroy && !issue && held.reason == Reason::StartGap && held.release == Release::Wait
}

/// What ends a hold that needs a person on this node.
fn way_out(path: &Path, api: bool, windows: bool) -> String {
    let web = "an administrator confirms the clock in the web UI";
    let root = format!(
        "root first sets the host's time right, then stops the service, has the service account \
         delete {} and starts it",
        path.display()
    );
    match (api, windows) {
        (true, false) => format!("{web}, or {root}"),
        (false, false) => root,
        (true, true) => web.to_owned(),
        (false, true) => "an administrator confirms the clock, which this version does not offer \
                          on a Windows node without the controller role"
            .to_owned(),
    }
}

/// The direction of a jump and its size in whole seconds, rounded up.
fn size(held: &Held) -> (&'static str, u64) {
    let direction = if held.jump_ms < 0 { "back" } else { "forward" };
    (direction, held.jump_ms.unsigned_abs().div_ceil(1_000))
}

/// Why the clock is held, in words, and the finding's `cause`: `stepped` when the words give the
/// size of a step, else `general`.
fn cause(node: &str, now: &Now) -> (String, &'static str) {
    let (held, _, _, stepped) = now;
    if held.reason == Reason::Unreadable {
        let what = format!("{node} could not read its saved clock state");
        (what, "general")
    } else if *stepped {
        let (direction, secs) = size(held);
        let what = format!(
            "the clock of {node} moved {direction} by {secs} s against the time {node} has run"
        );
        (what, "stepped")
    } else {
        let what = format!(
            "the clock of {node} has not always agreed with the time {node} has run (a time when \
             {node} was stopped, or ran without saving its state, counts as a difference)"
        );
        (what, "general")
    }
}

/// The state the file holds; `None` for a missing file. A file that exists and cannot be read or
/// parsed gives, with a warning, a hold of [`Reason::Unreadable`] from now that a person ends: at
/// once when it cannot be parsed, and after [`READS`] reads when the system refuses it.
fn read(path: &Path) -> Option<Saved> {
    read_again(path, || std::thread::sleep(READ_AGAIN_AFTER))
}

/// [`read`], with `pause` between two reads.
///
/// Every refusal is read again, since none says whether it lasts. On Windows a file that another
/// program has open without sharing it, or has locked, gives the errors 32 and 33 until that
/// program closes it, and one that is being deleted gives the same error 5 as a missing right. On
/// Linux no lock keeps a file from being read, but a process without a free file descriptor (24)
/// or a disk that fails (5) can recover.
fn read_again(path: &Path, mut pause: impl FnMut()) -> Option<Saved> {
    let mut reads = 1;
    let error = loop {
        match std::fs::read(path) {
            // Later the file has been there: whatever took it away, its hold is not known.
            Err(error) if reads == 1 && error.kind() == io::ErrorKind::NotFound => return None,
            Err(_) if reads < READS => {
                reads += 1;
                pause();
            }
            Err(error) => break error.to_string(),
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(saved) => return Some(saved),
                Err(error) => break error.to_string(),
            },
        }
    };
    tracing::warn!(path = %path.display(), %error, "the clock guard's file cannot be read; the clock is held until a person has checked the host's time and ends the hold");
    Some(Saved::unreadable(Timestamp::now()))
}

/// Writes the file. The error of a failed step names the path it worked on, which can be the
/// temporary file beside `path` or the directory.
fn write(path: &Path, saved: &Saved) -> io::Result<()> {
    let bytes = serde_json::to_vec(saved)?;
    tenko_store::fs::write_private(path, &bytes)
        .map_err(|failed| io::Error::new(failed.error.kind(), failed))
}

/// Whether the file is due against the hold that last reached it and that state's age: never
/// written, a change of the hold, a jump more than the tolerance away, a wait left or a forward
/// amount that is more than the tolerance larger, another forward reading, or its age.
fn due(written: Option<(Option<&SavedHold>, Duration)>, held: Option<&SavedHold>) -> bool {
    let Some((was, age)) = written else {
        return true;
    };
    let aged = |every: Duration| age + EARLY >= every;
    let (Some(was), Some(now)) = (was, held) else {
        return was != held || aged(WRITE_EVERY);
    };
    let key = |held: &SavedHold| (held.reason, held.since, held.destroy, held.issue);
    let far = |ms: u64| Duration::from_millis(ms) > clock::TOLERANCE;
    let owed = |held: &SavedHold| held.owed_ms.unwrap_or(0);
    let waits = |owed: u64| Duration::from_millis(owed) <= clock::SELF_RELEASE_MAX;
    key(was) != key(now)
        || far(now.jump_ms.abs_diff(was.jump_ms))
        || far(owed(now).saturating_sub(owed(was)))
        || now.forward_ms > was.forward_ms && far(now.forward_ms.abs_diff(was.forward_ms))
        || was
            .forward_from
            .zip(now.forward_from)
            .is_some_and(|(was, now)| was != now)
        || aged(if now.owed_ms.is_some_and(waits) {
            WRITE_EVERY_IN_A_WAIT
        } else {
            WRITE_EVERY
        })
}

/// What the log and the file last said, which decides what a look adds to them. [`run`] and the
/// loop of the tests drive it alike.
struct Sampler {
    /// The file.
    path: PathBuf,
    /// The way out that needs a person on this node.
    out: String,
    /// What the last line of the log was written from.
    logged: Option<Now>,
    /// The hold that last reached the file, and when it was looked at.
    written: Option<(Option<SavedHold>, Instant)>,
    /// Whether the last write failed.
    failing: bool,
}

impl Sampler {
    fn new(path: PathBuf, out: String, logged: Option<Now>) -> Self {
        Self {
            path,
            out,
            logged,
            written: None,
            failing: false,
        }
    }

    /// One look: a line for `now` when the last one no longer tells it, and a `write` of
    /// `saved`, the state looked at at `looked`, when it is due.
    fn tick(
        &mut self,
        now: Option<Now>,
        looked: Instant,
        saved: Saved,
        write: impl FnOnce(&Path, &Saved) -> io::Result<()>,
    ) {
        if log_change(self.logged.as_ref(), now.as_ref(), &self.out) {
            self.logged = now;
        }
        let last = self
            .written
            .as_ref()
            .map(|(was, at)| (was.as_ref(), looked.duration_since(*at)));
        if due(last, saved.held.as_ref()) && self.keep(&saved, write) {
            self.written = Some((saved.held, looked));
        }
    }

    /// Writes the file and says whether that succeeded; warns at the first failure, and at the
    /// first one after a write that succeeded.
    fn keep(&mut self, saved: &Saved, write: impl FnOnce(&Path, &Saved) -> io::Result<()>) -> bool {
        let result = write(&self.path, saved);
        if let Err(error) = &result
            && !self.failing
        {
            tracing::warn!(path = %self.path.display(), %error, "the clock guard's file cannot be written; it is tried again at every look while the node runs");
        }
        self.failing = result.is_err();
        !self.failing
    }
}

/// Looks every second until `stop`, keeps the file, the log and the findings of `state` (a
/// controller's API, `None` on a node without one) current, and writes the file once more at the
/// end. `node` is the name a person reads, `id` the node id the confirm names, `logged` what
/// [`restore`] logged.
pub(crate) async fn run(
    data_dir: PathBuf,
    state: Option<AppState>,
    (node, id): (String, String),
    logged: Option<Now>,
    mut stop: watch::Receiver<bool>,
) {
    let path = data_dir.join(FILE);
    let out = way_out(&path, state.is_some(), cfg!(windows));
    let mut sampler = Sampler::new(path, out, logged);
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = ticker.tick() => {}
        }
        if *stop.borrow() {
            break;
        }
        let now = current();
        if let Some(state) = &state {
            let warning = notice(&node, &id, now.as_ref());
            for code in [clock::JUMPED, clock::HELD] {
                match &warning {
                    Some(warning) if warning.code == code => state.set_notice(warning.clone()),
                    _ => state.clear_notice(code),
                }
            }
        }
        let looked = Instant::now();
        sampler.tick(now, looked, clock::saved(), write);
    }
    sampler.keep(&clock::saved(), write);
}

/// Whether the line of `now` would tell more than the last one, written from `was`: what is held
/// or what ends it changed, or a size or an end that the lines show moved past the tolerance.
fn tells_more(was: &Now, now: &Now) -> bool {
    let key = |now: &Now| (now.1, now.2, now.0.release, quiet(now));
    let far = |a: i128, b: i128| a.abs_diff(b) > clock::TOLERANCE.as_nanos();
    let jump = |now: &Now| i128::from(now.0.jump_ms) * 1_000_000;
    let ends = was.0.until.zip(now.0.until);
    key(was) != key(now)
        || (was.3 || now.3) && far(jump(was), jump(now))
        || ends.is_some_and(|(was, now)| far(was.unix_nanos(), now.unix_nanos()))
}

/// Logs the hold `now` when the last line, written from `logged`, no longer tells it, and says
/// whether it did: info for a start gap that ends by itself with nothing to see and for the end
/// of a hold, warn for any other hold, with `out`, the way out that needs a person on this node.
fn log_change(logged: Option<&Now>, now: Option<&Now>, out: &str) -> bool {
    let Some(now) = now else {
        if logged.is_some() {
            tracing::info!("the clock is trusted again");
        }
        return logged.is_some();
    };
    if logged.is_some_and(|was| !tells_more(was, now)) {
        return false;
    }
    let (held, destroy, issue, _) = now;
    let (reason, jump_ms) = (held.reason.as_str(), held.jump_ms);
    let (what, _) = cause("this node", now);
    let shows = held.until.map(Timestamp::to_rfc3339).unwrap_or_default();
    if quiet(now) {
        tracing::info!(
            jump_secs = jump_ms / 1_000,
            until = shows,
            "the clock is held after a start: {what}; it is trusted again by itself once it shows \
             {shows}"
        );
    } else if !destroy {
        tracing::warn!(
            reason,
            jump_ms,
            "the clock is trusted again to judge what has expired, not for API tokens and \
             approvals of takeover scripts; it is trusted for those when {out}"
        );
    } else {
        let next = match (held.release, issue) {
            (Release::Wait, false) => format!(
                "it is trusted again to judge what has expired by itself once it shows {shows}"
            ),
            (Release::Wait, true) => format!(
                "it is trusted again to judge what has expired by itself once it shows {shows}, \
                 and for API tokens and approvals of takeover scripts when {out}"
            ),
            _ => format!("it is trusted again when {out}"),
        };
        tracing::warn!(reason, jump_ms, until = ?held.until, "the clock is held: {what}; {next}");
    }
    true
}

/// The finding of a hold: [`clock::JUMPED`] while destruction waits, [`clock::HELD`] while a
/// person ends it (issuing alone after a wait included), none for a start gap that ends by
/// itself with nothing to see.
fn notice(node: &str, id: &str, now: Option<&Now>) -> Option<StatusWarning> {
    let now = now?;
    let (held, destroy, issue, _) = now;
    let code = match (*destroy, held.release) {
        _ if quiet(now) => return None,
        (false, _) | (_, Release::Person) => clock::HELD,
        _ => clock::JUMPED,
    };
    let (what, cause) = cause(node, now);
    let (direction, secs) = size(held);
    // Whole seconds, so that a look at a clock that runs right changes nothing in the finding.
    let until = held.until.and_then(|until| {
        let nanos = until.unix_nanos();
        Timestamp::from_unix_nanos(nanos - nanos.rem_euclid(1_000_000_000)).ok()
    });
    let stage = match (destroy, issue) {
        (true, true) => "all",
        (true, false) => "expiry",
        _ => "issuing",
    };
    let mut params = std::collections::BTreeMap::from([
        ("node".to_owned(), node.to_owned()),
        ("node_id".to_owned(), id.to_owned()),
        ("reason".to_owned(), held.reason.as_str().to_owned()),
        ("cause".to_owned(), cause.to_owned()),
        ("direction".to_owned(), direction.to_owned()),
        ("jump_secs".to_owned(), secs.to_string()),
        ("stage".to_owned(), stage.to_owned()),
    ]);
    let next = match (until, stage) {
        (Some(until), _) => {
            params.insert("until".to_owned(), until.to_rfc3339());
            let both = ". Until an administrator confirms the clock, Tenko creates no API token \
                        and accepts no approval of a takeover script";
            format!(
                "Tenko trusts it again to judge what has expired by itself once it shows {until}, \
                 or at once when an administrator confirms the clock{}",
                if *issue { both } else { "" }
            )
        }
        (None, "issuing") => "Tenko trusts it again to judge what has expired, but creates no \
                              API token and accepts no approval of a takeover script until an \
                              administrator confirms the clock"
            .to_owned(),
        (None, "expiry") => "Tenko trusts it again to judge what has expired only when an \
                             administrator confirms the clock"
            .to_owned(),
        (None, _) => {
            "Tenko trusts it again only when an administrator confirms the clock".to_owned()
        }
    };
    Some(StatusWarning {
        code: code.to_owned(),
        detail: if held.reason == Reason::Unreadable {
            format!(
                "{what}. It does not trust its clock until a person has checked the host's time \
                 and confirmed it."
            )
        } else {
            format!("{what}; {next}")
        },
        params,
    })
}

#[cfg(test)]
mod tests {
    use tenko_api::{dto::system::FindingSeverity, routes::system::diagnostics::severity_of};
    use tenko_core::testing::TempDir;

    use super::*;

    mod rows;

    fn held(reason: Reason, jump_ms: i64, release: Release) -> Held {
        Held {
            reason,
            jump_ms,
            since: Timestamp::UNIX_EPOCH,
            release,
            until: (release == Release::Wait)
                .then(|| Timestamp::from_unix_nanos(1_800_000_000_400_000_000).expect("a time")),
        }
    }

    #[tokio::test]
    async fn the_file_is_written_on_change_every_minute_and_at_stop() {
        let hold = SavedHold {
            reason: Reason::Jump,
            jump_ms: 60_000,
            since: Timestamp::UNIX_EPOCH,
            destroy: true,
            issue: true,
            forward_ms: 60_000,
            forward_from: None,
            owed_ms: Some(60_000),
        };
        assert!(due(None, None), "the first look");
        assert!(!due(Some((None, Duration::from_secs(59))), None));
        assert!(due(Some((None, WRITE_EVERY)), None), "a minute");
        assert!(due(Some((None, Duration::ZERO)), Some(&hold)), "a change");
        let moved = SavedHold {
            jump_ms: 61_000,
            ..hold.clone()
        };
        assert!(
            !due(Some((Some(&hold), Duration::ZERO)), Some(&moved)),
            "the same hold"
        );
        let waited = SavedHold {
            destroy: false,
            ..hold.clone()
        };
        assert!(
            due(Some((Some(&hold), Duration::ZERO)), Some(&waited)),
            "the wait ended"
        );

        let dir = TempDir::new("clock-stop");
        let (stop, stopped) = watch::channel(false);
        stop.send(true).expect("a receiver");
        run(
            dir.path().to_owned(),
            Some(AppState::default()),
            ("n1".to_owned(), "7".to_owned()),
            None,
            stopped,
        )
        .await;
        let saved = read(&dir.join(FILE)).expect("written at the stop");
        let round: Saved =
            serde_json::from_slice(&serde_json::to_vec(&saved).expect("json")).expect("json");
        assert_eq!(round, saved);
    }

    fn show(now: &Now) -> Option<StatusWarning> {
        notice("n1", "7", Some(now))
    }

    #[test]
    fn a_start_gap_within_a_day_raises_no_finding() {
        assert_eq!(notice("n1", "7", None), None);
        let short = (
            held(Reason::StartGap, 90_000, Release::Wait),
            true,
            false,
            false,
        );
        assert_eq!(show(&short), None);
        let long = (
            held(Reason::StartGap, 90_000_000, Release::Person),
            true,
            false,
            false,
        );
        let long = show(&long).expect("a person confirms");
        assert_eq!(long.code, clock::HELD);
        assert_eq!(
            (
                long.params["reason"].as_str(),
                long.params["jump_secs"].as_str(),
                long.params["stage"].as_str(),
                long.params["node_id"].as_str()
            ),
            ("start_gap", "90000", "expiry", "7")
        );
        assert!(!long.params.contains_key("until"));
    }

    #[test]
    fn a_start_gap_that_holds_issuing_is_shown_during_its_wait() {
        // A backward start gap, a restart during a hold of a jump, a start gap that grew.
        for jump_ms in [-90_000, 91_000, 150_000] {
            let gap = (
                held(Reason::StartGap, jump_ms, Release::Wait),
                true,
                true,
                false,
            );
            let warning = show(&gap).expect("issuing is held");
            assert_eq!(warning.code, clock::JUMPED, "{jump_ms}");
            assert_eq!(warning.params["stage"], "all");
        }
    }

    #[test]
    fn a_wait_is_a_warning_and_a_person_is_act_now() {
        let wait = (
            held(Reason::Jump, -3_600_500, Release::Wait),
            true,
            true,
            true,
        );
        let wait = show(&wait).expect("a wait");
        assert_eq!(wait.code, clock::JUMPED);
        assert_eq!(severity_of(&wait.code), FindingSeverity::Warning);
        assert_eq!(
            (
                wait.params["direction"].as_str(),
                wait.params["jump_secs"].as_str(),
                wait.params["until"].as_str()
            ),
            ("back", "3601", "2027-01-15T08:00:00Z")
        );
        let person = (
            held(Reason::Jump, 90_000_000, Release::Person),
            true,
            true,
            true,
        );
        let person = show(&person).expect("a person");
        assert_eq!(person.code, clock::HELD);
        assert_eq!(severity_of(&person.code), FindingSeverity::Error);
        assert_eq!(
            (
                person.params["direction"].as_str(),
                person.params["stage"].as_str()
            ),
            ("forward", "all")
        );
    }

    #[test]
    fn issuing_held_after_the_wait_is_act_now_with_its_own_stage() {
        let issuing = (
            held(Reason::Jump, 60_000, Release::Person),
            false,
            true,
            false,
        );
        let issuing = show(&issuing).expect("a person");
        assert_eq!(issuing.code, clock::HELD);
        assert_eq!(issuing.params["stage"], "issuing");
        assert!(
            issuing.detail.contains(
                "creates no API token and accepts no approval of a takeover script until"
            ),
            "{}",
            issuing.detail
        );
    }
}
