//! The clock guard: whether this node's wall clock may be believed (OPS-09).
//!
//! A **look** reads the monotonic clock, the wall clock and the monotonic clock again; while the
//! two monotonic reads lie more than 100 ms apart it reads again, at most ten times, and a look
//! that is still torn changes nothing. The **uptime** is the monotonic time since the start. The
//! **offset** of a look is its wall time minus the uptime: it is constant while the clock runs
//! and moves when the clock steps. The clock **stepped** when the offset differs by more than
//! [`TOLERANCE`] from the previous look's, or from the **mark**: an offset that is refreshed
//! once it is [`WINDOW`] old, so that small steps that add up are seen too.
//!
//! The **debt** is how much the clock has gained on the uptime since its slowest point. The
//! uptime pays it off, second by second: once it is 0, nothing ends before half its life has
//! passed. The **jump** `J` is the offset now minus the **base**, the offset at which destruction
//! was last free.
//!
//! While held, [`trusted_now`] refuses, so a round that destroys by the wall clock (expiry,
//! purges, prunes) waits; [`plausible_now`] refuses what is issued by this time (API tokens,
//! approvals, delegated sessions). Destruction waits until the debt, the time the node was
//! stopped and a move back are waited out, in uptime: growth of the clock adds itself to the
//! wait and nothing else does. Once `J` or the wait left passes [`SELF_RELEASE_MAX`], only a
//! person ends the hold ([`confirm`]), whatever the clock does after. A step holds issuing too,
//! until the clock comes back, in the same process, to within [`TOLERANCE`] of where issuing was
//! trusted, or until a person confirms; that return leaves destruction to wait out its debt.
//! Agreement with the clocks of other nodes is a further way out ([`Release::Reference`]) that
//! this module does not decide yet.
//!
//! The server binary carries the state across a restart ([`saved`], [`restore`]). A start adds
//! the time since the last write, as time stopped, to the jump and to the wait left. A start
//! more than [`TOLERANCE`] behind, and every start with issuing held, holds issuing until a
//! person confirms, and a clock that went back then starts its wait again. A forward gap holds
//! destruction only, and never widens [`forward_hold`], since it is mostly real downtime. A hold
//! for a person stays one at every start, and so does [`Reason::Unreadable`].
//!
//! One guard per process, behind one lock: every call looks. Tests drive [`Guard`] with
//! synthetic instants; [`testing::hold`] and [`testing::hold_issuing`] hold the clock for the
//! calling thread alone.

use std::{
    sync::{
        LazyLock, Mutex, PoisonError,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::Timestamp;

/// How far two readings of the time may differ and still agree: a jump of the wall clock, and
/// the clocks of two controllers (R35).
pub const TOLERANCE: Duration = Duration::from_secs(5);

/// How old the mark of a trusted look becomes before it is refreshed.
pub const WINDOW: Duration = Duration::from_secs(60);

/// The largest jump, and the longest wait, after which destruction resumes by itself.
pub const SELF_RELEASE_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// Finding code of a hold that ends by itself.
pub const JUMPED: &str = "sys.clock.jumped";

/// Finding code of a hold that a person ends (`POST /system/clock/confirm`).
pub const HELD: &str = "sys.clock.held";

/// A look whose two monotonic reads lie further apart changes nothing.
const TORN: Duration = Duration::from_millis(100);

/// The wait that a hold for a person writes: over [`SELF_RELEASE_MAX`], whatever a stop takes
/// from it.
const PERSON: Duration = Duration::from_secs(2 * SELF_RELEASE_MAX.as_secs());

/// A millisecond in nanoseconds.
const MS: i128 = 1_000_000;

/// Whether `now` stands more than [`TOLERANCE`] before `stamp`: the time was written by a clock
/// set back since, or by another controller's clock ahead of this one.
pub fn stands_before(now: Timestamp, stamp: Timestamp) -> bool {
    now.checked_add(TOLERANCE).is_none_or(|now| now < stamp)
}

/// Whether `limit` has passed since `since` at `now`, for a bound that a clock set back must
/// not hold open: also on a clock that stands before `since`, and while issuing is held
/// ([`plausible_now`]), since a step back may then lie behind `now`.
pub fn passed(since: Timestamp, now: Timestamp, limit: Duration) -> bool {
    plausible_now().is_err() || stands_before(now, since) || now.saturating_since(since) >= limit
}

const TOLERANCE_NS: i128 = nanos(TOLERANCE);

/// Why the clock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The wall clock jumped while the node ran.
    Jump,
    /// The node started away from the last time it trusted.
    StartGap,
    /// The clocks of other nodes disagree with this one.
    Disagrees,
    /// The saved state existed and could not be read: nothing bounds how wrong the clock is.
    Unreadable,
}

impl Reason {
    /// The `snake_case` name, as stored and in finding parameters.
    // copy-lint: allow name-ladder four names; the code-list macro is planned and not yet built
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::Jump => "jump",
            Reason::StartGap => "start_gap",
            Reason::Disagrees => "disagrees",
            Reason::Unreadable => "unreadable",
        }
    }
}

/// What ends a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// Waiting until [`Held::until`].
    Wait,
    /// A person confirming the clock.
    Person,
    /// The clocks of other nodes agreeing.
    Reference,
}

/// A held clock: why, by how much, since when and what ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Why.
    pub reason: Reason,
    /// The jump `J` in milliseconds, negative when the clock went back.
    pub jump_ms: i64,
    /// When the hold began, by the wall clock.
    pub since: Timestamp,
    /// What ends it.
    pub release: Release,
    /// When the wait ends, by the wall clock, while it is [`Release::Wait`].
    pub until: Option<Timestamp>,
}

const fn held_before() -> bool {
    true
}

/// A hold as the server binary keeps it across a restart. A file without the two answers
/// holds both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedHold {
    /// Why.
    pub reason: Reason,
    /// The jump in milliseconds, truncated toward zero.
    pub jump_ms: i64,
    /// When the hold began.
    pub since: Timestamp,
    /// Whether destruction is held.
    #[serde(default = "held_before")]
    pub destroy: bool,
    /// Whether issuing is held.
    #[serde(default = "held_before")]
    pub issue: bool,
    /// How far above its lowest offset in this wait the clock stands, in milliseconds, which
    /// [`forward_hold`] waits out.
    #[serde(default)]
    pub forward_ms: i64,
    /// [`TOLERANCE`] before the wall reading [`forward_hold`] counts from, while it has a
    /// forward amount; a file without it counts from `last_trusted_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_from: Option<Timestamp>,
    /// The wait destruction still owes, in milliseconds, rounded up; over [`SELF_RELEASE_MAX`]
    /// for a hold that a person ends. A hold of destruction without it is of an earlier version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owed_ms: Option<u64>,
}

/// The guard's state as the server binary keeps it across a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// The wall time of the last look, minus the wait left while destruction is held: a reader
    /// without `owed_ms` then counts all of that wait as time stopped.
    pub last_trusted_at: Timestamp,
    /// The hold, if any.
    pub held: Option<SavedHold>,
}

impl Saved {
    /// The state of a node whose saved state exists and could not be read at `at`: both answers
    /// are held until a person confirms the clock.
    pub fn unreadable(at: Timestamp) -> Self {
        Self {
            last_trusted_at: at.checked_sub(PERSON).unwrap_or(at),
            held: Some(SavedHold {
                reason: Reason::Unreadable,
                jump_ms: 0,
                since: at,
                destroy: true,
                issue: true,
                forward_ms: 0,
                forward_from: None,
                owed_ms: Some(millis_up(nanos(PERSON))),
            }),
        }
    }
}

/// Whether this node's time may be issued by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Issuing {
    /// Trusted.
    Free,
    /// Held: this process saw the clock leave, so its return ends the hold.
    Away,
    /// Held until a person confirms the clock.
    Lost,
}

/// Destruction is held. Offsets and uptimes in nanoseconds.
#[derive(Debug, Clone)]
struct Wait {
    /// The offset where destruction was last free.
    base: i128,
    /// The lowest offset in this wait.
    low: i128,
    /// The wall time at the look that saw the last step: a lease up to it can be from a slower
    /// clock.
    read: i128,
    /// The wall time of the start, none after a step: no lease after it is from before it.
    cap: Option<i128>,
    /// The uptime at which the debt and the time stopped are waited out.
    fwd: i128,
    /// The uptime at which a move back is waited out.
    back: i128,
    /// How far under `base` the wait `back` has counted.
    deep: i128,
    /// This process saw the step that began the wait.
    here: bool,
    /// Only a person ends it.
    never: bool,
}

impl Wait {
    /// The wait left at the uptime `t`.
    fn left(&self, t: i128) -> i128 {
        self.fwd.max(self.back) - t
    }
}

/// The state and the rule, driven by looks. Pure: the tests give it synthetic instants.
#[derive(Debug, Clone)]
pub struct Guard {
    anchor: Instant,
    /// The uptime and the wall time of the last whole look.
    last: (i128, Timestamp),
    /// The uptime and the offset steps are measured from.
    mark: (i128, i128),
    /// The least offset minus uptime so far: the zero of the debt.
    slow: i128,
    issuing: Issuing,
    /// The offset where issuing is, or was last, trusted.
    right: i128,
    reason: Reason,
    since: Timestamp,
    wait: Option<Wait>,
}

const fn nanos(duration: Duration) -> i128 {
    duration.as_nanos().cast_signed()
}

/// `nanos` as a duration, for an amount that is never negative.
fn span(nanos: i128) -> Duration {
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// Whole milliseconds, truncated toward zero.
fn millis(nanos: i128) -> i64 {
    i64::try_from(nanos / MS).unwrap_or(if nanos < 0 { i64::MIN } else { i64::MAX })
}

/// Whole milliseconds of an amount that is never negative, rounded up.
fn millis_up(nanos: i128) -> u64 {
    u64::try_from(nanos.unsigned_abs().div_ceil(MS.unsigned_abs())).unwrap_or(u64::MAX)
}

fn torn(before: Instant, after: Instant) -> bool {
    after.saturating_duration_since(before) > TORN
}

/// The three readings of a look and of a start, from `read`: read again while torn, at most ten
/// times.
fn whole(mut read: impl FnMut() -> (Instant, Timestamp, Instant)) -> (Instant, Timestamp, Instant) {
    let mut look = read();
    for _ in 1..10 {
        if !torn(look.0, look.2) {
            break;
        }
        look = read();
    }
    look
}

/// The clocks of this node, read once.
fn clocks() -> (Instant, Timestamp, Instant) {
    (Instant::now(), Timestamp::now(), Instant::now())
}

impl Guard {
    /// A guard whose first look is (`mono`, `wall`), restored from `saved` (`None`: no file, a
    /// trusted clock). What `wall` lies past the last write counts as time stopped: it is added
    /// to the saved jump and to the wait left, and over [`TOLERANCE`] it is a hold of
    /// destruction ([`Reason::StartGap`]). A clock more than [`TOLERANCE`] behind the last write
    /// holds issuing too and gets no credit for the time waited.
    pub fn start(saved: Option<Saved>, mono: Instant, wall: Timestamp) -> Self {
        let offset = wall.unix_nanos();
        let mut guard = Self {
            anchor: mono,
            last: (0, wall),
            mark: (0, offset),
            slow: offset,
            issuing: Issuing::Free,
            right: offset,
            reason: Reason::Jump,
            since: wall,
            wait: None,
        };
        let Some(saved) = saved else { return guard };
        let away = offset - saved.last_trusted_at.unix_nanos();
        let held = saved.held.filter(|held| held.destroy || held.issue);
        let issue = held.as_ref().is_some_and(|held| held.issue);
        let destroy = held.as_ref().filter(|held| held.destroy);
        let shown = held
            .as_ref()
            .map_or(0, |held| i128::from(held.jump_ms) * MS);
        let was = if destroy.is_some() { shown } else { 0 };
        let mut forward = held
            .as_ref()
            .map_or(0, |held| i128::from(held.forward_ms.max(0)) * MS);

        let (gap, jump, fwd, back, deep);
        if let Some(None) = destroy.map(|held| held.owed_ms) {
            // An earlier version's file does not say how long was waited: all of it is owed.
            gap = away;
            jump = if gap.abs() > was.abs() { gap } else { was };
            fwd = jump.max(0);
            deep = (-jump).max(0);
            back = deep;
            forward = forward.min(was.max(0));
        } else {
            let owed = destroy
                .and_then(|held| held.owed_ms)
                .map_or(0, |owed| i128::from(owed) * MS);
            gap = away - owed;
            jump = was + gap;
            let behind = gap < -TOLERANCE_NS;
            let left = owed + gap.max(0);
            // Set back while stopped: the time waited does not count.
            fwd = if behind { left.max(was) } else { left };
            deep = (-was).max(-jump).max(0);
            // A move back starts its wait again, unless a return has ended it.
            back = if issue || behind { deep } else { 0 };
        }
        guard.slow = offset - fwd;
        if issue || gap < -TOLERANCE_NS {
            guard.issuing = Issuing::Lost;
            guard.right = offset - if destroy.is_some() { jump } else { shown + gap };
        }
        let destroy = destroy.is_some();
        let far = gap.abs() > TOLERANCE_NS;
        // A clock that came back while the node ran never becomes a start gap without a finding.
        let keeps = held.as_ref().is_some_and(|held| {
            held.reason == Reason::Unreadable || held.reason == Reason::Jump && !held.issue
        });
        let forward_from = held.as_ref().and_then(|held| held.forward_from);
        if far && !keeps {
            guard.reason = Reason::StartGap;
        } else if let Some(held) = held {
            (guard.reason, guard.since) = (held.reason, held.since);
        }
        if destroy || far {
            guard.wait = Some(Wait {
                base: offset - jump,
                low: offset - forward,
                read: forward_from.unwrap_or(saved.last_trusted_at).unix_nanos() + TOLERANCE_NS,
                cap: Some(offset),
                fwd,
                back,
                deep,
                here: false,
                never: false,
            });
            guard.bound();
        }
        guard
    }

    /// The offset of the last whole look.
    fn offset(&self) -> i128 {
        self.last.1.unix_nanos() - self.last.0
    }

    /// Past [`SELF_RELEASE_MAX`], in the jump or in the wait left, only a person ends the wait.
    fn bound(&mut self) {
        let (t, offset) = (self.last.0, self.offset());
        if let Some(wait) = &mut self.wait {
            wait.never |= (offset - wait.base).abs().max(wait.left(t)) > nanos(SELF_RELEASE_MAX);
        }
    }

    /// One look: `before` and `after` are the monotonic reads around the wall read `wall`.
    pub fn look_at(&mut self, before: Instant, wall: Timestamp, after: Instant) {
        if torn(before, after) {
            return;
        }
        let previous = self.offset();
        let t = nanos(before.saturating_duration_since(self.anchor));
        self.last = (t, wall);
        let offset = self.offset();
        let step =
            (offset - previous).abs() > TOLERANCE_NS || (offset - self.mark.1).abs() > TOLERANCE_NS;
        self.slow = self.slow.min(offset - t);
        if step {
            // The clock stood at the previous offset until just now.
            self.slow = self.slow.min(previous - t);
            if self.issuing == Issuing::Free {
                self.issuing = Issuing::Away;
            }
            if self.wait.is_none() {
                (self.reason, self.since) = (Reason::Jump, wall);
            }
            let base = self.mark.1;
            let wait = self.wait.get_or_insert(Wait {
                base,
                low: base,
                read: 0,
                cap: None,
                fwd: t,
                back: t,
                deep: 0,
                here: true,
                never: false,
            });
            let more = (wait.base - offset - wait.deep).max(0);
            wait.back = wait.back.max(t) + more;
            wait.deep += more;
            (wait.read, wait.cap) = (wall.unix_nanos(), None);
            self.mark = (t, offset);
        }
        // The uptime at which the debt is paid.
        let paid = offset - self.slow;
        if let Some(wait) = &mut self.wait {
            wait.low = wait.low.min(offset);
            wait.fwd = wait.fwd.max(paid);
        }
        self.bound();
        if self.issuing == Issuing::Away
            && (offset - self.right).abs() <= TOLERANCE_NS
            && self.wait.as_ref().is_none_or(|wait| !wait.never)
        {
            self.issuing = Issuing::Free;
            self.mark = (t, offset);
            if let Some(wait) = &mut self.wait {
                (wait.fwd, wait.back) = (paid, t);
                wait.deep = (wait.base - offset).max(0);
                self.reason = Reason::Jump;
            }
        }
        self.wait.take_if(|wait| !wait.never && wait.left(t) <= 0);
        if t - self.mark.0 >= nanos(WINDOW) {
            self.mark = (t, offset);
            if self.issuing == Issuing::Free {
                self.right = offset;
            }
        }
    }

    /// The time to hand out after [`Self::look_at`] with the same readings: `wall`, or for a torn
    /// look the last whole look's time plus the uptime since.
    pub fn time_at(&self, before: Instant, wall: Timestamp, after: Instant) -> Timestamp {
        if !torn(before, after) {
            return wall;
        }
        let since = nanos(after.saturating_duration_since(self.anchor)) - self.last.0;
        self.last.1.checked_add(span(since)).unwrap_or(self.last.1)
    }

    /// Ends every hold: a person confirmed the clock as of the last look.
    pub fn confirm(&mut self) {
        let (t, offset) = (self.last.0, self.offset());
        (self.wait, self.issuing, self.right) = (None, Issuing::Free, offset);
        (self.mark, self.slow) = ((t, offset), offset - t);
    }

    fn held(&self, jump: i128, release: Release, until: Option<Timestamp>) -> Held {
        Held {
            reason: self.reason,
            jump_ms: millis(jump),
            since: self.since,
            release,
            until,
        }
    }

    /// Whether a round may destroy by the wall clock.
    ///
    /// # Errors
    ///
    /// The hold, with [`Release::Wait`] and its end, or [`Release::Person`] once `J` or the wait
    /// left passed [`SELF_RELEASE_MAX`] in this hold.
    pub fn trusted(&self) -> Result<(), Held> {
        let Some(wait) = &self.wait else {
            return Ok(());
        };
        let jump = self.offset() - wait.base;
        Err(if wait.never {
            self.held(jump, Release::Person, None)
        } else {
            let until = self.last.1.checked_add(span(wait.left(self.last.0)));
            self.held(jump, Release::Wait, until)
        })
    }

    /// Whether this time may go into something that is issued by it.
    ///
    /// # Errors
    ///
    /// The hold; a person ends it.
    pub fn plausible(&self) -> Result<(), Held> {
        if self.issuing == Issuing::Free {
            return Ok(());
        }
        Err(self.held(self.offset() - self.right, Release::Person, None))
    }

    /// Whether the clock stepped in this process by the jump that [`Self::trusted`] shows, so
    /// that a text may give its size. A start gap, and a wait after a return, have no such size.
    pub fn stepped(&self) -> bool {
        self.wait
            .as_ref()
            .is_some_and(|wait| wait.here && (self.offset() - wait.base).abs() > TOLERANCE_NS)
    }

    /// How far the clock stands above its lowest place in this hold of destruction, which the
    /// reuse of another client's address waits out, and the reading it counts from: what was
    /// written at or before it can be from a clock that much slower.
    ///
    /// The reading is the look that saw the last step; after a restart it is at most the wall
    /// time of the start, until the clock steps again. The amount stays while the hold does,
    /// also after the clock came back.
    pub fn forward_hold(&self) -> Option<(Duration, Timestamp)> {
        let wait = self.wait.as_ref()?;
        let forward = self.offset() - wait.low;
        let last = self.last.1.unix_nanos();
        let read = wait.read.min(wait.cap.unwrap_or(last)).min(last);
        (forward >= MS).then(|| {
            let read = Timestamp::from_unix_nanos(read).unwrap_or(self.last.1);
            (span(forward), read)
        })
    }

    /// The state to keep across a restart.
    pub fn saved(&self) -> Saved {
        let ((t, wall), offset) = (self.last, self.offset());
        let owed_ms = self.wait.as_ref().map(|wait| {
            let (fwd, back) = (wait.fwd - t, wait.back - t);
            // The wait after a move back that was partly undone is longer than the jump, which
            // alone would start it again too short.
            let longer = back > fwd.max((offset - wait.base).abs() + TOLERANCE_NS);
            millis_up(if wait.never {
                nanos(PERSON)
            } else if longer {
                back
            } else {
                fwd
            })
        });
        let owed = owed_ms.map_or(0, |owed| i128::from(owed) * MS);
        let jump = offset - self.wait.as_ref().map_or(self.right, |wait| wait.base);
        let forward_ms = self
            .wait
            .as_ref()
            .map_or(0, |wait| millis(offset - wait.low));
        let forward_from = self.wait.as_ref().filter(|_| forward_ms > 0);
        Saved {
            last_trusted_at: Timestamp::from_unix_nanos(wall.unix_nanos() - owed).unwrap_or(wall),
            held: (self.wait.is_some() || self.issuing != Issuing::Free).then(|| SavedHold {
                reason: self.reason,
                jump_ms: millis(jump),
                since: self.since,
                destroy: self.wait.is_some(),
                issue: self.issuing != Issuing::Free,
                forward_ms,
                forward_from: forward_from
                    .and_then(|wait| Timestamp::from_unix_nanos(wait.read - TOLERANCE_NS).ok()),
                owed_ms,
            }),
        }
    }

    /// A look at what `read` gives, and the time to hand out with it.
    fn look(&mut self, read: impl FnMut() -> (Instant, Timestamp, Instant)) -> Timestamp {
        let (before, wall, after) = whole(read);
        self.look_at(before, wall, after);
        self.time_at(before, wall, after)
    }

    /// The guard of a start from `saved` at what `read` gives.
    fn now(saved: Option<Saved>, read: impl FnMut() -> (Instant, Timestamp, Instant)) -> Self {
        let (mono, wall, _) = whole(read);
        Self::start(saved, mono, wall)
    }
}

static GUARD: LazyLock<Mutex<Guard>> = LazyLock::new(|| Mutex::new(Guard::now(None, clocks)));

/// The amount of [`forward_hold`] in milliseconds, 0 for none.
static FORWARD_MS: AtomicU64 = AtomicU64::new(0);

/// The reading of [`forward_hold`] in Unix nanoseconds, read only while
/// [`FORWARD_MS`] is not 0; stored before it.
static FORWARD_FROM_NS: AtomicI64 = AtomicI64::new(0);

fn with<T>(f: impl FnOnce(&mut Guard) -> T) -> T {
    let mut guard = GUARD.lock().unwrap_or_else(PoisonError::into_inner);
    let out = f(&mut guard);
    let (ms, from) = guard.forward_hold().map_or((0, 0), |(jump, from)| {
        (
            u64::try_from(jump.as_millis()).unwrap_or(u64::MAX),
            // Out of range reads as late: more is judged from before the jump, never less.
            i64::try_from(from.unix_nanos()).unwrap_or(i64::MAX),
        )
    });
    FORWARD_FROM_NS.store(from, Ordering::Relaxed);
    FORWARD_MS.store(ms, Ordering::Release);
    out
}

/// Takes a look (the server's sampler, every second).
pub fn look() {
    with(|guard| {
        guard.look(clocks);
    });
}

/// The wall time, when a round may destroy by it.
///
/// # Errors
///
/// The hold while the clock is held for destruction.
pub fn trusted_now() -> Result<Timestamp, Held> {
    if let Some((held, destroy)) = testing::current() {
        return if destroy {
            Err(held)
        } else {
            Ok(Timestamp::now())
        };
    }
    with(|guard| {
        let wall = guard.look(clocks);
        guard.trusted().map(|()| wall)
    })
}

/// The wall time, when it may go into something that is issued by it (an API token, an
/// approval).
///
/// # Errors
///
/// The hold while the clock is held for issuing.
pub fn plausible_now() -> Result<Timestamp, Held> {
    if let Some((held, destroy)) = testing::current() {
        return if destroy && held.reason == Reason::StartGap && held.jump_ms > 0 {
            Ok(Timestamp::now())
        } else {
            Err(held)
        };
    }
    with(|guard| {
        let wall = guard.look(clocks);
        guard.plausible().map(|()| wall)
    })
}

/// How far the clock stands above its lowest place in this hold of destruction, and the reading
/// that counts from ([`Guard::forward_hold`]). A binding whose client time is not later than
/// that reading, the look that saw the last step or a start since, can be from that slower
/// clock, so its reuse is judged earlier by the amount, also after the clock came back; one
/// written since is judged as it is. One atomic load, and a second only while there is an
/// amount.
pub fn forward_hold() -> Option<(Duration, Timestamp)> {
    if let Some((held, destroy)) = testing::current() {
        return (destroy && held.reason == Reason::Jump && held.jump_ms > 0).then(|| {
            (
                Duration::from_millis(held.jump_ms.unsigned_abs()),
                held.since,
            )
        });
    }
    match FORWARD_MS.load(Ordering::Acquire) {
        0 => None,
        ms => {
            let from = i128::from(FORWARD_FROM_NS.load(Ordering::Relaxed));
            let from = Timestamp::from_unix_nanos(from).unwrap_or(Timestamp::UNIX_EPOCH);
            Some((Duration::from_millis(ms), from))
        }
    }
}

/// The time by which a DHCP binding of client time `cltt` is judged at `now`. While the guard
/// holds what expires, a binding whose client time is not later than the look that saw the last
/// step, nor than a start since, is judged earlier by the distance to the clock's lowest place in
/// the hold ([`forward_hold`]), also after the clock came back: it can be from that slower clock,
/// so the step ends it no sooner. A binding written since is judged at `now`, however long the
/// hold lasts. A time out of range reads as the Unix epoch.
pub fn reuse_now(now: Timestamp, cltt: Timestamp) -> Timestamp {
    match forward_hold() {
        Some((forward, read)) if cltt <= read => {
            now.checked_sub(forward).unwrap_or(Timestamp::UNIX_EPOCH)
        }
        _ => now,
    }
}

/// Whether [`trusted_now`]'s jump is a step this process saw ([`Guard::stepped`]), as of the last
/// look.
pub fn stepped() -> bool {
    if let Some((held, destroy)) = testing::current() {
        return destroy
            && held.reason == Reason::Jump
            && u128::from(held.jump_ms.unsigned_abs()) > TOLERANCE.as_millis();
    }
    with(|guard| guard.stepped())
}

/// Ends every hold: a person confirmed the clock (on this thread, a test's hold too).
pub fn confirm() {
    testing::clear();
    with(|guard| {
        guard.look(clocks);
        guard.confirm();
    });
}

/// The state to keep across a restart, after a look.
pub fn saved() -> Saved {
    with(|guard| {
        guard.look(clocks);
        guard.saved()
    })
}

/// Starts the guard again from the state a previous run kept (`None`: no file).
pub fn restore(saved: Option<Saved>) {
    with(|guard| *guard = Guard::now(saved, clocks));
}

/// A held clock for one test thread (feature `testing`): [`trusted_now`], [`plausible_now`]
/// and [`forward_hold`] answer from the value of [`hold`] or [`hold_issuing`] on the thread
/// that set it, read before the guard, until the returned [`Override`] is dropped or
/// [`confirm`] runs there. A `#[tokio::test]` runs on one thread, so other tests never see it.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::{cell::RefCell, marker::PhantomData};

    use super::{Held, Reason, Release};
    use crate::Timestamp;

    thread_local! {
        static HELD: RefCell<Option<(Held, bool)>> = const { RefCell::new(None) };
    }

    /// Holds destruction on this thread, and issuing as `held` says (all but a forward start
    /// gap), until the value is dropped. A forward `Jump` gives `forward_hold` its `jump_ms`
    /// and its `since` as the last reading trusted before it.
    #[must_use = "the hold ends when the value is dropped"]
    pub fn hold(held: Held) -> Override {
        set(held, true)
    }

    /// Holds destruction and issuing on this thread as a forward jump of `jump_ms` made
    /// while running does, until the value is dropped; `forward_hold` answers the jump and
    /// `trusted` as the last reading before it.
    #[must_use = "the hold ends when the value is dropped"]
    pub fn hold_jump(jump_ms: i64, trusted: Timestamp) -> Override {
        hold(Held {
            reason: Reason::Jump,
            jump_ms,
            since: trusted,
            release: Release::Wait,
            until: None,
        })
    }

    /// Holds destruction on this thread as a start gap of `gap_ms` does (issuing too when it
    /// is negative), until the value is dropped.
    #[must_use = "the hold ends when the value is dropped"]
    pub fn hold_gap(gap_ms: i64) -> Override {
        hold(Held {
            reason: Reason::StartGap,
            jump_ms: gap_ms,
            since: Timestamp::UNIX_EPOCH,
            release: Release::Wait,
            until: None,
        })
    }

    /// Holds issuing alone on this thread, as after a wait that ended, until the value is
    /// dropped.
    #[must_use = "the hold ends when the value is dropped"]
    pub fn hold_issuing(held: Held) -> Override {
        set(held, false)
    }

    fn set(held: Held, destroy: bool) -> Override {
        HELD.with(|cell| *cell.borrow_mut() = Some((held, destroy)));
        Override(PhantomData)
    }

    /// The hold of [`hold`]; it stays on its thread.
    #[derive(Debug)]
    pub struct Override(PhantomData<*const ()>);

    impl Drop for Override {
        fn drop(&mut self) {
            clear();
        }
    }

    pub(super) fn current() -> Option<(Held, bool)> {
        HELD.with(|cell| cell.borrow().clone())
    }

    pub(super) fn clear() {
        HELD.with(|cell| cell.borrow_mut().take());
    }
}

#[cfg(not(any(test, feature = "testing")))]
mod testing {
    pub(super) fn current() -> Option<(super::Held, bool)> {
        None
    }

    pub(super) fn clear() {}
}

#[cfg(test)]
mod tests;
