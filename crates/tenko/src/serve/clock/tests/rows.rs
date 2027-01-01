//! The rows of the guard's contract that the server keeps, each test named by its row: when the
//! file is written (F2) and what a crash finds in it, what a file that cannot be read starts (S7),
//! and what the finding and the log say (the texts, C12).

use std::sync::{Arc, Mutex};

use tenko_core::clock::{Guard, testing};

use super::*;

const SEC: i64 = 1_000;
const MIN: i64 = 60 * SEC;
const HOUR: i64 = 60 * MIN;

/// `ms` after the start of every story, 2023-11-14T22:13:20Z.
fn at(ms: i64) -> Timestamp {
    Timestamp::from_unix_nanos(1_700_000_000_000_000_000 + i128::from(ms) * 1_000_000)
        .expect("in range")
}

/// The hold of `guard` as the sampler sees it (`current`, on a guard of the test's own).
fn now_of(guard: &Guard) -> Option<Now> {
    let issuing = guard.plausible().err();
    let stepped = guard.stepped();
    match guard.trusted() {
        Err(held) => Some((held, true, issuing.is_some(), stepped)),
        Ok(()) => issuing.map(|held| (held, false, true, stepped)),
    }
}

/// What `read` gives for a file that cannot be read at `wall`.
fn unreadable(wall: Timestamp) -> Saved {
    Saved {
        last_trusted_at: wall
            .checked_sub(Duration::from_secs(48 * 3_600))
            .expect("a time"),
        held: Some(SavedHold {
            reason: Reason::Unreadable,
            jump_ms: 0,
            since: wall,
            destroy: true,
            issue: true,
            forward_ms: 0,
            forward_from: None,
            owed_ms: Some(172_800_000),
        }),
    }
}

/// Destruction: free, held for so many milliseconds more, or until a person confirms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    Free,
    Left(i64),
    Person,
}

/// One node as the product runs it: a tick looks and drives the sampler of `run`, with a file in
/// memory; a call of the product looks between two ticks and does not; a crash can come at any
/// moment.
struct Server {
    guard: Guard,
    t0: Instant,
    mono_ms: i64,
    wall_ms: i64,
    file: Option<Saved>,
    /// Whether a write reaches the file.
    room: bool,
    sampler: Sampler,
    /// How many lines the log has.
    lines: usize,
}

impl Server {
    /// A node that starts from `file` at `wall_ms` after the start of the story.
    fn start(file: Option<Saved>, wall_ms: i64) -> Self {
        let t0 = Instant::now();
        let guard = Guard::start(file.clone(), t0, at(wall_ms));
        // The line of `restore`, and what it hands to `run`.
        let logged = now_of(&guard);
        let lines = usize::from(log_change(None, logged.as_ref(), "OUT"));
        Self {
            guard,
            t0,
            mono_ms: 0,
            wall_ms,
            file,
            room: true,
            sampler: Sampler::new(PathBuf::from(FILE), "OUT".to_owned(), logged),
            lines,
        }
    }

    /// A new node that has run for a minute.
    fn new() -> Self {
        let mut server = Self::start(None, 0);
        server.ticks(60);
        server
    }

    /// The monotonic clock.
    fn mono(&self) -> Instant {
        self.t0 + Duration::from_millis(u64::try_from(self.mono_ms).expect("forward"))
    }

    /// `ms` pass, the wall clock is moved by `moved_ms`, and a call of the product looks.
    fn peek(&mut self, ms: i64, moved_ms: i64) -> &mut Self {
        self.mono_ms += ms;
        self.wall_ms += ms + moved_ms;
        let mono = self.mono();
        self.guard.look_at(mono, at(self.wall_ms), mono);
        self
    }

    /// A tick `ms` after the one before.
    fn tick_after(&mut self, ms: i64, moved_ms: i64) -> &mut Self {
        self.peek(ms, moved_ms);
        let (now, looked, saved) = (now_of(&self.guard), self.mono(), self.guard.saved());
        let logged = self.sampler.logged.clone();
        let (file, room) = (&mut self.file, self.room);
        self.sampler.tick(now, looked, saved, |_, saved| {
            if !room {
                return Err(io::Error::other("no room"));
            }
            *file = Some(saved.clone());
            Ok(())
        });
        self.lines += usize::from(self.sampler.logged != logged);
        self
    }

    /// A tick a second later, which finds the wall clock moved by `moved_ms`.
    fn tick(&mut self, moved_ms: i64) -> &mut Self {
        self.tick_after(SEC, moved_ms)
    }

    /// `count` ticks, a second apart.
    fn ticks(&mut self, count: u32) -> &mut Self {
        for _ in 0..count {
            self.tick(0);
        }
        self
    }

    /// A quiet time of `ms`: a tick every 5 s, which divides both periods of the writes.
    fn run(&mut self, ms: i64) -> &mut Self {
        for _ in 0..ms / (5 * SEC) {
            self.tick_after(5 * SEC, 0);
        }
        self
    }

    /// The process dies, stays off for `off_ms` while the wall clock is moved by `moved_ms`, and
    /// starts from the file. The log outlives it.
    fn crash(&mut self, off_ms: i64, moved_ms: i64) -> &mut Self {
        let (file, lines) = (self.file.take(), self.lines);
        *self = Self::start(file, self.wall_ms + off_ms + moved_ms);
        self.lines += lines;
        self
    }

    /// A clean stop, which writes the file, and a start as after a crash.
    fn stop(&mut self, off_ms: i64, moved_ms: i64) -> &mut Self {
        self.peek(0, 0);
        self.file = Some(self.guard.saved());
        self.crash(off_ms, moved_ms)
    }

    /// Destruction, and whether issuing is held.
    fn answers(&self) -> (Wait, bool) {
        let wait = match self.guard.trusted() {
            Ok(()) => Wait::Free,
            Err(held) => match held.until {
                None => Wait::Person,
                Some(until) => {
                    let left = until.unix_nanos() - at(self.wall_ms).unix_nanos();
                    Wait::Left(i64::try_from(left / 1_000_000).expect("ms"))
                }
            },
        };
        (wait, self.guard.plausible().is_err())
    }
}

/// A new node after `run`.
fn after(run: impl Fn(&mut Server)) -> Server {
    let mut server = Server::new();
    run(&mut server);
    server
}

/// The lines a `tracing` fmt subscriber writes on this thread, kept in memory.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log of this thread at info and above, while the value lives.
struct Log {
    buffer: Buffer,
    _subscriber: tracing::subscriber::DefaultGuard,
}

impl Log {
    fn start() -> Self {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .finish();
        Self {
            buffer,
            _subscriber: tracing::subscriber::set_default(subscriber),
        }
    }

    /// The lines of this module since the last call.
    fn take(&self) -> Vec<String> {
        let bytes = std::mem::take(&mut *self.buffer.0.lock().expect("lock"));
        let text = String::from_utf8(bytes).expect("utf-8");
        text.lines()
            .filter(|line| line.contains("serve::clock"))
            .map(str::to_owned)
            .collect()
    }
}

/// The words of a line of the log: neither its level and target nor its fields.
fn words(line: &str) -> &str {
    let from = line.find("the clock ").expect(line);
    let line = &line[from..];
    let to = [" reason=", " jump_secs="]
        .iter()
        .filter_map(|field| line.find(field))
        .min();
    &line[..to.unwrap_or(line.len())]
}

/// The fields of a line of the log, after its words.
fn fields(line: &str) -> &str {
    let words = words(line);
    let from = line.find(words).expect(line);
    line[from + words.len()..].trim()
}

const GENERAL: &str = "the clock of {node} has not always agreed with the time {node} has run (a \
                       time when {node} was stopped, or ran without saving its state, counts as \
                       a difference)";
const UNREAD: &str = "{node} could not read its saved clock state";

/// How a story of the contract ends, and what it is told by.
struct Story {
    name: &'static str,
    server: Server,
    /// The first part of the detail and of the log's line, with `{node}`.
    what: &'static str,
    /// The parameters of the finding: `cause`, `reason`, `direction`, `jump_secs`, `stage`. None
    /// for a start gap that ends by itself, which has a line in the log alone.
    params: Option<[&'static str; 5]>,
    /// When the wait ends, unless a person ends it.
    until: Option<&'static str>,
}

/// The sixteen stories of the contract's readers.
#[allow(clippy::too_many_lines, reason = "one table")]
fn stories() -> Vec<Story> {
    vec![
        Story {
            name: "+1 h",
            server: after(|node| {
                node.tick(HOUR);
            }),
            what: "the clock of {node} moved forward by 3600 s against the time {node} has run",
            params: Some(["stepped", "jump", "forward", "3600", "all"]),
            until: Some("2023-11-15T00:14:21Z"),
        },
        Story {
            name: "+10 h, 1 min, -4 h",
            server: after(|node| {
                node.tick(10 * HOUR).ticks(60).tick(-4 * HOUR);
            }),
            what: "the clock of {node} moved forward by 21600 s against the time {node} has run",
            params: Some(["stepped", "jump", "forward", "21600", "all"]),
            until: Some("2023-11-15T14:14:21Z"),
        },
        Story {
            name: "+25 h, 1 s, -25 h",
            server: after(|node| {
                node.tick(25 * HOUR).tick(-25 * HOUR);
            }),
            what: GENERAL,
            params: Some(["general", "jump", "forward", "0", "all"]),
            until: None,
        },
        Story {
            name: "+25 h and back, 10 min, a confirm, a crash before the next look",
            server: after(|node| {
                node.tick(25 * HOUR).tick(-25 * HOUR).run(10 * MIN);
                node.guard.confirm();
                node.crash(2 * SEC, 0);
            }),
            what: GENERAL,
            params: Some(["general", "jump", "forward", "2", "all"]),
            until: None,
        },
        Story {
            name: "+10 h, 10 min, a restart of 2 s, set right",
            server: after(|node| {
                node.tick(10 * HOUR).run(10 * MIN).stop(2 * SEC, 0);
                node.tick(-10 * HOUR);
            }),
            what: GENERAL,
            params: Some(["general", "jump", "forward", "2", "all"]),
            until: Some("2023-11-15T08:14:25Z"),
        },
        Story {
            name: "+10 h waited out",
            server: after(|node| {
                node.tick(10 * HOUR).run(10 * HOUR + MIN);
            }),
            what: GENERAL,
            params: Some(["general", "jump", "forward", "36000", "issuing"]),
            until: None,
        },
        Story {
            name: "-1 h, 30 min, +1 h",
            server: after(|node| {
                node.tick(-HOUR).run(30 * MIN).tick(HOUR);
            }),
            what: GENERAL,
            params: Some(["general", "jump", "forward", "0", "expiry"]),
            until: Some("2023-11-14T23:44:22Z"),
        },
        Story {
            name: "+3 h waited out, -4 h, 10 min, +1 h",
            server: after(|node| {
                node.tick(3 * HOUR).run(3 * HOUR + MIN);
                node.tick(-4 * HOUR).run(10 * MIN).tick(HOUR);
            }),
            what: "the clock of {node} moved back by 10800 s against the time {node} has run",
            params: Some(["stepped", "jump", "back", "10800", "expiry"]),
            until: Some("2023-11-15T02:25:23Z"),
        },
        Story {
            name: "off 14 h, 1 h, -3 h",
            server: after(|node| {
                node.stop(14 * HOUR, 0).run(HOUR).tick(-3 * HOUR);
            }),
            what: GENERAL,
            params: Some(["general", "start_gap", "forward", "39600", "all"]),
            until: Some("2023-11-15T23:14:20Z"),
        },
        Story {
            name: "off 14 h",
            server: after(|node| {
                node.stop(14 * HOUR, 0);
            }),
            what: GENERAL,
            params: None,
            until: Some("2023-11-16T02:14:20Z"),
        },
        Story {
            name: "off 30 h",
            server: after(|node| {
                node.stop(30 * HOUR, 0);
            }),
            what: GENERAL,
            params: Some(["general", "start_gap", "forward", "108000", "expiry"]),
            until: None,
        },
        Story {
            name: "the clock right, the disk full for 24 h 1 min, a restart",
            server: after(|node| {
                node.room = false;
                node.run(24 * HOUR + MIN).crash(2 * SEC, 0);
            }),
            what: GENERAL,
            params: Some(["general", "start_gap", "forward", "86521", "expiry"]),
            until: None,
        },
        Story {
            name: "off 23 h 50 min, then a crash every 9 s until a person is asked for",
            server: after(|node| {
                node.stop(24 * HOUR - 10 * MIN, 0);
                while node.answers().0 != Wait::Person {
                    node.ticks(9).crash(SEC, 0);
                }
            }),
            what: GENERAL,
            params: Some(["general", "start_gap", "forward", "86403", "expiry"]),
            until: None,
        },
        Story {
            name: "v0.0.13 off 14 h and up 9 h, the new version 2 s later",
            server: Server::start(
                Some(Saved {
                    last_trusted_at: at(60 * SEC),
                    held: Some(SavedHold {
                        reason: Reason::StartGap,
                        jump_ms: 14 * HOUR,
                        since: at(14 * HOUR + 60 * SEC),
                        destroy: true,
                        issue: false,
                        forward_ms: 0,
                        forward_from: None,
                        owed_ms: None,
                    }),
                }),
                23 * HOUR + 62 * SEC,
            ),
            what: GENERAL,
            params: None,
            until: Some("2023-11-16T20:14:24Z"),
        },
        Story {
            name: "asleep for 3 h, the clock right",
            server: after(|node| {
                node.tick(3 * HOUR);
            }),
            what: "the clock of {node} moved forward by 10800 s against the time {node} has run",
            params: Some(["stepped", "jump", "forward", "10800", "all"]),
            until: Some("2023-11-15T04:14:21Z"),
        },
        Story {
            name: "the file cannot be read",
            server: Server::start(Some(unreadable(at(65 * SEC))), 65 * SEC),
            what: UNREAD,
            params: Some(["general", "unreadable", "forward", "0", "all"]),
            until: None,
        },
    ]
}

/// The finding of the sixteen stories, word for word, and the parameters the web builds its own
/// words from.
#[test]
fn texts_the_finding_of_each_story_says_what_is_held_and_what_ends_it() {
    for story in stories() {
        let name = story.name;
        let now = now_of(&story.server.guard).expect(name);
        let finding = show(&now);
        let Some([cause, reason, direction, secs, stage]) = story.params else {
            assert_eq!(finding, None, "{name}");
            continue;
        };
        let finding = finding.expect(name);
        let next = match (story.until, stage) {
            _ if reason == "unreadable" => {
                ". It does not trust its clock until a person has checked the host's time and \
                 confirmed it."
                    .to_owned()
            }
            (Some(until), stage) => format!(
                "; Tenko trusts it again to judge what has expired by itself once it shows \
                 {until}, or at once when an administrator confirms the clock{}",
                if stage == "all" {
                    ". Until an administrator confirms the clock, Tenko creates no API token and \
                     accepts no approval of a takeover script"
                } else {
                    ""
                }
            ),
            (None, "issuing") => "; Tenko trusts it again to judge what has expired, but creates \
                                  no API token and accepts no approval of a takeover script until \
                                  an administrator confirms the clock"
                .to_owned(),
            (None, "expiry") => "; Tenko trusts it again to judge what has expired only when an \
                                 administrator confirms the clock"
                .to_owned(),
            (None, _) => {
                "; Tenko trusts it again only when an administrator confirms the clock".to_owned()
            }
        };
        assert_eq!(
            finding.detail,
            story.what.replace("{node}", "n1") + &next,
            "{name}"
        );
        assert_eq!(
            finding.code,
            if story.until.is_some() {
                clock::JUMPED
            } else {
                clock::HELD
            },
            "{name}"
        );
        for (param, want) in [
            ("cause", cause),
            ("reason", reason),
            ("direction", direction),
            ("jump_secs", secs),
            ("stage", stage),
            ("node", "n1"),
            ("node_id", "7"),
        ] {
            assert_eq!(finding.params[param], want, "{name}: {param}");
        }
        assert_eq!(
            finding.params.get("until").map(String::as_str),
            story.until,
            "{name}"
        );
    }
}

/// The log of the sixteen stories, word for word: one line, a warning unless the hold is quiet.
#[test]
fn texts_the_log_of_each_story_says_what_is_held_and_what_ends_it() {
    for story in stories() {
        let name = story.name;
        let now = now_of(&story.server.guard).expect(name);
        let log = Log::start();
        assert!(log_change(None, Some(&now), "OUT"), "{name}");
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{name}: {lines:?}");
        let what = story.what.replace("{node}", "this node");
        let (level, want) = match (story.params, story.until) {
            (None, until) => (
                "INFO",
                format!(
                    "the clock is held after a start: {what}; it is trusted again by itself once \
                     it shows {}",
                    until.expect(name)
                ),
            ),
            (Some([.., "issuing"]), _) => (
                "WARN",
                "the clock is trusted again to judge what has expired, not for API tokens and \
                 approvals of takeover scripts; it is trusted for those when OUT"
                    .to_owned(),
            ),
            (Some([.., stage]), Some(until)) => (
                "WARN",
                format!(
                    "the clock is held: {what}; it is trusted again to judge what has expired by \
                     itself once it shows {until}{}",
                    if stage == "all" {
                        ", and for API tokens and approvals of takeover scripts when OUT"
                    } else {
                        ""
                    }
                ),
            ),
            (Some(_), None) => (
                "WARN",
                format!("the clock is held: {what}; it is trusted again when OUT"),
            ),
        };
        assert_eq!(words(&lines[0]), want, "{name}");
        assert!(lines[0].contains(level), "{name}: {}", lines[0]);
        let Held { jump_ms, until, .. } = now.0;
        let want = match story.params {
            None => format!(
                "jump_secs={} until={:?}",
                jump_ms / 1_000,
                story.until.expect(name)
            ),
            Some([_, reason, .., "issuing"]) => format!("reason={reason:?} jump_ms={jump_ms}"),
            Some([_, reason, ..]) => {
                format!("reason={reason:?} jump_ms={jump_ms} until={until:?}")
            }
        };
        assert_eq!(fields(&lines[0]), want, "{name}");
    }
}

/// The cause names a size only of a move that this process measured, in whole seconds, rounded up.
#[test]
fn texts_the_cause_shows_a_size_only_when_the_clock_stepped() {
    let hold = |jump_ms| held(Reason::Jump, jump_ms, Release::Wait);
    assert_eq!(
        cause("n1", &(hold(-3_600_001), true, true, true)),
        (
            "the clock of n1 moved back by 3601 s against the time n1 has run".to_owned(),
            "stepped"
        )
    );
    assert_eq!(
        cause("n1", &(hold(-3_600_001), true, true, false)),
        (GENERAL.replace("{node}", "n1"), "general")
    );
    let unread = held(Reason::Unreadable, 0, Release::Person);
    assert_eq!(
        cause("this node", &(unread, true, true, false)),
        (UNREAD.replace("{node}", "this node"), "general")
    );
}

/// The lines without a hold: the end of one, and nothing before and after.
#[test]
fn c12_the_end_of_a_hold_is_a_line_and_nothing_held_is_none() {
    let log = Log::start();
    assert!(!log_change(None, None, "OUT"));
    assert_eq!(log.take(), Vec::<String>::new());
    let now = (
        held(Reason::Jump, HOUR, Release::Person),
        false,
        true,
        false,
    );
    assert!(log_change(Some(&now), None, "OUT"));
    let lines = log.take();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(words(&lines[0]), "the clock is trusted again");
    assert!(lines[0].contains("INFO"), "{}", lines[0]);
}

/// C12: a further jump in a wait is a line of its own, with the size of both.
#[test]
fn c12_a_second_jump_in_a_wait_is_a_second_line() {
    let log = Log::start();
    let mut node = after(|node| {
        node.tick(10 * MIN).ticks(5).tick(10 * HOUR);
    });
    let lines = log.take();
    assert_eq!((lines.len(), node.lines), (2, 2), "{lines:?}");
    assert!(words(&lines[0]).contains("moved forward by 600 s"));
    assert!(words(&lines[1]).contains("moved forward by 36600 s"));
    node.run(HOUR);
    assert_eq!(log.take(), Vec::<String>::new(), "a quiet hour");
}

/// C12: what a call of the product saw between two ticks moves the end of the wait, and the line
/// that names the end is written again.
#[test]
fn c12_a_wait_that_grew_between_two_ticks_is_a_second_line() {
    let log = Log::start();
    let mut node = after(|node| {
        node.tick(HOUR);
    });
    let first = log.take();
    assert_eq!(first.len(), 1, "{first:?}");
    node.peek(250, -3 * HOUR)
        .peek(250, 3 * HOUR)
        .tick_after(500, 0);
    let second = log.take();
    assert_eq!(second.len(), 1, "{second:?}");
    assert_ne!(words(&first[0]), words(&second[0]), "another end");
    node.run(HOUR);
    assert_eq!(log.take(), Vec::<String>::new(), "a quiet hour");
}

/// C12: a jump that was undone still needs a person, and the line no longer names its size.
#[test]
fn c12_a_jump_that_was_undone_is_a_second_line_without_a_size() {
    let log = Log::start();
    after(|node| {
        node.tick(25 * HOUR).tick(-25 * HOUR).run(HOUR);
    });
    let lines = log.take();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(words(&lines[0]).contains("moved forward by 90000 s"));
    assert_eq!(
        words(&lines[1]),
        format!(
            "the clock is held: {}; it is trusted again when OUT",
            GENERAL.replace("{node}", "this node")
        )
    );
}

/// C12: where the line shows no size a drift is no news: a day at 500 ppm, with issuing held alone
/// and in a start gap that needs a person.
#[test]
fn c12_a_drift_repeats_no_line_that_shows_no_size() {
    let log = Log::start();
    let issuing = after(|node| {
        node.tick(HOUR).run(HOUR + 10 * SEC);
    });
    assert_eq!(issuing.answers(), (Wait::Free, true));
    let gap = after(|node| {
        node.stop(30 * HOUR, 0);
    });
    assert_eq!(gap.answers(), (Wait::Person, false));
    log.take();
    for (name, mut node) in [("issuing alone", issuing), ("off 30 h", gap)] {
        for _ in 0..1_440 {
            node.tick_after(MIN, 30);
        }
        assert_eq!(log.take(), Vec::<String>::new(), "{name}");
    }
}

/// C12: a drift moves the end of a wait a little at each tick. Once that adds up to more than the
/// tolerance since the last line, it is a line again.
#[test]
fn c12_a_drift_that_adds_up_is_a_line() {
    let mut node = after(|node| {
        node.tick(10 * HOUR);
    });
    let log = Log::start();
    // 60 ms a minute, half of it in the wait and half on the clock: over 5 s after 84 minutes.
    for (minutes, lines) in [(83, 0), (1, 1), (83, 0), (1, 1)] {
        for _ in 0..minutes {
            node.tick_after(MIN, 30);
        }
        assert_eq!(log.take().len(), lines, "{minutes} minutes more");
    }
}

/// C12: each part of what is held and of what ends it is a line when it alone changes: destruction,
/// issuing, who ends it, and whether the hold is a quiet one.
#[test]
fn c12_each_part_of_the_hold_that_changes_is_a_line() {
    let wait = |reason| held(reason, HOUR, Release::Wait);
    let person = held(Reason::Jump, HOUR, Release::Person);
    let jump = (wait(Reason::Jump), true, false, false);
    for (part, one, other) in [
        (
            "destruction",
            (person.clone(), true, true, false),
            (person.clone(), false, true, false),
        ),
        (
            "issuing",
            jump.clone(),
            (wait(Reason::Jump), true, true, false),
        ),
        ("a person", jump.clone(), (person, true, false, false)),
        ("quiet", jump, (wait(Reason::StartGap), true, false, false)),
    ] {
        assert!(!log_change(Some(&one), Some(&one), "OUT"), "{part}");
        assert!(log_change(Some(&one), Some(&other), "OUT"), "{part}");
        assert!(log_change(Some(&other), Some(&one), "OUT"), "{part}, back");
    }
}

/// C12: a size and an end that moved by the tolerance are no news, and a millisecond more is a line.
#[test]
fn c12_a_move_of_the_tolerance_is_no_line_and_a_millisecond_more_is_one() {
    let wait = |jump_ms, later_ms, stepped| {
        let mut held = held(Reason::Jump, jump_ms, Release::Wait);
        held.until = held
            .until
            .and_then(|until| until.checked_add(Duration::from_millis(later_ms)));
        (held, true, true, stepped)
    };
    let was = wait(MIN, 0, true);
    for (now, want) in [
        (wait(MIN + 5_000, 0, true), false),
        (wait(MIN + 5_001, 0, true), true),
        (wait(MIN - 5_001, 0, true), true),
        (wait(MIN, 5_000, true), false),
        (wait(MIN, 5_001, true), true),
    ] {
        assert_eq!(log_change(Some(&was), Some(&now), "OUT"), want, "{now:?}");
        assert_eq!(
            log_change(Some(&now), Some(&was), "OUT"),
            want,
            "from {now:?}"
        );
    }
    // One of the two lines shows a size, or neither does.
    let (shown, not_shown) = (wait(HOUR, 0, true), wait(MIN, 0, false));
    assert!(log_change(Some(&shown), Some(&not_shown), "OUT"));
    assert!(log_change(Some(&not_shown), Some(&shown), "OUT"));
    assert!(!log_change(
        Some(&not_shown),
        Some(&wait(HOUR, 0, false)),
        "OUT"
    ));
}

/// The way out names what the node has: the web UI, root, both or neither. Root's words begin with
/// the host's time, since the start after them trusts the clock as it stands.
#[test]
fn texts_the_way_out_names_what_the_node_has() {
    let path = Path::new("/srv/tenko/clock.json");
    let web = "an administrator confirms the clock in the web UI";
    let root = "root first sets the host's time right, then stops the service, has the \
                service account delete /srv/tenko/clock.json and starts it";
    for (api, windows, want) in [
        (true, false, format!("{web}, or {root}")),
        (false, false, root.to_owned()),
        (true, true, web.to_owned()),
        (
            false,
            true,
            "an administrator confirms the clock, which this version does not offer on a Windows \
             node without the controller role"
                .to_owned(),
        ),
    ] {
        assert_eq!(way_out(path, api, windows), want, "{api}, {windows}");
    }
}

/// F2 (row C21): each clause alone, at the tolerance and a millisecond over it.
#[test]
fn f2_each_change_of_the_hold_is_written_at_once() {
    let was = SavedHold {
        reason: Reason::Jump,
        jump_ms: HOUR,
        since: at(0),
        destroy: true,
        issue: true,
        forward_ms: HOUR,
        forward_from: Some(at(0)),
        owed_ms: Some(3_600_000),
    };
    let second_later =
        |now: Option<&SavedHold>| due(Some((Some(&was), Duration::from_secs(1))), now);
    let with = |change: &dyn Fn(&mut SavedHold)| {
        let mut now = was.clone();
        change(&mut now);
        second_later(Some(&now))
    };
    assert!(!second_later(Some(&was)), "the same");
    assert!(second_later(None), "the hold ended");
    assert!(
        due(Some((None, Duration::from_secs(1))), Some(&was)),
        "a new hold"
    );
    assert!(due(None, Some(&was)), "the first look, held");
    assert!(due(None, None), "the first look, free");

    assert!(with(&|now| now.reason = Reason::StartGap), "reason");
    assert!(with(&|now| now.since = at(1)), "since");
    assert!(
        with(&|now| (now.destroy, now.owed_ms) = (false, None)),
        "destroy"
    );
    assert!(with(&|now| now.issue = false), "issue");
    for (moved_ms, want) in [
        (5_000, false),
        (5_001, true),
        (-5_000, false),
        (-5_001, true),
    ] {
        assert_eq!(
            with(&|now| now.jump_ms += moved_ms),
            want,
            "jump_ms {moved_ms}"
        );
    }
    for (more, want) in [(5_000, false), (5_001, true)] {
        assert_eq!(
            with(&|now| now.owed_ms = Some(3_600_000 + more)),
            want,
            "owed_ms {more} more"
        );
        assert_eq!(
            with(&|now| now.forward_ms = HOUR + i64::try_from(more).expect("small")),
            want,
            "forward_ms {more} more"
        );
    }
    assert!(!with(&|now| now.owed_ms = Some(600_000)), "owed_ms less");
    assert!(!with(&|now| now.forward_ms = MIN), "forward_ms less");
    assert!(
        with(&|now| now.forward_from = Some(at(1))),
        "forward_from moved"
    );
    assert!(
        !with(&|now| (now.forward_from, now.forward_ms) = (None, 0)),
        "forward_from gone"
    );
}

/// F2: a wait that ends by itself is written every ten seconds, every other state each minute, and
/// a tick up to half a second early counts.
#[test]
fn f2_a_wait_is_written_every_ten_seconds_and_the_rest_each_minute() {
    let hold = |destroy, issue, owed_ms| SavedHold {
        reason: Reason::Jump,
        jump_ms: HOUR,
        since: at(0),
        destroy,
        issue,
        forward_ms: 0,
        forward_from: None,
        owed_ms,
    };
    let day = 86_400_000;
    for (name, state, early, on_time) in [
        (
            "a wait",
            Some(hold(true, true, Some(3_600_000))),
            9_400,
            9_500,
        ),
        ("a day", Some(hold(true, true, Some(day))), 9_400, 9_500),
        (
            "a start gap",
            Some(hold(true, false, Some(1))),
            9_400,
            9_500,
        ),
        (
            "a person",
            Some(hold(true, true, Some(2 * day))),
            59_400,
            59_500,
        ),
        (
            "issuing alone",
            Some(hold(false, true, None)),
            59_400,
            59_500,
        ),
        ("nothing held", None, 59_400, 59_500),
    ] {
        let state = state.as_ref();
        let after = |ms| due(Some((state, Duration::from_millis(ms))), state);
        assert_eq!((after(early), after(on_time)), (false, true), "{name}");
    }
}

/// F2 with a crash: off for 8 h, then a crash every 50 s, off for a second. The time waited is in
/// the file, so the wait ends after about 13 h.
#[test]
fn f2_a_crash_each_minute_does_not_hold_the_wait_open() {
    let mut node = Server::new();
    node.stop(8 * HOUR, 0);
    let start = node.wall_ms;
    while node.ticks(50).answers().0 != Wait::Free {
        assert!(node.wall_ms - start < 14 * HOUR, "{:?}", node.answers());
        node.crash(SEC, 0);
    }
    assert!(node.wall_ms - start > 12 * HOUR + 30 * MIN);
    assert!(!node.answers().1, "issuing was never held");
}

/// F2: a write that fails is no write, so the next tick with room writes the step.
#[test]
fn f2_a_step_whose_write_failed_is_in_the_file_at_the_next_tick_with_room() {
    let mut node = after(|node| {
        node.room = false;
        node.tick(-3 * HOUR).ticks(5);
        node.room = true;
        node.tick(0).crash(2 * SEC, 0);
    });
    assert_eq!(node.answers(), (Wait::Left(3 * HOUR), true));
    node.ticks(1);
    assert_eq!(node.answers(), (Wait::Left(3 * HOUR - SEC), true));
}

/// F2 (row C21), its sequences: what a crash finds after looks of the product between the ticks.
#[test]
fn f2_a_crash_finds_what_the_ticks_and_the_calls_between_them_saw() {
    let node = after(|node| {
        node.tick(-24 * HOUR + 2 * SEC).ticks(5).tick(-4 * SEC);
        node.ticks(50).crash(3 * SEC, 0);
    });
    assert_eq!(node.answers().0, Wait::Person, "-23:59:58, then -4 s");

    let node = after(|node| {
        node.tick(-MIN).peek(250, 25 * HOUR).peek(250, -25 * HOUR);
        node.ticks(30).crash(3 * SEC, 0);
    });
    assert_eq!(
        node.answers().0,
        Wait::Person,
        "+25 h and back between ticks"
    );

    let node = after(|node| {
        node.tick(-6 * SEC).tick(0);
        node.peek(250, -3 * HOUR).peek(250, 3 * HOUR);
        node.ticks(50).crash(2 * SEC, 0);
    });
    let (Wait::Left(left), true) = node.answers() else {
        panic!("-3 h and back between ticks: {:?}", node.answers());
    };
    assert!(
        (3 * HOUR - 75 * SEC..=3 * HOUR - 25 * SEC).contains(&left),
        "{left}"
    );

    // An address that is owed longer is in the file at once.
    let node = after(|node| {
        node.tick(MIN).run(20 * SEC).tick(10 * SEC);
        node.peek(250, -10 * SEC).peek(250, 10 * SEC);
        node.ticks(8).crash(2 * SEC, 0);
    });
    assert_eq!(
        node.guard.forward_hold().map(|(by, _)| by),
        Some(Duration::from_secs(70))
    );

    // A step in a start gap that was undone: the hold is no longer a quiet one.
    let node = after(|node| {
        node.stop(14 * HOUR, 0).run(HOUR);
        node.peek(250, -10 * MIN).peek(250, 10 * MIN);
        node.ticks(5).crash(MIN, 0);
    });
    assert!(!node.answers().1);
    assert_eq!(node.guard.trusted().unwrap_err().reason, Reason::Jump);
}

/// Accepted limits, no faults: a node that crashes nine seconds after each start never pays its
/// wait, and one that could not write for over a day asks for a person on a right clock.
#[test]
fn limits_a_wait_that_no_file_holds_is_not_paid() {
    let mut node = Server::new();
    node.stop(20 * HOUR, 0);
    let start = node.wall_ms;
    while node.answers().0 != Wait::Person {
        assert!(node.wall_ms - start < 5 * HOUR, "{:?}", node.answers());
        node.ticks(9).crash(SEC, 0);
    }
    assert!(node.wall_ms - start > 4 * HOUR);

    let node = after(|node| {
        node.room = false;
        node.run(24 * HOUR + MIN).crash(2 * SEC, 0);
    });
    assert_eq!(node.answers(), (Wait::Person, false));
}

/// S7 (row C20): a file that exists and cannot be read starts a hold that a person ends, from the
/// time of the read, with a warning that names the file. No file starts trusted, without a word.
#[test]
fn s7_a_file_that_cannot_be_read_needs_a_person() {
    let log = Log::start();
    let dir = TempDir::new("clock-file");
    let path = dir.join(FILE);
    assert_eq!(read(&path), None, "no file");
    assert_eq!(log.take(), Vec::<String>::new(), "no warning");

    let unknown = format!(
        r#"{{"last_trusted_at":"{t}","held":{{"reason":"sideways","jump_ms":0,"since":"{t}"}}}}"#,
        t = at(0).to_rfc3339()
    );
    for (case, bytes) in [
        ("cut short", Some("{\"last_trusted_at\": 12")),
        ("empty", Some("")),
        ("the wrong shape", Some(r#"{"name":"clock","value":[1,2]}"#)),
        ("an unknown reason", Some(unknown.as_str())),
        ("a directory", None),
    ] {
        if let Some(bytes) = bytes {
            std::fs::write(&path, bytes).expect("write");
        } else {
            std::fs::remove_file(&path).expect("remove");
            std::fs::create_dir(&path).expect("a directory where the file is");
        }
        let before = Timestamp::now();
        let saved = read(&path).expect(case);
        let after = Timestamp::now();
        let lines = log.take();
        assert_eq!(lines.len(), 1, "{case}: {lines:?}");
        assert!(
            lines[0].contains("WARN") && lines[0].contains(FILE),
            "{case}: {}",
            lines[0]
        );
        assert!(lines[0].contains("cannot be read"), "{case}: {}", lines[0]);
        let wall = saved.held.as_ref().expect(case).since;
        assert!(before <= wall && wall <= after, "{case}: from the read");
        assert_eq!(saved, unreadable(wall), "{case}");

        let guard = Guard::start(Some(saved), Instant::now(), wall);
        let now = now_of(&guard).expect(case);
        assert_eq!(
            (now.0.release, now.1, now.2, now.3),
            (Release::Person, true, true, false)
        );
        let finding = show(&now).expect(case);
        assert_eq!(finding.code, clock::HELD, "{case}");

        // The next write is a file again, with the hold.
        let kept = TempDir::new("clock-kept");
        let kept = kept.join(FILE);
        write(&kept, &guard.saved()).expect(case);
        assert_eq!(read(&kept), Some(guard.saved()), "{case}");
        assert_eq!(log.take(), Vec::<String>::new(), "{case}");
    }
}

/// S7: a file that the system refuses is read again, [`READS`] times in all, and counts as soon as
/// it can be read. One that cannot be parsed is held at once, and one that was there and is gone is
/// not a missing one.
#[test]
fn s7_a_refused_file_is_read_again_and_a_broken_one_is_not() {
    let log = Log::start();
    let dir = TempDir::new("clock-again");
    let path = dir.join(FILE);
    let saved = Saved {
        last_trusted_at: at(0),
        held: None,
    };
    // What `read` gives when `change` meets the file in the last pause, whether it warned, and how
    // many pauses there were. A directory lies where the file should: the system refuses it.
    let read_with = |change: &dyn Fn()| {
        let mut pauses = 0;
        let state = read_again(&path, || {
            pauses += 1;
            if pauses == READS - 1 {
                change();
            }
        });
        let held = state.as_ref().and_then(|state| state.held.as_ref());
        let unreadable = held.is_some_and(|held| held.reason == Reason::Unreadable);
        assert_eq!(log.take().len(), usize::from(unreadable), "a warning");
        (state, unreadable, pauses)
    };
    let refuse = || std::fs::create_dir(&path).expect("a directory where the file is");
    let allow = || std::fs::remove_dir(&path).expect("remove");

    refuse();
    let (state, _, pauses) = read_with(&|| {
        allow();
        write(&path, &saved).expect("written");
    });
    assert_eq!((state, pauses), (Some(saved), READS - 1), "it passed");

    std::fs::write(&path, "{").expect("write");
    let (_, unreadable, pauses) = read_with(&|| {});
    assert_eq!((unreadable, pauses), (true, 0), "broken: at once");

    std::fs::remove_file(&path).expect("remove");
    let (state, _, pauses) = read_with(&|| {});
    assert_eq!((state, pauses), (None, 0), "no file: at once");

    refuse();
    let (_, unreadable, pauses) = read_with(&|| {});
    assert_eq!((unreadable, pauses), (true, READS - 1), "it lasted");
    let (_, unreadable, _) = read_with(&allow);
    assert!(unreadable, "it was there, and is gone");

    assert_eq!(READ_AGAIN_AFTER * (READS - 1), Duration::from_secs(1));
}

/// S7 on the lock that a scanner or a backup takes: the real refusal of Windows, which ends when
/// that program closes the file.
#[cfg(windows)]
#[test]
fn s7_a_file_that_another_program_has_open_counts_once_it_is_closed() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let dir = TempDir::new("clock-shared");
    let path = dir.join(FILE);
    let saved = Saved {
        last_trusted_at: at(0),
        held: None,
    };
    write(&path, &saved).expect("written");
    let open = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .expect("open");
    let refusal = std::fs::read(&path).expect_err("another program has it open");
    assert_eq!(refusal.raw_os_error(), Some(32), "{refusal}");
    let mut open = Some(open);
    assert_eq!(read_again(&path, || drop(open.take())), Some(saved));
}

/// Makes every write of the file in `dir` fail: a directory lies where the new file is written.
fn block(dir: &TempDir) -> PathBuf {
    let blocked = dir.join("clock.json.tmp");
    std::fs::create_dir(&blocked).expect("a directory in the way");
    blocked
}

/// `write` gives the cause of a write that failed with the path of the step, and leaves the file as
/// it was; a value that cannot be encoded is a failure too.
#[test]
fn write_gives_the_cause_of_a_failure() {
    let dir = TempDir::new("clock-write");
    let path = dir.join(FILE);
    let saved = |wall| Saved {
        last_trusted_at: wall,
        held: None,
    };
    write(&path, &saved(at(0))).expect("written");
    assert_eq!(read(&path), Some(saved(at(0))));

    let blocked = block(&dir);
    let cause = std::fs::remove_file(&blocked)
        .expect_err("a directory")
        .to_string();
    let error = write(&path, &saved(at(1))).expect_err("a directory in the way");
    assert_eq!(error.to_string(), format!("{}: {cause}", blocked.display()));
    assert_eq!(read(&path), Some(saved(at(0))), "the file as it was");
    std::fs::remove_dir(&blocked).expect("remove");

    let before_the_calendar = Timestamp(at(0).0.replace_year(-1).expect("a year"));
    write(&path, &saved(before_the_calendar)).expect_err("a time the file cannot hold");
    assert_eq!(read(&path), Some(saved(at(0))), "the file as it was");
}

/// The tests that reach the guard of the process take turns, also under `cargo test`.
static PROCESS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs `run` with `state` (a controller's) and `logged` for `story`, then stops it.
async fn while_running<F: Future<Output = ()>>(
    dir: &TempDir,
    state: Option<AppState>,
    logged: Option<Now>,
    story: F,
) {
    let (stop, stopped) = watch::channel(false);
    tokio::join!(
        run(
            dir.path().to_owned(),
            state,
            ("n1".to_owned(), "7".to_owned()),
            logged,
            stopped,
        ),
        async {
            story.await;
            stop.send(true).expect("a receiver");
        }
    );
}

/// The way out on a controller.
fn out(dir: &TempDir) -> String {
    way_out(&dir.join(FILE), true, cfg!(windows))
}

/// The words of `lines`.
fn all_words(lines: &[String]) -> Vec<&str> {
    lines.iter().map(|line| words(line)).collect()
}

/// `run` warns at the first of the writes that fail, with the file and the cause, and again at the
/// first after one that succeeded.
#[tokio::test(start_paused = true)]
async fn f2_writes_that_fail_warn_once_until_one_succeeds() {
    let _turn = PROCESS.lock().await;
    clock::restore(None);
    let log = Log::start();
    let dir = TempDir::new("clock-full");
    let path = dir.join(FILE);
    let blocked = block(&dir);
    let cause = std::fs::remove_file(&blocked)
        .expect_err("a directory")
        .to_string();
    // The lines of the writes that failed, not those of the hold.
    let warnings = || {
        let mut lines = log.take();
        lines.retain(|line| line.contains("WARN") && line.contains(&cause));
        lines
    };
    while_running(&dir, Some(AppState::default()), None, async {
        // The looks at 0 to 9 s.
        tokio::time::sleep(Duration::from_millis(9_500)).await;
        let first = warnings();
        assert_eq!(first.len(), 1, "ten failures: {first:?}");
        assert!(first[0].contains(FILE), "{}", first[0]);
        let step = format!("error={}: {cause}", blocked.display());
        assert!(first[0].ends_with(&step), "{}", first[0]);
        assert!(
            first[0].contains("tried again at every look while the node runs"),
            "{}",
            first[0]
        );
        std::fs::remove_dir(&blocked).expect("remove");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(path.exists(), "there is room");
        assert_eq!(warnings(), Vec::<String>::new());
        block(&dir);
        // A change of the hold is due at once.
        clock::restore(Some(unreadable(Timestamp::now())));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let second = warnings();
        assert_eq!(second.len(), 1, "after a write that succeeded: {second:?}");
    })
    .await;
    clock::restore(None);
}

/// S2 of the recovery note: the file exists within three seconds after what stopped two of its
/// writes is gone, not a minute later.
#[tokio::test(start_paused = true)]
async fn f2_the_file_is_written_as_soon_as_a_write_can_succeed() {
    let _turn = PROCESS.lock().await;
    clock::restore(None);
    let dir = TempDir::new("clock-room");
    let path = dir.join(FILE);
    let blocked = block(&dir);
    while_running(&dir, Some(AppState::default()), None, async {
        // The looks at 0 and 1 s.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(!path.exists(), "no room");
        std::fs::remove_dir(&blocked).expect("remove");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(path.exists(), "three seconds later");
    })
    .await;
}

/// The file of a node that was last trusted `hours` ago, on the clock of this machine.
fn trusted_before(dir: &TempDir, hours: u64) {
    let last_trusted_at = Timestamp::now()
        .checked_sub(Duration::from_secs(hours * 3_600))
        .expect("a time");
    let saved = Saved {
        last_trusted_at,
        held: None,
    };
    write(&dir.join(FILE), &saved).expect("written");
}

/// Five looks of `run` from what `restore` logged, and the lines they gave.
async fn first_looks(dir: &TempDir, log: &Log, logged: Option<Now>) -> Vec<String> {
    while_running(
        dir,
        Some(AppState::default()),
        logged,
        tokio::time::sleep(Duration::from_millis(4_500)),
    )
    .await;
    log.take()
}

/// The texts: a node without the controller role names its own way out, at the start and while it
/// runs. It has no web UI to confirm the clock in.
#[tokio::test(start_paused = true)]
async fn texts_a_node_without_the_controller_role_names_its_own_way_out() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-agent");
    let end = format!(
        "; it is trusted again when {}",
        way_out(&dir.join(FILE), false, cfg!(windows))
    );
    assert_ne!(out(&dir), way_out(&dir.join(FILE), false, cfg!(windows)));
    trusted_before(&dir, 25);
    assert!(restore(dir.path(), false).is_some());
    let started = log.take();
    assert_eq!(started.len(), 1, "{started:?}");
    assert!(words(&started[0]).ends_with(&end), "{}", started[0]);
    // Nothing logged before, so that `run` writes the line itself.
    let looks = tokio::time::sleep(Duration::from_millis(4_500));
    while_running(&dir, None, None, looks).await;
    clock::restore(None);
    let running = log.take();
    assert_eq!(all_words(&running), all_words(&started));
}

/// The finding of a hold is among the notices of a controller while it lasts, and gives way to
/// that of the next one.
#[tokio::test(start_paused = true)]
async fn texts_the_finding_stands_on_the_controller_while_the_hold_lasts() {
    let _turn = PROCESS.lock().await;
    clock::restore(None);
    let dir = TempDir::new("clock-notice");
    let state = AppState::default();
    let two_looks = || tokio::time::sleep(Duration::from_secs(2));
    while_running(&dir, Some(state.clone()), None, async {
        two_looks().await;
        assert_eq!(state.notices_list(), Vec::new());
        for (jump_ms, release, code) in [
            (HOUR, Release::Wait, clock::JUMPED),
            (25 * HOUR, Release::Person, clock::HELD),
        ] {
            let jump = held(Reason::Jump, jump_ms, release);
            let finding = show(&(jump.clone(), true, true, true)).expect(code);
            assert_eq!(finding.code, code);
            let _held = testing::hold(jump);
            two_looks().await;
            assert_eq!(state.notices_list(), [finding]);
        }
        two_looks().await;
        assert_eq!(state.notices_list(), Vec::new(), "the hold ended");
    })
    .await;
}

/// A7: issuing held alone is no step that a text may size, since no wait of destruction is left.
#[test]
fn a7_issuing_held_alone_is_not_stepped() {
    let issuing = held(Reason::Jump, HOUR, Release::Person);
    let _held = testing::hold_issuing(issuing.clone());
    assert_eq!(current(), Some((issuing, false, true, false)));
}

/// C12: a start that holds nothing says so, and a jump before the first look of `run` is a line at
/// that look, since `restore` logged nothing of it.
#[tokio::test(start_paused = true)]
async fn c12_a_jump_before_the_first_look_is_a_line_at_that_look() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-start");
    let logged = restore(dir.path(), true);
    assert_eq!(logged, None);
    let lines = log.take();
    assert_eq!(all_words(&lines), ["the clock is not held at the start"]);
    assert!(lines[0].contains("INFO"), "{}", lines[0]);

    let jumped = testing::hold(held(Reason::Jump, 25 * HOUR, Release::Person));
    let lines = first_looks(&dir, &log, logged).await;
    drop(jumped);
    assert_eq!(
        all_words(&lines),
        [format!(
            "the clock is held: the clock of this node moved forward by 90000 s against the time \
             this node has run; it is trusted again when {}",
            out(&dir)
        )]
    );
}

/// C12: a quiet start gap is one line in all when nothing happens before the first look of `run`.
#[tokio::test(start_paused = true)]
async fn c12_a_start_gap_is_one_line_in_all() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-gap");
    trusted_before(&dir, 9);
    let logged = restore(dir.path(), true);
    let lines = log.take();
    let now = logged.as_ref().expect("held");
    assert_eq!(
        (now.0.reason, now.0.release, now.1, now.2, now.3),
        (Reason::StartGap, Release::Wait, true, false, false)
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(words(&lines[0]).starts_with("the clock is held after a start: "));
    assert_eq!(first_looks(&dir, &log, logged).await, Vec::<String>::new());
    clock::restore(None);
}

/// C12: a clock that is set back 30 s in that start gap before the first look of `run` loses
/// issuing, and the line at that look says so.
#[tokio::test(start_paused = true)]
async fn c12_issuing_lost_before_the_first_look_is_a_line_at_that_look() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-gap-back");
    trusted_before(&dir, 9);
    let logged = restore(dir.path(), true);
    assert_eq!(log.take().len(), 1);
    // What the guard holds after the step, by the rows of the core: the same wait, issuing lost.
    let now = Timestamp::now();
    let stepped_back = SavedHold {
        reason: Reason::StartGap,
        jump_ms: 9 * HOUR - 30 * SEC,
        since: now,
        destroy: true,
        issue: true,
        forward_ms: 0,
        forward_from: None,
        owed_ms: Some(32_400_000),
    };
    clock::restore(Some(Saved {
        last_trusted_at: now
            .checked_sub(Duration::from_secs(9 * 3_600))
            .expect("a time"),
        held: Some(stepped_back),
    }));
    let lines = first_looks(&dir, &log, logged).await;
    clock::restore(None);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = words(&lines[0]);
    assert!(line.starts_with("the clock is held: "), "{line}");
    assert!(
        line.ends_with(&format!(
            ", and for API tokens and approvals of takeover scripts when {}",
            out(&dir)
        )),
        "{line}"
    );
}

/// C12: after root deleted the file of a hold for a person, the last line of the log says that
/// nothing is held.
#[tokio::test(start_paused = true)]
async fn c12_the_start_after_root_deleted_the_file_says_that_nothing_is_held() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-deleted");
    trusted_before(&dir, 25);
    let logged = restore(dir.path(), true);
    assert_eq!(logged.expect("held").0.release, Release::Person);
    assert!(words(&log.take()[0]).ends_with(&format!("; it is trusted again when {}", out(&dir))));

    std::fs::remove_file(dir.join(FILE)).expect("root deletes it");
    let logged = restore(dir.path(), true);
    assert_eq!(logged, None);
    assert_eq!(
        all_words(&log.take()),
        ["the clock is not held at the start"]
    );
    assert_eq!(first_looks(&dir, &log, logged).await, Vec::<String>::new());
}

/// C12, S7: a file that cannot be read gives the warning of `read`, then the line of the hold, and
/// `run` adds none.
#[tokio::test(start_paused = true)]
async fn c12_an_unreadable_file_is_a_warning_and_the_line_of_the_hold() {
    let _turn = PROCESS.lock().await;
    let log = Log::start();
    let dir = TempDir::new("clock-garbage");
    std::fs::write(dir.join(FILE), "{").expect("write");
    let logged = restore(dir.path(), true);
    let lines = log.take();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("cannot be read"), "{}", lines[0]);
    assert_eq!(
        words(&lines[1]),
        format!(
            "the clock is held: this node could not read its saved clock state; it is trusted \
             again when {}",
            out(&dir)
        )
    );
    assert!(lines.iter().all(|line| line.contains("WARN")), "{lines:?}");
    assert_eq!(first_looks(&dir, &log, logged).await, Vec::<String>::new());
    clock::restore(None);
}
