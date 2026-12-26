//! The guard driven by synthetic looks: a monotonic instant and a wall time that move together
//! unless a test steps the wall clock.

use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use super::*;

const DAY_MS: i64 = 24 * 3_600 * 1_000;

/// The tests that reach the process guard take turns, also under `cargo test`.
static GLOBAL: Mutex<()> = Mutex::new(());

/// The wall time of the first look of a node.
fn w0() -> Timestamp {
    Timestamp::from_unix_nanos(1_800_000_000_000_000_000).expect("in range")
}

/// [`w0`] moved by `ms`.
fn at(ms: i64) -> Timestamp {
    Timestamp::from_unix_nanos(w0().unix_nanos() + i128::from(ms) * 1_000_000).expect("in range")
}

/// A node whose clocks a test advances.
struct Sim {
    guard: Guard,
    t0: Instant,
    mono_ms: i64,
    wall_ms: i64,
}

impl Sim {
    /// A node that starts at `w0 + start_ms` from `saved`.
    fn new(saved: Option<Saved>, start_ms: i64) -> Self {
        let t0 = Instant::now();
        Self {
            guard: Guard::start(saved, t0, at(start_ms)),
            t0,
            mono_ms: 0,
            wall_ms: start_ms,
        }
    }

    /// Advances both clocks by `ms`, steps the wall clock by `step_ms`, and looks.
    fn look(&mut self, ms: i64, step_ms: i64) -> &Guard {
        self.mono_ms += ms;
        self.wall_ms += ms + step_ms;
        let mono = self.t0 + Duration::from_millis(u64::try_from(self.mono_ms).expect("forward"));
        self.guard.look_at(mono, at(self.wall_ms), mono);
        &self.guard
    }
}

#[test]
fn a_step_over_five_seconds_holds() {
    let mut small = Sim::new(None, 0);
    assert_eq!(small.look(1_000, 4_000).trusted(), Ok(()));

    let mut sim = Sim::new(None, 0);
    let held = sim.look(1_000, 6_000).trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.jump_ms, held.release),
        (Reason::Jump, 6_000, Release::Wait)
    );
    assert_eq!(
        sim.guard.forward_hold(),
        Some((Duration::from_secs(6), at(7_000)))
    );
    assert_eq!(sim.guard.plausible().unwrap_err().release, Release::Person);

    let mut back = Sim::new(None, 0);
    assert_eq!(
        back.look(1_000, -6_000).trusted().unwrap_err().jump_ms,
        -6_000
    );
    assert_eq!(back.guard.forward_hold(), None);
}

#[test]
fn steps_of_four_seconds_every_second_hold_within_a_minute() {
    let mut sim = Sim::new(None, 0);
    let first = (1..=60_i64)
        .find(|_| sim.look(1_000, 4_000).trusted().is_err())
        .expect("held within a minute");
    assert!(first <= 15, "held at look {first}");
    for _ in 0..30 {
        sim.look(1_000, 4_000);
    }
    assert_eq!(
        sim.guard.trusted().unwrap_err().jump_ms,
        4_000 * (first + 30),
        "measured from the clock before the first step"
    );
}

#[test]
fn a_drift_of_a_few_milliseconds_a_minute_never_holds() {
    let mut sim = Sim::new(None, 0);
    // One look a second for a day: 5 ms a minute, and a step of 400 ms once an hour.
    for second in 1..=86_400 {
        let step = match second {
            s if s % 3_600 == 0 => 400,
            s if s % 12 == 0 => 1,
            _ => 0,
        };
        assert_eq!(
            sim.look(1_000, step).trusted(),
            Ok(()),
            "at second {second}"
        );
    }
}

#[test]
fn j_is_measured_from_the_last_trusted_look() {
    let mut sim = Sim::new(None, 0);
    sim.look(1_000, 4_000);
    sim.look(1_000, 6_000);
    sim.look(1_000, 3_000);
    assert_eq!(sim.guard.trusted().unwrap_err().jump_ms, 13_000);
}

#[test]
fn a_step_that_returns_ends_the_hold() {
    let mut sim = Sim::new(None, 0);
    assert_eq!(
        sim.look(1_000, 60_000).trusted().unwrap_err().jump_ms,
        60_000
    );
    assert_eq!(sim.look(1_000, -59_000).trusted(), Ok(()));
    assert_eq!(sim.guard.plausible(), Ok(()));
    assert_eq!(sim.guard.saved().held, None);
}

#[test]
fn a_hold_ends_after_waiting_the_jump_and_issuing_stays_held() {
    let mut sim = Sim::new(None, 0);
    let held = sim.look(1_000, 60_000).trusted().unwrap_err();
    assert_eq!(held.until, Some(at(1_000 + 60_000 + 60_000)));
    assert_eq!(
        sim.look(59_000, 0).trusted().unwrap_err().release,
        Release::Wait
    );
    assert_eq!(sim.look(1_000, 0).trusted(), Ok(()));
    assert_eq!(sim.guard.forward_hold(), None);
    let issuing = sim.guard.plausible().unwrap_err();
    assert_eq!((issuing.release, issuing.until), (Release::Person, None));
    assert_eq!(sim.look(1_000, 0).trusted(), Ok(()), "trusted looks go on");
}

#[test]
fn a_growing_jump_adds_its_growth_to_the_wait_left() {
    let mut sim = Sim::new(None, 0);
    sim.look(1_000, 60_000);
    assert_eq!(
        sim.look(30_000, 60_000).trusted().unwrap_err().jump_ms,
        120_000
    );
    assert_eq!(
        sim.look(89_000, 0).trusted().unwrap_err().release,
        Release::Wait
    );
    assert_eq!(
        sim.look(1_000, 0).trusted(),
        Ok(()),
        "the 30 s left and the 60 s more"
    );
}

#[test]
fn growth_within_the_tolerance_and_beyond_it_is_added_to_the_wait_left() {
    // A hold of 60 s at second 1, then a further step at second 31.
    let mut within = Sim::new(None, 0);
    within.look(1_000, 60_000);
    within.look(30_000, 5_000);
    assert_eq!(
        within.look(34_000, 0).trusted().unwrap_err().jump_ms,
        65_000
    );
    assert_eq!(
        within.look(1_000, 0).trusted(),
        Ok(()),
        "65 s after the hold began"
    );

    let mut beyond = Sim::new(None, 0);
    beyond.look(1_000, 60_000);
    beyond.look(30_000, 6_000);
    assert_eq!(
        beyond.look(35_000, 0).trusted().unwrap_err().jump_ms,
        66_000
    );
    assert_eq!(
        beyond.look(1_000, 0).trusted(),
        Ok(()),
        "66 s after the hold began"
    );
}

#[test]
fn steps_that_go_on_while_held_add_up_to_the_whole_jump_and_its_wait() {
    // 4 s every second for 100 s, then quiet: the baseline stays the last trusted look, and the
    // 100 s that passed count as waited.
    let mut sim = Sim::new(None, 0);
    for _ in 0..100 {
        sim.look(1_000, 4_000);
    }
    assert_eq!(sim.guard.trusted().unwrap_err().jump_ms, 400_000);
    assert_eq!(
        sim.look(299_000, 0).trusted().unwrap_err().release,
        Release::Wait
    );
    assert_eq!(
        sim.look(1_000, 0).trusted(),
        Ok(()),
        "300 s after the last step"
    );
}

#[test]
fn a_jump_over_a_day_waits_for_a_person() {
    let mut sim = Sim::new(None, 0);
    let held = sim.look(1_000, DAY_MS + 1_000).trusted().unwrap_err();
    assert_eq!((held.release, held.until), (Release::Person, None));
    assert_eq!(
        sim.look(3 * DAY_MS, 0).trusted().unwrap_err().release,
        Release::Person
    );
}

#[test]
fn a_torn_look_is_dropped() {
    let t0 = Instant::now();
    let mut guard = Guard::start(None, t0, w0());
    // The wall clock read 10 s after the first monotonic read, the second 10 s later too.
    guard.look_at(t0, at(10_000), t0 + Duration::from_secs(10));
    assert_eq!(guard.trusted(), Ok(()));
    guard.look_at(t0, at(10_000), t0);
    assert_eq!(
        guard.trusted().unwrap_err().jump_ms,
        10_000,
        "the same reading, whole"
    );
}

#[test]
fn the_start_gap_holds_destruction_only() {
    let saved = Saved {
        last_trusted_at: at(-90_000),
        held: None,
    };
    let mut sim = Sim::new(Some(saved), 0);
    let held = sim.guard.trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.jump_ms, held.release, held.until),
        (Reason::StartGap, 90_000, Release::Wait, Some(at(90_000)))
    );
    assert_eq!(sim.guard.plausible(), Ok(()));
    assert_eq!(sim.guard.forward_hold(), None);
    assert_eq!(sim.guard.saved().last_trusted_at, at(-90_000));
    assert_eq!(
        sim.look(89_000, 0).trusted().unwrap_err().reason,
        Reason::StartGap
    );
    assert_eq!(sim.look(1_000, 0).trusted(), Ok(()));
    assert_eq!(sim.guard.saved().held, None);

    let near = Saved {
        last_trusted_at: at(-4_000),
        held: None,
    };
    assert_eq!(Sim::new(Some(near), 0).guard.trusted(), Ok(()), "a restart");
}

#[test]
fn a_start_gap_over_a_day_waits_for_a_person() {
    let saved = Saved {
        last_trusted_at: at(-DAY_MS - 60_000),
        held: None,
    };
    let mut sim = Sim::new(Some(saved), 0);
    let held = sim.guard.trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.release),
        (Reason::StartGap, Release::Person)
    );
    assert_eq!(
        sim.look(2 * DAY_MS, 0).trusted().unwrap_err().release,
        Release::Person
    );
}

#[test]
fn a_start_behind_the_last_trusted_time_holds_issuing_too() {
    let saved = Saved {
        last_trusted_at: at(120_000),
        held: None,
    };
    let mut sim = Sim::new(Some(saved), 0);
    assert_eq!(sim.guard.trusted().unwrap_err().jump_ms, -120_000);
    assert_eq!(sim.guard.plausible().unwrap_err().reason, Reason::StartGap);
    assert_eq!(sim.guard.forward_hold(), None);
    assert_eq!(sim.look(120_000, 0).trusted(), Ok(()));
    assert_eq!(sim.guard.plausible().unwrap_err().release, Release::Person);
}

#[test]
fn a_saved_hold_survives_a_restart_and_waits_again() {
    let mut first = Sim::new(None, 0);
    first.look(0, 60_000);
    let saved = first.guard.saved();
    assert_eq!(saved.last_trusted_at, w0());
    assert_eq!(
        saved.held.as_ref().map(|held| (held.reason, held.jump_ms)),
        Some((Reason::Jump, 60_000))
    );
    // Restarted at once, the clock still 60 s ahead of the last trusted look.
    let mut second = Sim::new(Some(saved), 60_000);
    let held = second.guard.trusted().unwrap_err();
    assert_eq!((held.reason, held.jump_ms), (Reason::Jump, 60_000));
    assert_eq!(
        second.guard.forward_hold(),
        Some((Duration::from_secs(60), at(60_000)))
    );
    assert_eq!(
        second.look(59_000, 0).trusted().unwrap_err().release,
        Release::Wait
    );
    assert_eq!(second.look(1_000, 0).trusted(), Ok(()));
    assert_eq!(second.guard.plausible().unwrap_err().reason, Reason::Jump);
}

#[test]
fn a_restart_during_a_forward_hold_keeps_forward_hold_at_the_saved_jump() {
    let mut first = Sim::new(None, 0);
    first.look(1_000, 60_000);
    // Restarted 30 s later, the clock still 60 s ahead.
    let mut second = Sim::new(Some(first.guard.saved()), 61_000 + 30_000);
    let held = second.guard.trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.jump_ms, held.release),
        (Reason::StartGap, 90_000, Release::Wait),
        "the jump and the time stopped, not the second before the jump"
    );
    assert_eq!(
        second.guard.forward_hold(),
        Some((Duration::from_secs(60), at(61_000)))
    );
    assert_eq!(
        second.guard.plausible().unwrap_err().reason,
        Reason::StartGap
    );
    assert_eq!(second.look(90_000, 0).trusted(), Ok(()));
    assert_eq!(
        second.guard.forward_hold(),
        None,
        "with destruction trusted again"
    );
    assert_eq!(
        second.guard.plausible().unwrap_err().release,
        Release::Person
    );
}

#[test]
fn a_saved_jump_restarted_after_downtime_does_not_widen_forward_hold() {
    let mut first = Sim::new(None, 0);
    first.look(1_000, 60_000);
    // Off for a week, then started with the clock still 60 s ahead.
    let second = Sim::new(Some(first.guard.saved()), 61_000 + 7 * DAY_MS);
    let held = second.guard.trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.release),
        (Reason::StartGap, Release::Person)
    );
    assert_eq!(
        second.guard.forward_hold(),
        Some((Duration::from_secs(60), at(61_000))),
        "the saved jump alone, never the week"
    );
    assert_eq!(
        second.guard.plausible().unwrap_err().reason,
        Reason::StartGap,
        "issuing stays held"
    );
}

#[test]
fn a_restored_forward_hold_is_at_most_the_saved_jump_forward() {
    let saved = |jump_ms, forward_ms| Saved {
        last_trusted_at: w0(),
        held: Some(SavedHold {
            reason: Reason::Jump,
            jump_ms,
            since: w0(),
            destroy: true,
            issue: true,
            forward_ms,
            forward_from: None,
            owed_ms: None,
        }),
    };
    // Restarted at once, the clock still as far from the last trusted look as saved.
    let edited = Sim::new(Some(saved(60_000, i64::MAX)), 60_000);
    assert_eq!(
        edited.guard.forward_hold(),
        Some((Duration::from_secs(60), at(5_000)))
    );
    let back = Sim::new(Some(saved(-60_000, 60_000)), -60_000);
    assert_eq!(
        back.guard.forward_hold(),
        None,
        "a step back holds no reuse"
    );
}

#[test]
fn the_forward_hold_counts_from_the_look_that_saw_the_step_also_across_a_restart() {
    let mut first = Sim::new(None, 0);
    first.look(1_000, 0);
    // A jump that waits for a person, seen by the look at second 2: what was written up to
    // that look can be from before the jump.
    let jump_ms = DAY_MS + 60_000;
    first.look(1_000, jump_ms);
    let reading = Some((
        Duration::from_millis(jump_ms.unsigned_abs()),
        at(2_000 + jump_ms),
    ));
    assert_eq!(first.guard.forward_hold(), reading);
    first.look(3 * DAY_MS, 0);
    assert_eq!(
        first.guard.forward_hold(),
        reading,
        "a hold longer than its jump"
    );
    // Restarted: from the saved reading, with the forward amount.
    let second = Sim::new(Some(first.guard.saved()), first.wall_ms + 10_000);
    assert_eq!(second.guard.forward_hold(), reading);
    // A file whose reading lies after the restart reads as the restart.
    let mut edited = first.guard.saved();
    if let Some(held) = &mut edited.held {
        held.forward_from = Some(at(first.wall_ms + 60_000));
    }
    let third = Sim::new(Some(edited), first.wall_ms + 10_000);
    assert_eq!(
        third.guard.forward_hold().map(|(_, from)| from),
        Some(at(first.wall_ms + 10_000))
    );
}

#[test]
fn a_jump_that_grows_counts_from_the_look_that_saw_its_last_step() {
    let mut sim = Sim::new(None, 0);
    sim.look(1_000, 0);
    sim.look(1_000, 10_000);
    sim.look(1_000, 0);
    // A further step of 20 s, seen at 34 s of the wall clock: what was written until then, also
    // between the steps, is judged by the whole 30 s.
    sim.look(1_000, 20_000);
    assert_eq!(
        sim.guard.forward_hold(),
        Some((Duration::from_secs(30), at(34_000)))
    );
    let mut restarted = Sim::new(Some(sim.guard.saved()), sim.wall_ms);
    assert_eq!(
        restarted.look(0, 0).forward_hold().map(|(_, from)| from),
        Some(at(34_000))
    );
}

/// The process guard: the pair a restore makes is what `forward_hold` answers without an
/// override, and a confirm takes it away.
#[test]
fn the_process_guard_publishes_its_forward_hold() {
    let _global = GLOBAL.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Timestamp::now();
    let before = now.checked_sub(Duration::from_secs(60)).expect("a time");
    restore(Some(Saved {
        last_trusted_at: before,
        held: Some(SavedHold {
            reason: Reason::Jump,
            jump_ms: 60_000,
            since: now,
            destroy: true,
            issue: true,
            forward_ms: 60_000,
            forward_from: None,
            owed_ms: None,
        }),
    }));
    let reading = before.checked_add(TOLERANCE).expect("a time");
    assert_eq!(forward_hold(), Some((Duration::from_secs(60), reading)));
    confirm();
    assert_eq!(forward_hold(), None);
    restore(None);
}

#[test]
fn a_jump_waited_out_is_not_brought_back_by_a_restart() {
    let mut first = Sim::new(None, 0);
    first.look(1_000, 60_000);
    assert_eq!(first.look(60_000, 0).trusted(), Ok(()));
    let saved = first.guard.saved();
    assert_eq!(saved.held.as_ref().map(|held| held.forward_ms), Some(0));
    // Off for ten minutes: a start gap holds destruction again, the waited jump stays out.
    let second = Sim::new(Some(saved), 121_000 + 600_000);
    assert_eq!(second.guard.trusted().unwrap_err().reason, Reason::StartGap);
    assert_eq!(second.guard.forward_hold(), None);
}

#[test]
fn a_restart_after_the_wait_keeps_destruction_released_and_issuing_held() {
    let mut first = Sim::new(None, 0);
    first.look(1_000, 60_000);
    assert_eq!(first.look(60_000, 0).trusted(), Ok(()));
    let saved = first.guard.saved();
    assert_eq!(
        saved.held.as_ref().map(|held| (held.destroy, held.issue)),
        Some((false, true))
    );
    // A restart of two seconds.
    let mut second = Sim::new(Some(saved), 121_000 + 2_000);
    assert_eq!(second.guard.trusted(), Ok(()));
    assert_eq!(second.guard.forward_hold(), None);
    assert_eq!(second.guard.plausible().unwrap_err().reason, Reason::Jump);
    assert_eq!(second.look(1_000, 0).trusted(), Ok(()));
}

#[test]
fn a_start_gap_that_grew_keeps_issuing_held_across_a_restart() {
    let gap = Saved {
        last_trusted_at: at(-90_000),
        held: None,
    };
    let mut first = Sim::new(Some(gap), 0);
    assert_eq!(first.guard.plausible(), Ok(()));
    first.look(1_000, 60_000);
    assert_eq!(
        first.guard.plausible().unwrap_err().reason,
        Reason::StartGap
    );
    let mut second = Sim::new(Some(first.guard.saved()), 61_000 + 2_000);
    assert_eq!(
        second.guard.plausible().unwrap_err().reason,
        Reason::StartGap
    );
    assert_eq!(
        second.look(1_000, 0).trusted().unwrap_err().reason,
        Reason::StartGap
    );
}

#[test]
fn a_file_without_the_two_answers_holds_both() {
    let old = format!(
        r#"{{"last_trusted_at":"{}","held":{{"reason":"start_gap","jump_ms":90000,"since":"{}"}}}}"#,
        at(-90_000).to_rfc3339(),
        at(0).to_rfc3339()
    );
    let saved: Saved = serde_json::from_str(&old).expect("an older file");
    let held = saved.held.as_ref().expect("a hold");
    assert_eq!((held.destroy, held.issue), (true, true));
    let sim = Sim::new(Some(saved), 0);
    assert_eq!(sim.guard.trusted().unwrap_err().reason, Reason::StartGap);
    assert_eq!(sim.guard.plausible().unwrap_err().reason, Reason::StartGap);
}

#[test]
fn a_file_with_and_without_the_forward_reading_restores() {
    let file = |from: &str| {
        format!(
            r#"{{"last_trusted_at":"{}","held":{{"reason":"jump","jump_ms":60000,"since":"{}","forward_ms":60000{from}}}}}"#,
            at(0).to_rfc3339(),
            at(60_000).to_rfc3339()
        )
    };
    let restored = |text: String| {
        let saved: Saved = serde_json::from_str(&text).expect("a file");
        Sim::new(Some(saved), 60_000).guard.forward_hold()
    };
    // A file of the earlier version counts from its last trusted time.
    assert_eq!(
        restored(file("")),
        Some((Duration::from_secs(60), at(5_000)))
    );
    let from = format!(r#","forward_from":"{}""#, at(30_000).to_rfc3339());
    assert_eq!(
        restored(file(&from)),
        Some((Duration::from_secs(60), at(35_000)))
    );
    // Without a forward amount the reading stays out of the file.
    let gap = Saved {
        last_trusted_at: at(-90_000),
        held: None,
    };
    let written = serde_json::to_string(&Sim::new(Some(gap), 0).guard.saved()).expect("json");
    assert!(!written.contains("forward_from"), "{written}");
}

#[test]
fn a_start_gap_is_not_released_by_a_step_back_of_the_gap() {
    let saved = Saved {
        last_trusted_at: at(-7 * DAY_MS),
        held: None,
    };
    let mut sim = Sim::new(Some(saved), 0);
    assert_eq!(sim.guard.trusted().unwrap_err().release, Release::Person);
    let held = sim.look(1_000, -7 * DAY_MS).trusted().unwrap_err();
    assert_eq!(
        (held.reason, held.release),
        (Reason::StartGap, Release::Person)
    );
    assert_eq!(
        sim.guard.plausible().unwrap_err().reason,
        Reason::StartGap,
        "a step during the hold holds issuing too"
    );
}

#[test]
fn confirm_ends_a_wait_early() {
    let mut sim = Sim::new(None, 0);
    sim.look(1_000, 60_000);
    sim.look(10_000, 0);
    sim.guard.confirm();
    assert_eq!(sim.guard.trusted(), Ok(()));
    assert_eq!(sim.guard.plausible(), Ok(()));
    assert_eq!(sim.guard.saved().held, None);
    assert_eq!(
        sim.look(1_000, 0).trusted(),
        Ok(()),
        "measured from the confirmed clock"
    );
}

#[test]
fn the_test_override_is_per_thread() {
    let _global = GLOBAL.lock().unwrap_or_else(PoisonError::into_inner);
    let held = Held {
        reason: Reason::Jump,
        jump_ms: 3_600_000,
        since: w0(),
        release: Release::Wait,
        until: None,
    };
    let jump = testing::hold(held.clone());
    assert_eq!(trusted_now(), Err(held.clone()));
    assert_eq!(forward_hold(), Some((Duration::from_secs(3_600), w0())));
    let other = std::thread::spawn(|| (trusted_now().is_ok(), forward_hold()))
        .join()
        .expect("the other thread");
    assert_eq!(other, (true, None));
    drop(jump);
    assert!(trusted_now().is_ok());

    let _gap = testing::hold(Held {
        reason: Reason::StartGap,
        ..held.clone()
    });
    assert!(plausible_now().is_ok());
    assert_eq!(forward_hold(), None);
    assert_eq!(trusted_now().unwrap_err().reason, Reason::StartGap);
    confirm();
    assert!(trusted_now().is_ok(), "a confirm ends this thread's hold");

    let _issuing = testing::hold_issuing(Held {
        release: Release::Person,
        ..held
    });
    assert!(trusted_now().is_ok(), "the wait is over");
    assert_eq!(plausible_now().unwrap_err().release, Release::Person);
    assert_eq!(forward_hold(), None);
}

#[test]
fn a_bound_a_step_back_could_hold_open_has_passed() {
    let _global = GLOBAL.lock().unwrap_or_else(PoisonError::into_inner);
    let limit = Duration::from_secs(30);
    assert!(!passed(at(0), at(29_999), limit));
    assert!(passed(at(0), at(30_000), limit));
    // A clock that stands before the start, beyond the tolerance and within it.
    assert!(passed(at(0), at(-5_001), limit));
    assert!(!passed(at(0), at(-5_000), limit));
    let _held = testing::hold_issuing(Held {
        reason: Reason::Jump,
        jump_ms: -3_600_000,
        since: at(0),
        release: Release::Person,
        until: None,
    });
    assert!(passed(at(0), at(0), limit), "issuing held");
}

/// The rows of the guard's contract, each test named by its row. The clock's debt, how much it
/// has gained on the uptime since its slowest point, gives the wait for any order of steps and
/// returns, and the file carries what is left of it over a restart. A step is looked at when it
/// is made and every restart goes through the file's JSON, so a wait is exact to the millisecond.
mod rows {
    use super::*;

    const SEC: i64 = 1_000;
    const MIN: i64 = 60 * SEC;
    const HOUR: i64 = 60 * MIN;

    /// Destruction: free, held for so many milliseconds more, or until a person confirms.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Wait {
        Free,
        Left(i64),
        Person,
    }
    use self::Wait::{Free, Left, Person};

    impl Sim {
        /// Steps the wall clock by `ms`, and looks at once.
        fn step(&mut self, ms: i64) -> &mut Self {
            self.look(0, ms);
            self
        }

        /// Runs for `ms`, a look a minute.
        fn run(&mut self, ms: i64) -> &mut Self {
            let mut left = ms;
            while left > 0 {
                let next = left.min(MIN);
                self.look(next, 0);
                left -= next;
            }
            self
        }

        /// Stops, stays off for `ms` while the wall clock is moved by `moved_ms`, and starts from
        /// the file.
        fn off(&mut self, ms: i64, moved_ms: i64) -> &mut Self {
            let file = serde_json::to_string(&self.guard.saved()).expect("json");
            let saved = serde_json::from_str(&file).expect("a file");
            *self = Sim::new(Some(saved), self.wall_ms + ms + moved_ms);
            self
        }

        /// Destruction, and whether issuing is held.
        fn answers(&self) -> (Wait, bool) {
            let wait = match self.guard.trusted() {
                Ok(()) => Free,
                Err(held) if held.release == Release::Person => {
                    assert_eq!(held.until, None, "a person's hold shows no end");
                    Person
                }
                Err(held) => Left(ms_of(held.until.expect("an end")) - self.wall_ms),
            };
            if let Err(held) = self.guard.plausible() {
                assert_eq!((held.release, held.until), (Release::Person, None));
            }
            (wait, self.guard.plausible().is_err())
        }

        /// The hold of destruction.
        fn destroy(&self) -> Held {
            self.guard.trusted().expect_err("destruction is held")
        }

        /// The hold of issuing.
        fn issue(&self) -> Held {
            self.guard.plausible().expect_err("issuing is held")
        }

        /// The hold in the file.
        fn kept(&self) -> SavedHold {
            self.guard.saved().held.expect("a saved hold")
        }

        /// `forward_hold`: the amount, and the reading in milliseconds after `w0`.
        fn forward(&self) -> Option<(i64, i64)> {
            let (by, reading) = self.guard.forward_hold()?;
            Some((i64::try_from(by.as_millis()).expect("ms"), ms_of(reading)))
        }

        /// Runs to the end of the wait, two days at most, with a step of `turn`, in turn, after
        /// each hour of it, and gives how long the wait was and how many steps it met.
        fn waited_with(&mut self, turn: &[i64]) -> (i64, i64) {
            let (mut waited, mut steps) = (0, 0);
            for step in turn.iter().cycle().take(48) {
                let next = match self.answers().0 {
                    Free => break,
                    Left(left) => left.min(HOUR),
                    Person => panic!("a wait of small steps needs a person"),
                };
                self.run(next);
                waited += next;
                if self.answers().0 != Free {
                    self.step(*step);
                    steps += 1;
                }
            }
            (waited, steps)
        }
    }

    /// Milliseconds after `w0`.
    fn ms_of(time: Timestamp) -> i64 {
        i64::try_from((time.unix_nanos() - w0().unix_nanos()) / 1_000_000).expect("ms")
    }

    /// S1, S2, the measured case (a) and row C9: off for 14 h, then six restarts of a minute,
    /// each after 49 min. The time waited counts and only the time stopped is added.
    #[test]
    fn s1_s2_restarts_in_a_wait_keep_the_time_waited() {
        let mut sim = Sim::new(None, 0);
        sim.off(14 * HOUR, 0);
        assert_eq!(sim.answers(), (Left(14 * HOUR), false));
        assert_eq!(sim.destroy().jump_ms, 14 * HOUR);
        for _ in 0..6 {
            sim.run(49 * MIN).off(MIN, 0);
        }
        assert_eq!(sim.answers(), (Left(9 * HOUR + 12 * MIN), false));
        assert_eq!(sim.destroy().jump_ms, 14 * HOUR + 6 * MIN);
        sim.run(9 * HOUR + 12 * MIN - 1);
        assert_eq!(sim.answers(), (Left(1), false));
        sim.run(1);
        assert_eq!(sim.answers(), (Free, false));
    }

    /// S1, (b): off for 13 h, up for 2 h, off for 13 h. The wait left is 24 h, the jump 26 h.
    #[test]
    fn s1_a_summed_jump_over_a_day_needs_a_person() {
        let mut sim = Sim::new(None, 0);
        sim.off(13 * HOUR, 0).run(2 * HOUR).off(13 * HOUR, 0);
        assert_eq!(sim.answers(), (Person, false));
        assert_eq!(sim.destroy().jump_ms, 26 * HOUR);
    }

    /// S1: the jump of a hold of issuing alone is no part of a new wait.
    #[test]
    fn s1_a_restart_after_the_wait_waits_the_time_stopped_alone() {
        let mut sim = Sim::new(None, 0);
        sim.step(-24 * HOUR).run(24 * HOUR);
        assert_eq!(sim.answers(), (Free, true));
        sim.off(MIN, 0);
        assert_eq!(sim.answers(), (Left(MIN), true));
        assert_eq!(sim.destroy().jump_ms, MIN);
    }

    /// S1: a hold that holds neither answer is read as no hold.
    #[test]
    fn s1_a_hold_with_neither_answer_held_is_read_as_no_hold() {
        let empty = |last_trusted_ms| Saved {
            last_trusted_at: at(last_trusted_ms),
            held: Some(SavedHold {
                reason: Reason::Jump,
                jump_ms: DAY_MS + 1,
                since: w0(),
                destroy: false,
                issue: false,
                forward_ms: HOUR,
                forward_from: Some(w0()),
                owed_ms: Some(3_600_000),
            }),
        };
        let behind = Sim::new(Some(empty(30 * MIN)), 0);
        assert_eq!(behind.answers(), (Left(30 * MIN), true));
        assert_eq!(behind.destroy().reason, Reason::StartGap);
        assert_eq!(
            (behind.destroy().jump_ms, behind.issue().jump_ms),
            (-30 * MIN, -30 * MIN)
        );
        let level = Sim::new(Some(empty(0)), 0);
        assert_eq!(level.answers(), (Free, false));
    }

    /// S3, S4 and S3's debt: off for 14 h, up for 5 h, and set back 3 h in a stop of a minute.
    /// The wait is whole again and issuing is lost; a growth after the start is added.
    #[test]
    fn s3_s4_a_clock_set_back_while_stopped_waits_whole_again_and_loses_issuing() {
        let mut sim = Sim::new(None, 0);
        sim.off(14 * HOUR, 0).run(5 * HOUR).off(MIN, -3 * HOUR);
        assert_eq!(sim.answers(), (Left(14 * HOUR), true));
        assert_eq!(sim.destroy().reason, Reason::StartGap);
        sim.step(10 * MIN);
        assert_eq!(sim.answers(), (Left(14 * HOUR + 10 * MIN), true));
    }

    /// S3: a trusted clock set back while stopped waits the way back.
    #[test]
    fn s3_a_trusted_clock_set_back_while_stopped_waits_the_way_back() {
        let mut sim = Sim::new(None, 0);
        sim.run(MIN).off(2 * SEC, -30 * SEC);
        assert_eq!(sim.answers(), (Left(28 * SEC), true));
        assert_eq!(sim.destroy().jump_ms, -28 * SEC);
    }

    /// S3 (F280 2A): the wait after a step back starts again at a restart.
    #[test]
    fn s3_the_wait_after_a_step_back_starts_again_at_a_restart() {
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).run(4 * HOUR).off(5 * SEC, 0);
        assert_eq!(sim.answers(), (Left(10 * HOUR), true));
    }

    /// S3: a return has ended the wait after a step back, and a restart does not bring it back,
    /// unless the clock is set back while the node is stopped.
    #[test]
    fn s3_a_restart_does_not_bring_back_what_a_return_ended() {
        let mut sim = Sim::new(None, 0);
        // Three hours fast and waited out, an hour slow, and right again: 3 h under the base.
        sim.step(3 * HOUR).run(3 * HOUR).step(-4 * HOUR);
        sim.run(10 * MIN).step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), false));
        assert_eq!(sim.destroy().jump_ms, -3 * HOUR);
        sim.run(30 * MIN).off(10 * SEC, 0);
        assert_eq!(sim.answers(), (Left(30 * MIN + 10 * SEC), false));
        assert_eq!(sim.destroy().reason, Reason::Jump);
        sim.step(-6 * SEC);
        assert_eq!(sim.answers(), (Left(30 * MIN + 10 * SEC), true));

        let mut set_back = Sim::new(None, 0);
        set_back.step(3 * HOUR).run(3 * HOUR).step(-4 * HOUR);
        set_back.run(10 * MIN).step(HOUR).run(30 * MIN);
        set_back.off(10 * SEC, -20 * SEC);
        assert_eq!(set_back.answers(), (Left(3 * HOUR + 10 * SEC), true));
    }

    /// S4 (row C4): after a restart in a hold of issuing no return frees it, only the confirm.
    #[test]
    fn s4_issuing_held_over_a_restart_is_freed_by_the_confirm_alone() {
        for way in [-1, 1] {
            let mut sim = Sim::new(None, 0);
            sim.step(way * HOUR).off(2 * SEC, 0).step(-way * HOUR);
            assert!(sim.answers().1, "right again, {way}");
            sim.run(3 * HOUR);
            assert_eq!(sim.answers(), (Free, true), "a while later, {way}");
            sim.guard.confirm();
            assert_eq!(sim.answers(), (Free, false), "confirmed, {way}");
        }
    }

    /// S4, A3: issuing shows how far the clock is from where it was last trusted, also when the
    /// file held issuing alone; destruction shows the stop.
    #[test]
    fn s4_a3_issuing_shows_the_way_from_where_it_was_trusted() {
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).run(10 * HOUR).off(14 * HOUR, 0);
        assert_eq!(sim.answers(), (Left(14 * HOUR), true));
        assert_eq!(
            (sim.destroy().jump_ms, sim.issue().jump_ms),
            (14 * HOUR, 4 * HOUR)
        );
    }

    /// S5, L3, A4: the reading is that of the look that saw the last step, also after a restart.
    #[test]
    fn s5_a4_the_reading_is_that_of_the_last_step_also_after_a_restart() {
        let mut sim = Sim::new(None, 0);
        sim.step(MIN).run(10 * SEC).step(MIN).run(10 * SEC);
        let read = sim.wall_ms - 10 * SEC;
        assert_eq!(sim.forward(), Some((2 * MIN, read)));
        sim.off(MIN, 0);
        assert_eq!(sim.forward(), Some((2 * MIN, read)));
    }

    /// S5: a step that was undone stays a jump over a reboot, with its `since`; no size is shown.
    #[test]
    fn s5_a_step_that_was_undone_stays_a_jump_over_a_reboot() {
        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(30 * MIN).step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), false));
        sim.off(MIN, 0);
        assert_eq!(sim.answers(), (Left(HOUR + MIN), false));
        let held = sim.destroy();
        assert_eq!((held.reason, held.since), (Reason::Jump, at(-HOUR)));
        assert!(!sim.guard.stepped());
    }

    /// S5: a start gap stays one over a restart, from its own start within the tolerance and from
    /// the new start beyond it. With a step in it that was undone it is a jump (L5).
    #[test]
    fn s5_a_start_gap_stays_one_until_a_step_in_it_returns() {
        let mut sim = Sim::new(None, 0);
        sim.off(14 * HOUR, 0).run(HOUR).off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Left(13 * HOUR + 2 * SEC), false));
        let held = sim.destroy();
        assert_eq!((held.reason, held.since), (Reason::StartGap, at(14 * HOUR)));
        sim.off(MIN, 0);
        let held = sim.destroy();
        assert_eq!(
            (held.reason, held.since),
            (Reason::StartGap, at(sim.wall_ms))
        );
        sim.step(-10 * MIN).run(10 * SEC).step(10 * MIN);
        assert_eq!(sim.destroy().reason, Reason::Jump);
        sim.off(MIN, 0);
        assert_eq!(sim.destroy().reason, Reason::Jump);
        assert!(!sim.answers().1);
    }

    /// S5: a jump keeps its reason and `since` over a gap within the tolerance; one that holds
    /// issuing is a start gap from the start after a longer one.
    #[test]
    fn s5_a_jump_that_holds_issuing_is_a_start_gap_after_a_gap() {
        let mut sim = Sim::new(None, 0);
        sim.step(HOUR).run(10 * MIN).off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Left(50 * MIN + 2 * SEC), true));
        let held = sim.destroy();
        assert_eq!((held.reason, held.since), (Reason::Jump, at(HOUR)));
        sim.off(MIN, 0);
        let held = sim.destroy();
        assert_eq!(
            (held.reason, held.since),
            (Reason::StartGap, at(sim.wall_ms))
        );
    }

    /// `wait.cap` (S5, A4): after a start in a hold only what was written before that start can be
    /// from another clock; a step after it covers what was written until then.
    #[test]
    fn a4_cap_a_lease_written_after_the_start_is_judged_as_it_is() {
        let mut sim = Sim::new(None, 0);
        sim.step(10 * HOUR).run(MIN).off(MIN, -10 * HOUR);
        let start = sim.wall_ms;
        sim.run(2 * MIN);
        let (by, reading) = sim.forward().expect("a forward hold");
        assert_eq!((by, reading), (10 * HOUR, start));
        // A binding counts as from before the step when its client time is not after the reading.
        assert!(
            start + MIN > reading,
            "a lease of the minute after the start"
        );
        assert!(start - MIN <= reading, "a lease from before the start");
        sim.step(10 * MIN).run(MIN);
        assert_eq!(
            sim.forward(),
            Some((10 * HOUR + 10 * MIN, sim.wall_ms - MIN))
        );
        sim.off(MIN, -20 * MIN);
        assert_eq!(sim.forward().map(|(_, from)| from), Some(sim.wall_ms));
    }

    /// The file v0.0.13 leaves in a hold of destruction: the last trusted look at `w0`, no
    /// `owed_ms`.
    fn released_file(reason: Reason, jump_ms: i64, issue: bool) -> Saved {
        let running = reason == Reason::Jump && jump_ms > 0;
        Saved {
            last_trusted_at: w0(),
            held: Some(SavedHold {
                reason,
                jump_ms,
                since: at(jump_ms),
                destroy: true,
                issue,
                forward_ms: if running { jump_ms } else { 0 },
                forward_from: running.then(w0),
                owed_ms: None,
            }),
        }
    }

    /// S6 (row C14): a file of v0.0.13 is read by its own rule once: the larger of its jump and
    /// the gap, with its sign.
    #[test]
    fn s6_a_file_of_the_released_version_waits_the_larger_of_its_jump_and_the_gap() {
        // At +13 h, an hour later.
        let sim = Sim::new(
            Some(released_file(Reason::Jump, 13 * HOUR, true)),
            14 * HOUR,
        );
        assert_eq!(sim.answers(), (Left(14 * HOUR), true));
        assert_eq!(sim.destroy().jump_ms, 14 * HOUR);
        // At -13 h, an hour later.
        let sim = Sim::new(
            Some(released_file(Reason::Jump, -13 * HOUR, true)),
            -12 * HOUR,
        );
        assert_eq!(sim.answers(), (Left(13 * HOUR), true));
        assert_eq!(sim.destroy().jump_ms, -13 * HOUR);
        // Off for 14 h, up for 1 h, and set back 23 h while stopped: issuing is lost.
        let sim = Sim::new(
            Some(released_file(Reason::StartGap, 14 * HOUR, false)),
            -8 * HOUR,
        );
        assert_eq!(sim.answers(), (Left(14 * HOUR), true));
        assert_eq!(sim.destroy().reason, Reason::StartGap);
        // At +2 h, off for 8 h, for 22 h, and for a millisecond more.
        for (off, wait) in [
            (8 * HOUR, Left(10 * HOUR)),
            (22 * HOUR, Left(24 * HOUR)),
            (22 * HOUR + 1, Person),
        ] {
            let sim = Sim::new(
                Some(released_file(Reason::Jump, 2 * HOUR, true)),
                2 * HOUR + off,
            );
            assert_eq!(sim.answers(), (wait, true), "off {off} ms");
        }
        // Off for 30 h: a person, also after the update.
        let sim = Sim::new(
            Some(released_file(Reason::StartGap, 30 * HOUR, false)),
            30 * HOUR + 5 * SEC,
        );
        assert_eq!(sim.answers(), (Person, false));
    }

    /// The types of v0.0.13 that read and write the file, frozen here.
    mod v0_0_13 {
        use serde::{Deserialize, Serialize};

        use crate::Timestamp;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Reason {
            Jump,
            StartGap,
            Disagrees,
        }

        const fn held_before() -> bool {
            true
        }

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct SavedHold {
            pub reason: Reason,
            pub jump_ms: i64,
            pub since: Timestamp,
            #[serde(default = "held_before")]
            pub destroy: bool,
            #[serde(default = "held_before")]
            pub issue: bool,
            #[serde(default)]
            pub forward_ms: i64,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub forward_from: Option<Timestamp>,
        }

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct Saved {
            pub last_trusted_at: Timestamp,
            pub held: Option<SavedHold>,
        }
    }

    /// S6 and F1 (row C16): v0.0.13 reads the new file and drops the one field it does not know,
    /// and its file reads here without it. It counts its gap from `last_trusted_at`, which lies the
    /// wait left before the look, so it waits at least what is owed. It cannot read a hold of an
    /// unreadable file.
    #[test]
    fn s6_f1_the_released_version_reads_the_new_file_and_the_reverse() {
        let mut sim = Sim::new(None, 0);
        sim.step(13 * HOUR).run(HOUR);
        let new = serde_json::to_string(&sim.guard.saved()).expect("json");
        assert!(new.contains(r#""owed_ms":43200000"#), "{new}");
        let read: v0_0_13::Saved = serde_json::from_str(&new).expect("v0.0.13 reads it");
        assert_eq!(read.last_trusted_at, at(sim.wall_ms - 12 * HOUR));
        let held = read.held.clone().expect("a hold");
        assert_eq!(
            (held.reason, held.jump_ms, held.destroy, held.issue),
            (v0_0_13::Reason::Jump, 13 * HOUR, true, true)
        );
        assert_eq!(held.forward_ms, 13 * HOUR);
        let back = serde_json::to_string(&read).expect("json");
        assert!(!back.contains("owed_ms"), "{back}");
        let again: Saved = serde_json::from_str(&back).expect("read here");
        assert_eq!(again.held.expect("a hold").owed_ms, None);

        let unreadable = new.replace("\"jump\"", "\"unreadable\"");
        let error = serde_json::from_str::<v0_0_13::Saved>(&unreadable)
            .expect_err("v0.0.13 cannot read it")
            .to_string();
        assert!(error.contains("unknown variant `unreadable`"), "{error}");
    }

    /// S7: the state that `read` gives for a file it cannot read, read at `w0`.
    fn unreadable() -> Saved {
        Saved {
            last_trusted_at: at(-48 * HOUR),
            held: Some(SavedHold {
                reason: Reason::Unreadable,
                jump_ms: 0,
                since: w0(),
                destroy: true,
                issue: true,
                forward_ms: 0,
                forward_from: None,
                owed_ms: Some(172_800_000),
            }),
        }
    }

    /// S7 (row C20): an unreadable file needs a person, with a jump of 0 in both answers, and
    /// keeps its reason and `since` at every start, also with the clock set back.
    #[test]
    fn s7_an_unreadable_file_needs_a_person_at_every_start() {
        let mut sim = Sim::new(Some(unreadable()), 0);
        assert_eq!(sim.answers(), (Person, true));
        assert_eq!(sim.look(SEC, 0).trusted().unwrap_err().jump_ms, 0);
        assert_eq!(sim.answers(), (Person, true));
        assert_eq!((sim.destroy().jump_ms, sim.issue().jump_ms), (0, 0));
        assert!(!sim.guard.stepped());
        sim.run(25 * HOUR);
        assert_eq!(sim.answers(), (Person, true));
        for (off, moved) in [(5 * SEC, 0), (3 * HOUR, 0), (SEC, -24 * HOUR)] {
            sim.off(off, moved);
            assert_eq!(sim.answers(), (Person, true), "off {off}, moved {moved}");
            let held = sim.destroy();
            assert_eq!((held.reason, held.since), (Reason::Unreadable, w0()));
        }
        sim.guard.confirm();
        sim.off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Free, false));
    }

    /// L0a: a torn read is read again, ten reads at most, and then the last is taken; 100 ms
    /// between the two monotonic reads is not torn.
    #[test]
    fn l0a_a_torn_read_is_read_again_ten_times_at_most() {
        let t0 = Instant::now();
        let read = |n: u64, apart_ms: u64| {
            let before = t0 + Duration::from_secs(n);
            let wall = w0().checked_add(Duration::from_secs(n)).expect("a time");
            (before, wall, before + Duration::from_millis(apart_ms))
        };
        let supply = [read(1, 101), read(2, 5_000), read(3, 100), read(4, 0)];
        let mut reads = 0;
        let got = whole(|| {
            reads += 1;
            supply[reads - 1]
        });
        assert_eq!((got, reads), (supply[2], 3));

        let mut reads = 0;
        let got = whole(|| {
            reads += 1;
            assert!(reads <= 10, "a read after the tenth");
            read(reads, 200)
        });
        assert_eq!((got, reads), (read(10, 200), 10));
    }

    /// L0a, A5: the guard of the process looks and starts through these two. Both read again
    /// while torn, and a look that stays torn hands out the time before the step.
    #[test]
    fn l0a_a5_a_look_and_a_start_read_again_while_torn() {
        let mut sim = Sim::new(None, 0);
        sim.run(MIN);
        let (t0, torn) = (sim.t0, Duration::from_secs(5));
        let read = |secs: u64, moved: i64, apart: Duration| {
            let ms = i64::try_from(secs).expect("a number") * SEC;
            let before = t0 + Duration::from_secs(secs);
            (before, at(ms + moved), before + apart)
        };
        let supply = [
            read(61, HOUR, torn),
            read(62, HOUR, torn),
            read(63, 0, Duration::ZERO),
        ];
        let mut reads = 0;
        let mut next = || {
            reads += 1;
            supply[reads - 1]
        };
        assert_eq!(sim.guard.look(&mut next), at(63 * SEC));
        assert_eq!(reads, 3, "a look");
        reads = 0;
        let started = Guard::now(None, || {
            reads += 1;
            supply[reads - 1]
        });
        assert_eq!(reads, 3, "a start");
        assert_eq!(started.saved().last_trusted_at, at(63 * SEC));

        let stepped = read(70, HOUR, torn);
        assert_eq!(sim.guard.look(|| stepped), at(75 * SEC), "ten torn reads");
        assert_eq!(sim.answers(), (Free, false));
    }

    /// L0a, A5 (row C2): a torn look changes nothing, and the time handed out with it is the one
    /// before the step plus the uptime since; the next whole look sees the step.
    #[test]
    fn l0a_a5_a_torn_look_hands_out_the_time_before_the_step() {
        let mut sim = Sim::new(None, 0);
        sim.run(MIN);
        let mono = sim.t0 + Duration::from_secs(60);
        let wall = at(MIN + 30 * HOUR);
        let after = mono + Duration::from_millis(101);
        let file = sim.guard.saved();
        sim.guard.look_at(mono, wall, after);
        assert_eq!(sim.answers(), (Free, false));
        assert_eq!(sim.guard.saved(), file);
        assert_eq!(sim.guard.time_at(mono, wall, after), at(MIN + 101));
        let paused = mono + Duration::from_secs(3_600);
        assert_eq!(sim.guard.time_at(mono, wall, paused), at(MIN + HOUR));
        // Torn looks in a row: the time runs on.
        for n in 1..=200 {
            let before = mono + Duration::from_secs(n);
            let after = before + Duration::from_millis(500);
            sim.guard.look_at(before, wall, after);
            let ms = i64::try_from(n).expect("a number") * SEC;
            assert_eq!(sim.guard.time_at(before, wall, after), at(MIN + ms + 500));
        }
        // A whole look hands out its own reading.
        let whole = mono + Duration::from_millis(100);
        assert_eq!(sim.guard.time_at(mono, wall, whole), wall);
        sim.step(30 * HOUR);
        assert_eq!(sim.answers(), (Person, true));
    }

    /// L0a, A6: a confirm after a torn look confirms the last whole one.
    #[test]
    fn a6_a_confirm_in_a_torn_look_confirms_the_last_whole_one() {
        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR);
        sim.guard
            .look_at(sim.t0, w0(), sim.t0 + Duration::from_secs(1));
        sim.guard.confirm();
        assert_eq!(sim.answers(), (Free, false));
        sim.step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), true));
    }

    /// L0: moves under the tolerance count from the mark, and the wait covers the way from the
    /// slowest point.
    #[test]
    fn l0_moves_under_the_tolerance_add_up_from_the_slowest_point() {
        let mut sim = Sim::new(None, 0);
        sim.run(MIN).step(-4_500).run(10 * SEC).step(9 * SEC);
        assert_eq!(sim.answers(), (Left(9 * SEC), false));
        assert_eq!(sim.destroy().jump_ms, 4_500);
        let mut sim = Sim::new(None, 0);
        sim.run(MIN).step(4_875).run(SEC);
        assert_eq!(sim.answers(), (Free, false));
        sim.step(250);
        assert_eq!(
            sim.destroy().jump_ms,
            5_125,
            "a step is measured from the mark"
        );
    }

    /// L0: a step seen late waits whole, from the look that saw it.
    #[test]
    fn l0_a_step_seen_late_waits_whole() {
        let mut sim = Sim::new(None, 0);
        sim.run(HOUR);
        sim.look(10 * MIN, HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), true));
    }

    /// L1, L5: a return in the process that saw the step frees issuing, and destruction waits only
    /// what the clock gained since its slowest point. A person's hold ends with neither (row C6).
    #[test]
    fn l1_l5_a_return_frees_issuing_but_not_a_persons_hold() {
        let mut sim = Sim::new(None, 0);
        sim.step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), true));
        sim.run(10 * MIN).step(-HOUR);
        assert_eq!(sim.answers(), (Free, false));

        let mut sim = Sim::new(None, 0);
        sim.step(HOUR).run(HOUR);
        assert_eq!(sim.answers(), (Free, true));
        sim.step(-HOUR);
        assert_eq!(sim.answers(), (Free, false), "after the wait");

        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(30 * MIN).step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), false), "an hour slow until now");
        assert_eq!(sim.destroy().jump_ms, 0);
        assert_eq!(sim.forward().map(|(by, _)| by), Some(HOUR));

        let mut sim = Sim::new(None, 0);
        sim.step(25 * HOUR).step(-25 * HOUR);
        assert_eq!(sim.answers(), (Person, true));
        assert_eq!((sim.destroy().jump_ms, sim.issue().jump_ms), (0, 0));
        sim.run(3 * 24 * HOUR);
        assert_eq!(sim.answers(), (Person, true), "three days later");
        sim.off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Person, true), "after a restart");
        sim.off(2 * SEC, -25 * HOUR);
        assert_eq!(sim.answers(), (Person, true), "set back while stopped");
    }

    /// L5 (row C23): +6 s and -1 s in turn, 720 times, a look a second, and the mirror. Issuing is
    /// never free more than five seconds from where the walk began, and is held at the end.
    #[test]
    fn c23_steps_in_pairs_move_the_trusted_clock_five_seconds_at_most() {
        for way in [1, -1] {
            let mut sim = Sim::new(None, 0);
            let mut farthest = 0;
            for _ in 0..720 {
                for step in [6 * SEC * way, -SEC * way] {
                    sim.look(SEC, step);
                    if !sim.answers().1 {
                        farthest = farthest.max((sim.wall_ms - sim.mono_ms).abs());
                    }
                }
            }
            assert!(farthest <= 5 * SEC, "issuing free {farthest} ms away");
            assert!(sim.answers().1, "at the end");
        }
    }

    /// L5 (row C23): a clock that jumped a minute settles 4.9 s beside its place a second later,
    /// and is corrected by half a second more ten seconds after that. Nothing is held at the
    /// correction or in the two minutes after it. At the return expiry waits what the clock gained
    /// since its slowest point: 4.9 s less the second since the step, or nothing.
    #[test]
    fn c23_a_small_correction_away_from_the_base_after_the_return_is_not_held() {
        for (beside, at_the_return) in [(4_900, Left(3_900)), (-4_900, Free)] {
            let mut sim = Sim::new(None, 0);
            sim.look(SEC, MIN);
            sim.look(SEC, beside - MIN);
            assert_eq!(sim.answers(), (at_the_return, false), "{beside}");
            for _ in 0..9 {
                sim.look(SEC, 0);
                assert!(!sim.answers().1, "{beside}");
            }
            sim.look(SEC, 500 * beside.signum());
            assert_eq!(sim.answers(), (Free, false), "{beside}, the correction");
            for second in 1..=120 {
                sim.look(SEC, 0);
                assert_eq!(sim.answers(), (Free, false), "{beside}, second {second}");
            }
        }
    }

    /// L2, L3 (row C8): an hour before the end of a wait, a small step the way that adds to it
    /// adds its own size, and one the other way nothing.
    #[test]
    fn l2_l3_a_step_adds_its_growth_to_the_wait_and_no_more() {
        for (step, left) in [(-6 * SEC, HOUR), (6 * SEC, HOUR + 6 * SEC)] {
            let mut sim = Sim::new(None, 0);
            sim.off(14 * HOUR, 0).run(13 * HOUR).step(step);
            assert_eq!(sim.answers(), (Left(left), true), "off 14 h, {step}");
        }
        for (step, left) in [(-6 * SEC, HOUR + 6 * SEC), (6 * SEC, HOUR)] {
            let mut sim = Sim::new(None, 0);
            sim.step(-10 * HOUR).run(9 * HOUR).step(step);
            assert_eq!(sim.answers(), (Left(left), true), "-10 h, {step}");
        }
    }

    /// L2, L3: corrections of six seconds each hour never start the whole wait again.
    #[test]
    fn l2_l3_corrections_each_hour_add_six_seconds_each_at_most() {
        for turn in [
            [-6 * SEC, -6 * SEC],
            [6 * SEC, 6 * SEC],
            [-6 * SEC, 6 * SEC],
            [6 * SEC, -6 * SEC],
        ] {
            let mut stopped = Sim::new(None, 0);
            stopped.off(14 * HOUR, 0);
            let mut back = Sim::new(None, 0);
            back.step(-10 * HOUR);
            for (mut sim, first) in [(stopped, 14 * HOUR), (back, 10 * HOUR)] {
                let (waited, steps) = sim.waited_with(&turn);
                assert!(
                    first <= waited && waited <= first + steps * 6 * SEC,
                    "{first} ms, {turn:?}: {waited} ms, {steps} steps"
                );
            }
        }
    }

    /// L3: what was written while the clock stood 20 min lower needs those 20 min once, however
    /// often the clock goes there and back.
    #[test]
    fn l3_a_clock_that_goes_back_and_forth_waits_its_depth_once() {
        let mut sim = Sim::new(None, 0);
        sim.step(HOUR).run(59 * MIN);
        for _ in 0..5 {
            sim.step(-20 * MIN).step(20 * MIN);
        }
        assert_eq!(sim.answers(), (Left(20 * MIN), true));
    }

    /// `wait.deep` (L5, L3): after a return the next step back waits whole.
    #[test]
    fn l5_deep_a_second_step_back_after_a_return_waits_whole() {
        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(30 * MIN).step(HOUR);
        sim.run(59 * MIN).step(-HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), true));
        // Right again at 3 h under the base: a further step back adds its own size, not the 3 h.
        let mut sim = Sim::new(None, 0);
        sim.step(3 * HOUR).run(3 * HOUR).step(-4 * HOUR);
        sim.run(10 * MIN).step(HOUR).run(HOUR - 2 * SEC);
        assert_eq!(sim.answers(), (Left(2 * SEC), false));
        sim.step(-6 * SEC);
        assert_eq!(sim.answers(), (Left(6 * SEC), true));
    }

    /// `wait.deep` (S5, L3): a step forward that stays under the base adds nothing after a start.
    #[test]
    fn s5_deep_a_step_forward_under_the_base_adds_nothing_after_a_start() {
        let mut sim = Sim::new(None, 0);
        sim.off(HOUR, -13 * HOUR);
        assert_eq!(sim.answers(), (Left(12 * HOUR), true));
        sim.step(HOUR);
        assert_eq!(sim.answers(), (Left(12 * HOUR), true));
        assert_eq!(sim.destroy().jump_ms, -11 * HOUR);
    }

    /// L4 (row C5): exactly a day waits, a millisecond more needs a person, by the jump and by the
    /// wait alone.
    #[test]
    fn l4_over_a_day_by_the_jump_or_by_the_wait_alone_needs_a_person() {
        for (more, wait) in [(0, Left(24 * HOUR)), (1, Person)] {
            let mut stopped = Sim::new(None, 0);
            stopped.off(24 * HOUR + more, 0);
            assert_eq!(stopped.answers(), (wait, false), "off, {more}");
            let mut forward = Sim::new(None, 0);
            forward.step(24 * HOUR + more);
            assert_eq!(forward.answers(), (wait, true), "forward, {more}");
            let mut back = Sim::new(None, 0);
            back.step(-24 * HOUR - more);
            assert_eq!(back.answers(), (wait, true), "back, {more}");
        }
        for (more, wait) in [(0, Left(24 * HOUR)), (1, Person), (2 * SEC, Person)] {
            let mut sim = Sim::new(None, 0);
            sim.step(-2 * HOUR).step(24 * HOUR + more);
            assert_eq!(sim.answers(), (wait, true), "-2 h, +24 h, {more}");
            assert_eq!(sim.destroy().jump_ms, 22 * HOUR + more);
        }
    }

    /// L4, sequence (l): +20 h, an hour later -19 h, off for 6 h. The wait left passes a day.
    #[test]
    fn l4_sequence_l_the_wait_left_over_a_day_needs_a_person() {
        let mut sim = Sim::new(None, 0);
        sim.step(20 * HOUR).run(HOUR).step(-19 * HOUR);
        assert_eq!(sim.answers(), (Left(19 * HOUR), true));
        sim.off(6 * HOUR, 0);
        assert_eq!(sim.answers(), (Person, true));
        assert_eq!(sim.destroy().jump_ms, 7 * HOUR);
    }

    /// L4 (row C7), sequence (l2): a person's hold whose jump shrank stays one over a restart.
    #[test]
    fn l4_sequence_l2_a_persons_hold_that_shrank_stays_one() {
        let mut sim = Sim::new(None, 0);
        sim.off(13 * HOUR, 0).run(2 * HOUR).off(13 * HOUR, 0);
        sim.run(HOUR).step(-10 * HOUR).off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Person, true));
        sim.run(24 * HOUR);
        assert_eq!(sim.answers(), (Person, true), "a day later");
    }

    /// L4, sequence (l3): as (l) with -21 h, so that the jump is an hour back.
    #[test]
    fn l4_sequence_l3_the_wait_left_is_checked_with_a_jump_back() {
        let mut sim = Sim::new(None, 0);
        sim.step(20 * HOUR).run(HOUR).step(-21 * HOUR);
        assert_eq!(sim.destroy().jump_ms, -HOUR);
        sim.off(6 * HOUR, 0);
        assert_eq!(sim.answers(), (Person, true));
    }

    /// L3, sequence (m): +20 h, five hours later -18 h, off for an hour, an hour up, +10 s.
    #[test]
    fn l3_sequence_m_a_growth_after_a_restart_is_added_to_what_was_left() {
        let mut sim = Sim::new(None, 0);
        sim.step(20 * HOUR).run(5 * HOUR).step(-18 * HOUR);
        sim.off(HOUR, 0).run(HOUR).step(10 * SEC);
        assert_eq!(sim.answers(), (Left(15 * HOUR + 10 * SEC), true));
        assert_eq!(sim.destroy().jump_ms, 3 * HOUR + 10 * SEC);
    }

    /// Row C21, the sequences that stay: a step back in a wait, a growth in two parts, and a
    /// growth that leaves over a day.
    #[test]
    fn c21_the_file_after_a_step_in_a_wait_owes_all_of_it() {
        let mut sim = Sim::new(None, 0);
        sim.step(20 * HOUR).run(HOUR + 30 * SEC).step(-10 * HOUR);
        assert_eq!(sim.answers(), (Left(19 * HOUR - 30 * SEC), true));
        sim.off(11 * HOUR, 0);
        assert_eq!(sim.answers(), (Person, true));

        let mut sim = Sim::new(None, 0);
        sim.off(20 * HOUR, 0).step(-10 * SEC).step(10 * SEC);
        sim.run(18 * HOUR).step(4_900).run(MIN).step(200);
        assert_eq!(sim.answers().0, Left(2 * HOUR + 5_100 - MIN));
        sim.run(30 * SEC).off(HOUR, 0);
        assert_eq!(sim.answers().0, Left(3 * HOUR + 5_100 - 90 * SEC));

        let mut sim = Sim::new(None, 0);
        sim.off(6 * HOUR, 0).step(-7 * HOUR).step(7 * HOUR);
        sim.off(17 * HOUR, 0).run(HOUR).step(3 * HOUR);
        assert_eq!(sim.answers(), (Person, true));
    }

    /// L6, L7: a drift of 500 ppm in a wait is no step, so the wait ends on time; in a start gap
    /// issuing stays free and the reason a start gap to the end.
    #[test]
    fn l6_l7_a_drift_in_a_wait_ends_it_on_time() {
        for way in [1, -1] {
            let mut sim = Sim::new(None, 0);
            sim.step(way * 10 * HOUR);
            for _ in 0..599 {
                sim.look(MIN, way * 30);
            }
            assert_ne!(sim.answers().0, Free, "a minute before the end, {way}");
            sim.look(MIN, way * 30);
            sim.look(MIN, way * 30);
            assert_eq!(sim.answers(), (Free, true), "a minute after it, {way}");
        }
        let mut sim = Sim::new(None, 0);
        sim.off(14 * HOUR, 0);
        for minute in 1..=839 {
            sim.look(MIN, 30);
            let held = sim.destroy();
            assert_eq!(
                (held.reason, held.release, sim.answers().1),
                (Reason::StartGap, Release::Wait, false),
                "minute {minute}"
            );
        }
        sim.look(MIN, 30);
        sim.look(MIN, 30);
        assert_eq!(sim.answers(), (Free, false));
    }

    /// L7: the place where issuing is trusted follows a drift, so a jump after a day of it still
    /// returns.
    #[test]
    fn l7_a_day_of_drift_does_not_hide_a_return() {
        let mut sim = Sim::new(None, 0);
        for _ in 0..1_440 {
            sim.look(MIN, 30);
        }
        sim.step(HOUR).step(-HOUR);
        assert_eq!(sim.answers(), (Free, false));
    }

    /// L0, L7: a day of looks each second with 0.2 s of jitter either way holds nothing.
    #[test]
    fn l0_l7_a_day_of_jitter_never_holds() {
        let mut sim = Sim::new(None, 0);
        let mut beside = 0;
        for second in 1..=86_400_i64 {
            // A fixed walk over -200 to 200 ms that repeats no short pattern.
            let next = second * second % 401 - 200;
            sim.look(SEC, next - beside);
            beside = next;
            assert_eq!(sim.answers(), (Free, false), "second {second}");
        }
    }

    /// A6: a confirm takes the clock as it stands, and what it owed goes with it.
    #[test]
    fn a6_a_confirm_pays_the_debt() {
        let mut sim = Sim::new(None, 0);
        sim.step(HOUR).run(10 * SEC);
        sim.guard.confirm();
        assert_eq!(sim.answers(), (Free, false));
        sim.step(10 * MIN);
        assert_eq!(sim.answers(), (Left(10 * MIN), true));
        assert_eq!(sim.destroy().jump_ms, 10 * MIN);

        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR);
        sim.guard.confirm();
        sim.run(SEC).off(3 * SEC, 0);
        assert_eq!(sim.answers(), (Free, false));
    }

    /// A6: the next step is measured from the clock that was confirmed, not from the mark before.
    #[test]
    fn a6_the_next_step_counts_from_the_confirmed_clock() {
        for (after, want) in [(2 * SEC, (Free, false)), (6 * SEC, (Left(6 * SEC), true))] {
            let mut sim = Sim::new(None, 0);
            sim.step(4 * SEC);
            sim.guard.confirm();
            sim.step(after);
            assert_eq!(sim.answers(), want, "4 s, a confirm, {after} ms");
        }
    }

    /// A7: a size is shown only of a move that this process measured from the start of the wait.
    #[test]
    fn a7_stepped_is_a_move_this_process_measured_whole() {
        let mut sim = Sim::new(None, 0);
        assert!(!sim.guard.stepped(), "nothing held");
        sim.step(HOUR);
        assert!(sim.guard.stepped(), "+1 h");
        sim.step(-4 * HOUR);
        assert!(sim.guard.stepped(), "then -4 h");
        assert_eq!(sim.destroy().jump_ms, -3 * HOUR);
        sim.off(2 * SEC, 0);
        assert!(!sim.guard.stepped(), "after a restart");
        sim.step(10 * MIN);
        assert!(!sim.guard.stepped(), "and a new step in the same wait");

        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(30 * MIN).step(HOUR);
        assert_eq!(sim.answers(), (Left(HOUR), false));
        assert!(!sim.guard.stepped(), "after a return");

        let mut sim = Sim::new(None, 0);
        sim.step(HOUR).run(HOUR);
        assert_eq!(sim.answers(), (Free, true));
        assert!(!sim.guard.stepped(), "after the wait");
        sim.off(2 * SEC, 0).step(10 * MIN);
        assert!(
            sim.guard.stepped(),
            "a new wait beside issuing from the file"
        );

        let mut sim = Sim::new(None, 0);
        sim.off(14 * HOUR, 0);
        assert!(!sim.guard.stepped(), "off 14 h");
        let mut sim = Sim::new(Some(unreadable()), 0);
        sim.step(HOUR);
        assert!(!sim.guard.stepped(), "an unreadable file");
    }

    /// A7 on the guard of the process, without an override: a step that a look of this process saw.
    #[test]
    fn a7_the_process_guard_is_stepped_by_a_step_it_saw() {
        let _global = GLOBAL.lock().unwrap_or_else(PoisonError::into_inner);
        restore(None);
        assert!(!super::stepped(), "nothing held");
        with(|guard| {
            guard.look(|| {
                let (before, wall, after) = clocks();
                let ahead = wall.checked_add(Duration::from_secs(3_600));
                (before, ahead.expect("a time"), after)
            })
        });
        assert!(super::stepped(), "+1 h");
        restore(None);
    }

    /// A7 of the override of the tests of other crates: a jump that holds destruction is stepped by
    /// its size, a start gap and issuing alone are not.
    #[test]
    fn a7_the_override_of_a_jump_is_stepped_by_its_size() {
        let _global = GLOBAL.lock().unwrap_or_else(PoisonError::into_inner);
        for (jump_ms, by_its_size) in [
            (HOUR, true),
            (-HOUR, true),
            (5 * SEC + 1, true),
            (5 * SEC, false),
            (0, false),
        ] {
            let _held = testing::hold_jump(jump_ms, w0());
            assert_eq!(super::stepped(), by_its_size, "{jump_ms} ms");
        }
        let gap = testing::hold_gap(HOUR);
        assert!(!super::stepped(), "a start gap");
        drop(gap);
        let _issuing = testing::hold_issuing(Held {
            reason: Reason::Jump,
            jump_ms: HOUR,
            since: w0(),
            release: Release::Person,
            until: None,
        });
        assert!(!super::stepped(), "issuing alone");
    }

    /// F1 (rows C1, C2): the file of a wait holds what is left of it, and `last_trusted_at` says
    /// the same; issuing alone, a person's hold and nothing held write what they are.
    #[test]
    fn f1_the_file_holds_what_is_left_of_the_wait() {
        let mut sim = Sim::new(None, 0);
        sim.run(MIN);
        assert_eq!(
            sim.guard.saved(),
            Saved {
                last_trusted_at: at(MIN),
                held: None
            }
        );
        sim.step(HOUR).run(10 * MIN);
        assert_eq!(
            sim.guard.saved(),
            Saved {
                last_trusted_at: at(sim.wall_ms - 50 * MIN),
                held: Some(SavedHold {
                    reason: Reason::Jump,
                    jump_ms: HOUR,
                    since: at(MIN + HOUR),
                    destroy: true,
                    issue: true,
                    forward_ms: HOUR,
                    forward_from: Some(at(MIN + HOUR - 5 * SEC)),
                    owed_ms: Some(3_000_000),
                }),
            }
        );
        sim.run(50 * MIN);
        let issuing = sim.guard.saved();
        assert_eq!(issuing.last_trusted_at, at(sim.wall_ms));
        let held = issuing.held.expect("issuing is held");
        assert_eq!(
            (held.destroy, held.issue, held.jump_ms),
            (false, true, HOUR)
        );
        assert_eq!(
            (held.forward_ms, held.forward_from, held.owed_ms),
            (0, None, None)
        );
        sim.step(25 * HOUR);
        assert_eq!(sim.kept().owed_ms, Some(172_800_000), "a person: 48 h");
        assert_eq!(
            sim.guard.saved().last_trusted_at,
            at(sim.wall_ms - 48 * HOUR)
        );
    }

    /// F1: `owed_ms` is rounded up, the two jumps toward zero.
    #[test]
    fn f1_the_wait_is_rounded_up_and_the_jumps_toward_zero() {
        let half =
            |ms: i64| Timestamp::from_unix_nanos(at(ms).unix_nanos() + 500_000).expect("in range");
        let t0 = Instant::now();
        let mut forward = Guard::start(None, t0, w0());
        forward.look_at(t0, half(HOUR), t0);
        let held = forward.saved().held.expect("a hold");
        assert_eq!(
            (held.owed_ms, held.jump_ms, held.forward_ms),
            (Some(3_600_001), HOUR, HOUR)
        );
        let mut back = Guard::start(None, t0, w0());
        back.look_at(t0, half(-HOUR - 1), t0);
        assert_eq!(back.saved().held.expect("a hold").jump_ms, -HOUR);
    }

    /// F1 (F282 2A): a wait that is longer than its jump is carried whole, so a restart takes
    /// nothing from it, and one that is not is counted from the clock's way.
    #[test]
    fn f1_a_wait_longer_than_its_jump_is_carried_whole() {
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).step(5 * HOUR).off(15 * HOUR, 0);
        assert_eq!(sim.answers(), (Person, true));
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).step(5 * HOUR).off(14 * HOUR, 0);
        assert_eq!(sim.answers(), (Left(24 * HOUR), true), "exactly a day");
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).step(5 * HOUR).off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Left(10 * HOUR + 2 * SEC), true));
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).step(5 * HOUR);
        sim.run(6 * HOUR).off(2 * SEC, 0);
        assert_eq!(
            sim.answers(),
            (Left(5 * HOUR), true),
            "a wait that is shorter"
        );
        let mut sim = Sim::new(None, 0);
        sim.step(-20 * HOUR).step(15 * HOUR).off(2 * SEC, 0);
        assert_eq!(sim.answers(), (Left(20 * HOUR + 2 * SEC), true));
        let mut sim = Sim::new(None, 0);
        sim.step(-24 * HOUR).step(12 * HOUR).off(MIN, 0);
        assert_eq!(sim.answers(), (Person, true));
        // Within the tolerance of the jump: the wait is no longer than it.
        let mut sim = Sim::new(None, 0);
        sim.step(-10 * HOUR).step(4 * SEC).off(15 * HOUR, 0);
        assert_eq!(sim.answers(), (Left(15 * HOUR + 4 * SEC), true));
    }

    /// F1: what a return left of the wait is in the file, and issuing stays free over a restart.
    #[test]
    fn f1_the_debt_after_a_return_is_in_the_file() {
        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(30 * MIN).step(HOUR).off(SEC, 0);
        assert_eq!(sim.answers(), (Left(HOUR + SEC), false));
    }

    /// F1, S1 to S7 (row C17): the largest and the smallest numbers neither wrap nor panic, and
    /// what they say of a wait over a day needs a person.
    #[test]
    fn f1_hostile_numbers_hold_and_never_wrap() {
        let mut sim = Sim::new(None, 0);
        sim.step(HOUR);
        let file = sim.guard.saved();
        let with = |change: &dyn Fn(&mut Saved, &mut SavedHold)| {
            let mut saved = file.clone();
            let mut held = saved.held.take().expect("a hold");
            change(&mut saved, &mut held);
            saved.held = Some(held);
            Sim::new(Some(saved), HOUR)
        };
        let year = |seconds: i128| {
            Timestamp::from_unix_nanos(seconds * 1_000_000_000).expect("a supported year")
        };
        for owed_ms in [Some(3_600_000), None] {
            for (case, sim) in [
                (
                    "a jump of 2^63 - 1",
                    with(&|_, held| (held.jump_ms, held.owed_ms) = (i64::MAX, owed_ms)),
                ),
                (
                    "a jump of -2^63",
                    with(&|_, held| (held.jump_ms, held.owed_ms) = (i64::MIN, owed_ms)),
                ),
                (
                    "trusted last in year 1",
                    with(&|saved, held| {
                        saved.last_trusted_at = year(-62_135_596_800);
                        held.owed_ms = owed_ms;
                    }),
                ),
                (
                    "trusted last in year 9999",
                    with(&|saved, held| {
                        saved.last_trusted_at = year(253_402_300_799);
                        held.owed_ms = owed_ms;
                    }),
                ),
                (
                    "a wait of 2^64 - 1",
                    with(&|_, held| held.owed_ms = Some(u64::MAX)),
                ),
            ] {
                let mut sim = sim;
                assert_eq!(sim.answers().0, Person, "{case}, owed {owed_ms:?}");
                // Looks, and what the next file makes of them.
                sim.run(MIN).step(HOUR).off(SEC, 0);
                assert_eq!(sim.answers().0, Person, "{case}, owed {owed_ms:?}, later");
            }
        }
        let forward = with(&|_, held| (held.forward_ms, held.owed_ms) = (i64::MAX, None));
        assert_eq!(
            forward.forward().map(|(by, _)| by),
            Some(HOUR),
            "an old file: at most its jump"
        );
        let negative = with(&|_, held| held.forward_ms = -HOUR);
        assert_eq!(negative.forward(), None, "a negative amount");
        let future = with(&|_, held| held.forward_from = Some(at(9 * HOUR)));
        assert_eq!(
            future.forward(),
            Some((HOUR, HOUR)),
            "a reading in the future is the start"
        );
        // The largest amount of the new file is no reason to panic either.
        let largest = with(&|_, held| held.forward_ms = i64::MAX);
        assert_eq!(largest.answers(), (Left(HOUR), true));
    }

    /// Accepted limits, no faults: a clock set back while stopped by about the time stopped, a
    /// drag under the tolerance at each restart, and a node that started an hour slow.
    #[test]
    fn limits_a_start_cannot_see_these() {
        let mut sim = Sim::new(None, 0);
        sim.run(HOUR).off(3 * HOUR, -3 * HOUR + 2 * SEC);
        assert_eq!(sim.answers(), (Free, false), "off 3 h, set back by it");

        let mut sim = Sim::new(None, 0);
        for _ in 0..100 {
            sim.off(SEC, 3_900);
        }
        assert_eq!(sim.answers(), (Free, false), "100 restarts of 3.9 s");

        let mut sim = Sim::new(None, 0);
        sim.off(2 * HOUR, -HOUR).run(10 * SEC);
        assert_eq!(
            sim.answers(),
            (Left(HOUR - 10 * SEC), false),
            "an hour slow"
        );
        sim.step(HOUR).run(50 * HOUR);
        assert_eq!(sim.answers(), (Free, true), "set right");
    }

    /// An accepted limit, no fault: v0.0.13 keeps another client's address by at most the jump it
    /// reads, and the file of -1 h, 10 min, +2 h says a jump of 1 h where 2 h are held here.
    #[test]
    fn limit_the_way_back_keeps_an_address_by_the_jump_alone() {
        let mut sim = Sim::new(None, 0);
        sim.step(-HOUR).run(10 * MIN).step(2 * HOUR);
        assert_eq!(sim.forward().map(|(by, _)| by), Some(2 * HOUR));
        let held = sim.kept();
        assert_eq!((held.jump_ms, held.forward_ms), (HOUR, 2 * HOUR));
    }
}
