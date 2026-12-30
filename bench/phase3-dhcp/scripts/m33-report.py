#!/usr/bin/env python3
"""The figures, the verdict and the result file of M33 from the pairs of run-m33.sh.

    m33-report.py settled PAIRS         exit status 0 when neither error needs more pairs
    m33-report.py result PAIRS SETUP    the result file, on standard output
    m33-report.py trial PAIRS SETUP     the same with a verdict that no test takes for a result
    m33-report.py check                 the arithmetic and the rule against made-up pairs

PAIRS has one line a server: series (cost or control), pair, side (a or b), metrics, CPU
nanoseconds, exchanges started, exchanges answered and the p99 in microseconds. Side a has the
metrics on in the series `cost`; in `control` both sides have them off. Pairs that are not whole
are refused: no verdict comes out of them.
"""
import pathlib, statistics, sys

BOUND = 2.0     # percent of server CPU per exchange (phase-3-plan.md, section 6)
SETTLED = 0.7   # percentage points of standard error of that cost
RISE = 50       # microseconds that the p99 may not rise by, the error included
WIDEST = 25     # microseconds of E at most, for twice as many pairs to say that the p99 is broken
FIRST = 20      # cost pairs of a run, and as many again when they settle nothing

# Word for word the same in the header of run-m33.sh, in the README and in row M33 of the plan.
RULE = """\
The rule, set on 2026-12-30 before the second run; its bound of 50 microseconds was chosen after the result of the first run was seen:

1. CPU: the cost over all exchanges is below 2 percent, and its standard error over the pairs is at most 0.7 points. When the error is larger, the CPU is not settled.
2. p99: each pair gives the difference in p99 between its two servers, in microseconds. D is the mean over the cost pairs less the mean over the control pairs; E is twice the standard error of D (the two series' variances, each over its number of pairs, added). The p99 holds when D + E is below 50; D counts here as at least the mean over the cost pairs alone and as at least zero, so a control above zero does not lower it, an E of 50 or more never passes, and a D below zero proves no gain. The p99 is broken when D - E is 50 or more, or when 40 cost pairs are done and D + E is still 50 or more with E at most 25. Else it is not settled.
3. PASS when both hold, FAIL when one is broken and both are settled, else NOT SETTLED, which after the first 20 cost pairs asks for 20 more, once. Only a PASS file is read as a result by the exit tests; a run that is FAIL or NOT SETTLED is never repeated until it passes: the README says that the next run needs a stated reason (a quieter machine, more pairs, a change to the code, or a change of the rule that the owner decided), and that every run's file is kept.
4. The control pairs lie among the cost pairs: one after every second cost pair."""


def read(text, least=FIRST):
    """The rows of PAIRS, of a whole run whose servers answered and were what their side says."""
    rows = [line.split("\t") for line in text.splitlines()]
    count = sum(row[0] == "cost" for row in rows) // 2
    whole = [(series, str(i), side, "on" if (series, side) == ("cost", "a") else "off")
             for series, last in (("cost", count), ("control", count // 2)) for i in range(1, last + 1) for side in "ab"]
    assert count >= least and sorted(tuple(row[:4]) for row in rows) == sorted(whole), "the pairs are not whole"
    for row in rows:
        cpu, started, done, p99 = map(int, row[4:])
        # The p99 is that of the answered exchanges: a lost one, the slowest of all, would make it look better.
        assert cpu > 0 and p99 > 0 and started * 0.9999 <= done <= started, f"no figures of a working server: {row}"
    return rows


def figures(rows, series):
    """The cost of side a over side b in percent, and what stands beside it."""
    sides = {"a": [], "b": []}
    for row in rows:
        if row[0] == series:
            sides[row[2]].append({"pair": int(row[1]), "cpu": int(row[4]), "done": int(row[6]), "p99": int(row[7])})
    a, b = sides["a"], sides["b"]
    assert len(a) > 1 and [r["pair"] for r in a] == [r["pair"] for r in b], f"the {series} pairs are not whole"
    per = lambda side: sum(r["cpu"] for r in side) / sum(r["done"] for r in side)
    over = lambda x, y: (x / y - 1) * 100
    costs = [over(per([x]), per([y])) for x, y in zip(a, b)]
    p99s = [over(x["p99"], y["p99"]) for x, y in zip(a, b)]
    rises = [x["p99"] - y["p99"] for x, y in zip(a, b)]
    error = lambda values: statistics.stdev(values) / len(values) ** 0.5
    return {
        "pairs": len(a), "cost": over(per(a), per(b)), "costs": costs, "us": [per(a) / 1000, per(b) / 1000],
        "mean": statistics.mean(costs), "median": statistics.median(costs),
        "error": error(costs), "p99": [statistics.median(r["p99"] for r in side) for side in (a, b)],
        "p99s": p99s, "p99_mean": statistics.mean(p99s), "p99_error": error(p99s),
        "pairs_us": [(x["p99"], y["p99"]) for x, y in zip(a, b)],
        "rise": statistics.mean(rises), "rise_error": error(rises),
    }


def verdict(cost, control):
    """The word that RULE gives, with its D and E and the rise that is held against RISE."""
    d = cost["rise"] - control["rise"]
    e = 2 * (cost["rise_error"] ** 2 + control["rise_error"] ** 2) ** 0.5
    rise = max(d, cost["rise"], 0) + e
    holds = rise < RISE
    broken = d - e >= RISE or (d + e >= RISE and cost["pairs"] >= 2 * FIRST and e <= WIDEST)
    if cost["error"] > SETTLED or not (holds or broken):
        return "NOT SETTLED", d, e, rise
    return "PASS" if cost["cost"] < BOUND and holds else "FAIL", d, e, rise


def report(rows, setup, trial):
    cost, control = figures(rows, "cost"), figures(rows, "control")
    word, d, e, rise = verdict(cost, control)
    lost = {side: sum(int(r[5]) - int(r[6]) for r in rows if r[0] == "cost" and r[2] == side) for side in "ab"}
    if trial:
        word = f"TRIAL (not a result: too few and too short pairs; the rule would say {word})\n\nThe figures: "
    else:
        word += " ("
    print(f"""# M33: the metrics cost on the DORA path (Linux, the engine's example server)

Verdict: {word}metrics on cost {cost['cost']:.2f} percent more server CPU per exchange than metrics off over {cost['pairs']} simultaneous pairs, against a bound of {BOUND:.0f} percent, standard error {cost['error']:.2f} points of at most {SETTLED}; the p99 from DISCOVER to ACK, less the control's, differs by D = {d:+.2f} us, E = {e:.2f} us: a rise of at most {rise:.2f} us, the error included, against a bound of {RISE} us{'; that the metrics look faster proves no gain' if d < 0 else ''}{'' if trial else ')'}

{RULE}

M33 of `docs/plans/phase-3-plan.md`, section 6 (OPS-21, E32, and the "without metrics" of E22), by the method of M22.

## Summary

| Series | Pairs | Cost over all exchanges | Standard error | Mean of the pairs | Median pair | Server CPU per exchange, first / second | Median p99, first / second | p99 differs, mean of the pairs | Its standard error |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|""")
    for name, f in (("Metrics on against off", cost), ("Control: off against off", control)):
        print(f"| {name} | {f['pairs']} | {f['cost']:+.2f} % | {f['error']:.2f} | {f['mean']:+.2f} % | {f['median']:+.2f} % "
              f"| {f['us'][0]:.2f} / {f['us'][1]:.2f} us | {f['p99'][0]:.0f} / {f['p99'][1]:.0f} us | {f['rise']:+.2f} us ({f['p99_mean']:+.2f} %) | {f['rise_error']:.2f} us ({f['p99_error']:.2f}) |")
    print("\nEvery pair in order, the cost in percent, the p99 of its two servers in us and their difference in percent:\n")
    for name, f in (("On against off", cost), ("Control", control)):
        print(f"- {name}: " + ", ".join(
            f"{c:+.1f} ({x}/{y}, {p:+.1f})" for c, (x, y), p in zip(f["costs"], f["pairs_us"], f["p99s"])))
    print(f"""
## Setup

{setup.strip()}
- Two servers at once, `dhcp_server serve --workers 1 --store queue --metrics on|off`, fresh for every pair, each with a load client of its own (`dhcp_server load --mode dora`) and two processors for each of the four; ports and processors swapped every pair, the start order every two pairs; a control pair after every second cost pair
- CPU: the run time of the server's threads, `/proc/<pid>/task/*/schedstat`, over the load
- Exchanges without an ACK, which no p99 counts: {lost['a']} with the metrics on, {lost['b']} with them off, of {sum(int(r[5]) for r in rows if r[0] == "cost") // 2} each
- Run by `bench/phase3-dhcp/scripts/run-m33.sh`, whose header has the method and the command

## Not measured

- The metrics of the lease store and of the Raft store, and the p99 with the disk in it: the queue store keeps no rows
- The clock reads that a server makes with the metrics off too, since other parts use them: a packet's arrival (the DECLINE limit) and a commit's hand-off and end (the time of the last commit)
- DHCPv6""")


def check():
    def pairs(series, cpus, p99s):
        """Side b takes 1,000 ns for its 100 exchanges, with a p99 of 200 us: side a's 10 ns more is 1 percent."""
        return [[series, i, side, "-", ns, 100, 100, us] for i, (cpu, p99) in enumerate(zip(cpus, p99s), 1)
                for side, ns, us in (("a", cpu, 200 + p99), ("b", 1000, 200))]

    def ruled(cpus, rises, control):
        """The rises in p99 of the cost pairs and of the control pairs, in microseconds."""
        rows = pairs("cost", cpus, rises) + pairs("control", [1000] * len(control), control)
        word, d, e, _ = verdict(figures(rows, "cost"), figures(rows, "control"))
        return word, round(d, 2), round(e, 2)

    # The pairs cost 1 and 3 percent; the sums 2,040 over 2,000. A p99 of 220 against 200 us is 10 percent.
    two = figures(pairs("cost", (1010, 1030), (20, 20)), "cost")
    assert [round(two[k], 6) for k in ("cost", "mean", "median", "error", "rise", "p99_mean")] == [2, 2, 2, 1, 20, 10]

    cheap = (1009, 1011, 1009, 1011)    # 1 percent, standard error 0.06
    # Variance 12 over 4 pairs is 3 and variance 2 over 2 pairs is 1: E = 2 * sqrt(3 + 1) = 4.
    around = lambda d: (d - 3, d + 3) * 2
    assert ruled(cheap, around(45), (-1, 1)) == ("PASS", 45, 4)
    assert ruled(cheap, around(46), (-1, 1)) == ("NOT SETTLED", 46, 4), "50 is not below 50"
    assert ruled(cheap, around(53), (-1, 1)) == ("NOT SETTLED", 53, 4)
    assert ruled(cheap, around(54), (-1, 1)) == ("FAIL", 54, 4), "50 is 50 or more"
    assert ruled(cheap, around(-60), (-1, 1)) == ("PASS", -60, 4), "faster is not worse"
    # A wide control: variance 5,000 over 2 pairs, E = 2 * sqrt(3 + 2500). D + E is 40.06.
    assert ruled(cheap, around(-60), (-50, 50)) == ("NOT SETTLED", -60, 100.06), "a gain does not pay for the error"
    # A control 30 above zero: D is 30 less, and the cost pairs alone decide.
    assert ruled(cheap, around(45), (29, 31)) == ("PASS", 15, 4)
    assert ruled(cheap, around(46), (29, 31)) == ("NOT SETTLED", 16, 4), "nor does a control that is worse"
    # After 40 cost pairs: 39 * s^2 = 40 * 9 gives E = 2 * sqrt(9 / 39 + the control's).
    forty = lambda d: ((1009, 1011) * 20, (d - 3, d + 3) * 20)
    assert ruled(*forty(47), (-1, 1) * 10) == ("PASS", 47, 1.06)
    assert ruled(*forty(50), (-1, 1) * 10) == ("FAIL", 50, 1.06), "the last pair settles it"
    # E = 2 * sqrt(9 / 39 + c^2 / 19) for a control of 20 pairs that lie c from their mean.
    assert ruled(*forty(40), (-54, 54) * 10) == ("FAIL", 40, 24.8)
    assert ruled(*forty(40), (-55, 55) * 10) == ("NOT SETTLED", 40, 25.25)
    assert ruled(*forty(80), (-55, 55) * 10) == ("FAIL", 80, 25.25), "broken whatever the error"
    assert ruled(*forty(60), (29, 31) * 10) == ("NOT SETTLED", 30, 1.06), "a D that holds is not broken"
    # The CPU, with a p99 that holds: costs of 3 and of exactly 2 percent, then a standard error of
    # 1.3 on a cost of 1 and of 3 percent, the last also with a p99 that is broken.
    assert ruled((1029, 1031, 1029, 1031), (0, 2) * 2, (-1, 1)) == ("FAIL", 1, 2.31)
    assert ruled((1019, 1021, 1019, 1021), (0, 2) * 2, (-1, 1)) == ("FAIL", 1, 2.31), "2 is not below 2"
    assert ruled((1023, 997), (-1, 1), (-1, 1)) == ("NOT SETTLED", 0, 2.83)
    assert ruled((1043, 1017), (-1, 1), (-1, 1)) == ("NOT SETTLED", 0, 2.83), "broken, but not settled"
    assert ruled((1043, 1017), (99, 101), (-1, 1)) == ("NOT SETTLED", 100, 2.83), "broken, but not settled"

    # A whole run reads back; one with a fault gives no figures at all.
    run = [[series, str(i), side, "on" if (series, side) == ("cost", "a") else "off", "1000", "10000", "9999", "200"]
           for series, last in (("cost", 20), ("control", 10)) for i in range(1, last + 1) for side in "ab"]
    text = lambda rows: "\n".join("\t".join(row) for row in rows)
    swap = lambda column, value: [run[0][:column] + [value] + run[0][column + 1:]] + run[1:]
    assert read(text(run)) == run
    faults = {
        "a pair short": run[2:], "a side short": run[1:], "a pair twice": run + run[-2:], "no control": run[:40],
        "19 cost pairs": run[:38] + run[40:58], "a control pair short": run[:-2], "nothing": [],
        "metrics off on side a": swap(3, "off"), "no CPU": swap(4, "0"), "a p99 of zero": swap(7, "0"),
        "two lost exchanges of 10,000": swap(6, "9998"), "more answered than started": swap(6, "10001"),
    }
    for fault, rows in faults.items():
        try:
            read(text(rows))
        except AssertionError:
            continue
        raise SystemExit(f"m33-report.py check: a run with a fault was read: {fault}")

    words = lambda text: " ".join(text.replace("\n#", "\n").split())
    here = pathlib.Path(__file__).resolve().parent
    for name in ("run-m33.sh", "../README.md", "../../../docs/plans/phase-3-plan.md"):
        # The scripts may have been copied to a machine without the documents.
        if (here / name).exists():
            assert words(RULE) in words((here / name).read_text(encoding="utf-8")), f"{name} has another rule"
    print("m33-report.py check: the arithmetic and the rule hold", file=sys.stderr)


if __name__ == "__main__":
    what, files = sys.argv[1], [open(name, encoding="utf-8").read() for name in sys.argv[2:]]
    if what == "check":
        check()
        sys.exit()
    rows = read(files[0], least=4 if what == "trial" else FIRST)
    if what == "settled":
        sys.exit(verdict(figures(rows, "cost"), figures(rows, "control"))[0] == "NOT SETTLED")
    report(rows, files[1], what == "trial")
