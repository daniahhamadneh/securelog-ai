from securelog.features import build_windows, split_by_time
from securelog.parser import parse_events
from securelog.rules import apply_rule

from helpers import HEADER, write_csv

# Hand-checked file of 20 events.
# alice 08:00 window: 6 failures then 1 success (all from 203.0.113.5, RU)
# alice 08:10 window: 1 success from 192.0.2.1 (JO)
# bob 08:03: 1 failure from 203.0.113.5; carol 08:04: 1 failure from 203.0.113.5; dave 08:05: 1 failure from 203.0.113.5
# erin 03:00 success (off-hours) from JO; erin 03:05 success from DE (2 countries, 2 sources)
ROWS = [
    ("E01", "08:00:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E02", "08:01:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E03", "08:02:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E04", "08:03:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E05", "08:04:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E06", "08:05:00", "alice", "203.0.113.5", "RU", "failure"),
    ("E07", "08:06:00", "alice", "203.0.113.5", "RU", "success"),
    ("E08", "08:10:00", "alice", "192.0.2.1", "JO", "success"),   # boundary: new window
    ("E09", "08:03:00", "bob", "203.0.113.5", "RU", "failure"),
    ("E10", "08:04:00", "carol", "203.0.113.5", "RU", "failure"),
    ("E11", "08:05:00", "dave", "203.0.113.5", "RU", "failure"),
    ("E12", "03:00:00", "erin", "192.0.2.9", "JO", "success"),
    ("E13", "03:05:00", "erin", "198.51.100.9", "DE", "success"),
    ("E14", "09:00:00", "frank", "192.0.2.7", "JO", "failure"),
    ("E15", "09:01:00", "frank", "192.0.2.7", "JO", "failure"),
    ("E16", "09:02:00", "frank", "192.0.2.7", "JO", "failure"),
    ("E17", "09:03:00", "frank", "192.0.2.7", "JO", "failure"),
    ("E18", "09:04:00", "frank", "192.0.2.7", "JO", "failure"),
    ("E19", "09:09:59", "frank", "192.0.2.7", "JO", "failure"),   # last second of the window
    ("E20", "09:10:00", "frank", "192.0.2.7", "JO", "failure"),   # first second of the next window
]


def _windows():
    text = HEADER + "".join(f"{i},2026-11-01T{t}Z,{a},{ip},{c},{o}\n" for i, t, a, ip, c, o in ROWS)
    return build_windows(parse_events(write_csv(text)).events)


def _get(w, account, start):
    row = w[(w["account"] == account) & (w["window_start"].dt.strftime("%H:%M") == start)]
    assert len(row) == 1
    return row.iloc[0]


def test_hand_checked_counts():
    w = _windows()
    assert len(w) == 8  # alice x2, bob, carol, dave, erin x1, frank x2
    a = _get(w, "alice", "08:00")
    assert (a.failures, a.successes, a.distinct_sources, a.distinct_countries) == (6, 1, 1, 1)
    assert a.fails_before_success == 6
    assert a.max_source_fanout == 4   # 203.0.113.5 failed against alice, bob, carol, dave in this window
    e = _get(w, "erin", "03:00")
    assert (e.successes, e.distinct_sources, e.distinct_countries, e.off_hours) == (2, 2, 2, 2)


def test_window_boundary_cases():
    w = _windows()
    alice_next = _get(w, "alice", "08:10")
    assert (alice_next.failures, alice_next.successes) == (0, 1)
    f1, f2 = _get(w, "frank", "09:00"), _get(w, "frank", "09:10")
    assert (f1.failures, f2.failures) == (6, 1)


def test_rule_baseline():
    w = _windows()
    flag, reason = apply_rule(w)
    flagged = set(zip(w[flag]["account"], w[flag]["window_start"].dt.strftime("%H:%M")))
    assert flagged == {("alice", "08:00")}  # success after >= 5 failures
    assert "success after 5+" in reason[flag].iloc[0]


def test_empty_events():
    from securelog.parser import parse_events as pe
    w = build_windows(pe(write_csv(HEADER)).events)
    assert len(w) == 0
    w2, info = split_by_time(w)
    assert info == {}


def test_time_split_14_days():
    import pandas as pd
    days = pd.date_range("2026-11-01", periods=14, freq="D", tz="UTC")
    w = pd.DataFrame({"account": "a", "window_start": days})
    s, info = split_by_time(w)
    assert info["train"]["windows"] == 7 and info["validation"]["windows"] == 3 and info["test"]["windows"] == 4
    assert info["test"]["first_day"] == "2026-11-11"
