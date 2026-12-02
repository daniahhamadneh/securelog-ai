from securelog.parser import parse_events

from helpers import HEADER, write_csv


def test_bad_rows_reported_with_line_numbers_and_run_continues():
    p = write_csv(
        HEADER
        + "E1,2026-11-01T08:00:00Z,alice,192.0.2.1,JO,success\n"   # line 2 good
        + "E2,not-a-time,alice,192.0.2.1,JO,success\n"              # line 3 bad timestamp
        + "E3,2026-11-01T08:01:00Z,alice,999.1.1.1,JO,success\n"    # line 4 bad ip
        + "E4,2026-11-01T08:02:00Z,alice,192.0.2.1,Jordan,success\n"  # line 5 bad country
        + "E5,2026-11-01T08:03:00Z,alice,192.0.2.1,JO,maybe\n"      # line 6 bad outcome
        + "E6,2026-11-01T08:04:00,alice,192.0.2.1,JO,success\n"     # line 7 no timezone
        + "E1,2026-11-01T08:05:00Z,alice,192.0.2.1,JO,success\n"    # line 8 duplicate id
        + "E7,2026-11-01T08:06:00Z,bob,192.0.2.2,JO,failure\n"      # line 9 good
    )
    res = parse_events(p)
    assert res.total_rows == 8
    assert len(res.events) == 2
    assert [e.line for e in res.errors] == [3, 4, 5, 6, 7, 8]
    assert "duplicate" in res.errors[-1].reason


def test_empty_file_and_header_only():
    assert len(parse_events(write_csv("")).events) == 0
    res = parse_events(write_csv(HEADER))
    assert len(res.events) == 0 and res.errors == []


def test_missing_column_raises():
    try:
        parse_events(write_csv("event_id,account\nE1,a\n"))
    except ValueError as exc:
        assert "missing required columns" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_unsorted_rows_are_sorted_and_input_not_modified():
    text = (
        HEADER
        + "E2,2026-11-01T09:00:00Z,a,192.0.2.1,JO,success\n"
        + "E1,2026-11-01T08:00:00Z,a,192.0.2.1,JO,success\n"
    )
    p = write_csv(text)
    res = parse_events(p)
    assert list(res.events["event_id"]) == ["E1", "E2"]
    assert p.read_text(encoding="utf-8") == text


def test_size_limit():
    p = write_csv(HEADER + "E1,2026-11-01T08:00:00Z,a,192.0.2.1,JO,success\n")
    try:
        parse_events(p, max_bytes=10)
    except ValueError as exc:
        assert "larger than the limit" in str(exc)
    else:
        raise AssertionError("expected ValueError")
