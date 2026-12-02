"""Strict CSV parser: validates every row, reports bad rows with line numbers, keeps going.
The raw input file is only read, never modified."""
from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

REQUIRED = ["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"]
OUTCOMES = {"success", "failure"}
MAX_BYTES = 50 * 1024 * 1024
_COUNTRY = re.compile(r"^[A-Z]{2}$")


@dataclass
class ParseError:
    line: int
    reason: str


@dataclass
class ParseResult:
    events: pd.DataFrame
    errors: list = field(default_factory=list)
    total_rows: int = 0


def _empty() -> pd.DataFrame:
    df = pd.DataFrame(columns=REQUIRED)
    df["timestamp"] = pd.to_datetime(pd.Series([], dtype="object"), utc=True)
    return df


def _parse_ts(value: str) -> datetime:
    ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if ts.tzinfo is None:
        raise ValueError("timestamp has no timezone (use UTC, e.g. 2026-11-01T08:00:00Z)")
    return ts.astimezone(timezone.utc)


def _validate(row: dict) -> dict:
    for col in REQUIRED:
        value = row.get(col)
        if value is None or not str(value).strip():
            raise ValueError(f"missing value for '{col}'")
    ts = _parse_ts(row["timestamp_utc"])
    ipaddress.ip_address(row["source_ip"].strip())
    if not _COUNTRY.match(row["country"].strip()):
        raise ValueError("country must be 2 uppercase letters")
    outcome = row["outcome"].strip()
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {sorted(OUTCOMES)}")
    if len(row["account"]) > 128:
        raise ValueError("account name longer than 128 characters")
    return {
        "event_id": row["event_id"].strip(),
        "timestamp": ts,
        "account": row["account"].strip(),
        "source_ip": row["source_ip"].strip(),
        "country": row["country"].strip(),
        "outcome": outcome,
    }


def parse_events(path, max_bytes: int = MAX_BYTES) -> ParseResult:
    p = Path(path)
    if p.stat().st_size > max_bytes:
        raise ValueError(f"input file is larger than the limit of {max_bytes} bytes")
    good, errors, seen, total = [], [], set(), 0
    with p.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            return ParseResult(_empty(), [ParseError(0, "file is empty")], 0)
        missing = [c for c in REQUIRED if c not in reader.fieldnames]
        if missing:
            raise ValueError(f"missing required columns: {missing}")
        for row in reader:
            total += 1
            line = reader.line_num
            try:
                if None in row:
                    raise ValueError("too many fields in row")
                clean = _validate(row)
                if clean["event_id"] in seen:
                    raise ValueError(f"duplicate event_id {clean['event_id']}")
                seen.add(clean["event_id"])
                good.append(clean)
            except (ValueError, TypeError, AttributeError) as exc:
                errors.append(ParseError(line, str(exc)))
    if not good:
        return ParseResult(_empty(), errors, total)
    df = pd.DataFrame(good)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)  # handles unsorted rows
    return ParseResult(df, errors, total)
