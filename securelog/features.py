"""Window features: per account and per 10-minute window.

Cost: sorting is O(n log n); grouping with a hash map is O(n). A naive pairwise
scan comparing every event with every other event would be O(n^2).
"""
from __future__ import annotations

import math

import numpy as np
import pandas as pd

WINDOW = "10min"
FEATURES = [
    "failures",
    "successes",
    "distinct_sources",
    "distinct_countries",
    "off_hours",
    "max_source_fanout",   # per-source view: most accounts one source IP failed against in the window
    "fails_before_success",
]
KEYS = ["account", "window_start"]
OFF_HOURS = (5, 17)  # UTC hours outside [5, 17) count as off-hours


def add_window(events: pd.DataFrame) -> pd.DataFrame:
    df = events.copy()
    df["window_start"] = df["timestamp"].dt.floor(WINDOW)
    return df


def build_windows(events: pd.DataFrame) -> pd.DataFrame:
    if events.empty:
        return pd.DataFrame(columns=KEYS + FEATURES + ["n_events"])
    df = add_window(events).sort_values("timestamp", kind="stable")
    df["is_fail"] = df["outcome"] == "failure"
    df["is_succ"] = ~df["is_fail"]
    hr = df["timestamp"].dt.hour
    df["off"] = (hr < OFF_HOURS[0]) | (hr >= OFF_HOURS[1])

    fan = (
        df[df["is_fail"]]
        .groupby(["window_start", "source_ip"])["account"]
        .nunique()
        .rename("src_fanout")
        .reset_index()
    )
    df = df.merge(fan, on=["window_start", "source_ip"], how="left")
    df["src_fanout"] = df["src_fanout"].fillna(0)

    df["cum_fail"] = df.groupby(KEYS)["is_fail"].cumsum()
    df["fbs"] = np.where(df["is_succ"], df["cum_fail"], 0)

    out = (
        df.groupby(KEYS)
        .agg(
            failures=("is_fail", "sum"),
            successes=("is_succ", "sum"),
            distinct_sources=("source_ip", "nunique"),
            distinct_countries=("country", "nunique"),
            off_hours=("off", "sum"),
            max_source_fanout=("src_fanout", "max"),
            fails_before_success=("fbs", "max"),
            n_events=("event_id", "count"),
        )
        .reset_index()
    )
    for col in FEATURES + ["n_events"]:
        out[col] = out[col].astype(int)
    return out.sort_values(KEYS).reset_index(drop=True)


def label_windows(events: pd.DataFrame, truth: pd.DataFrame, windows: pd.DataFrame) -> pd.DataFrame:
    """Attach ground truth to windows AFTER features exist. Labels never enter FEATURES."""
    merged = add_window(events).merge(truth, on="event_id", how="left")
    merged["is_attack"] = merged["is_attack"].fillna(0).astype(int)
    merged["scenario"] = merged["scenario"].where(merged["is_attack"] == 1, "normal").fillna("normal")
    lab = (
        merged.groupby(KEYS)
        .agg(is_attack=("is_attack", "max"), scenario=("scenario", lambda s: next((x for x in s if x != "normal"), "normal")))
        .reset_index()
    )
    return windows.merge(lab, on=KEYS, how="left")


def split_by_time(windows: pd.DataFrame):
    """Time-based split: first 50% of days train, next ~21% validation, rest test (14 days -> 7/3/4)."""
    w = windows.copy()
    if w.empty:
        w["split"] = []
        return w, {}
    day0 = w["window_start"].min().normalize()
    w["day"] = (w["window_start"].dt.normalize() - day0).dt.days + 1
    n = int(w["day"].max())
    train_end = math.floor(n * 0.5 + 0.5)
    val_end = math.floor(n * 10 / 14 + 0.5)
    w["split"] = np.where(w["day"] <= train_end, "train", np.where(w["day"] <= val_end, "validation", "test"))
    info = {}
    for name in ["train", "validation", "test"]:
        part = w[w["split"] == name]
        info[name] = {
            "first_day": str((day0 + pd.Timedelta(days=int(part["day"].min()) - 1)).date()) if len(part) else "-",
            "last_day": str((day0 + pd.Timedelta(days=int(part["day"].max()) - 1)).date()) if len(part) else "-",
            "windows": int(len(part)),
        }
    return w, info
