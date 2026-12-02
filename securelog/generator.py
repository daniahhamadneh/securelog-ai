"""Reproducible synthetic authentication-log generator with injected attacks.

Only reserved documentation IP ranges (RFC 5737) are used:
  192.0.2.0/24 and 198.51.100.0/24  -> normal users
  203.0.113.0/24                    -> attackers
Ground-truth labels are written to a SEPARATE file so they can never leak
into the features.
"""
from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 11, 1, tzinfo=timezone.utc)
N_DAYS = 14
USER_COUNTRIES = ["JO", "SA", "AE", "EG", "DE", "US", "GB"]
ATTACK_COUNTRIES = ["RU", "CN", "BR", "NG"]

# scenario -> days (1-based). Days 1-7 train, 8-10 validation, 11-14 test.
SCHEDULE = {
    "brute_force": [5, 9, 12, 14],
    "password_spraying": [6, 10, 13],
    "impossible_travel": [8, 11, 14],
    "success_after_failures": [9, 11, 13],
}


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_accounts(rng: random.Random, n: int):
    accounts = []
    for i in range(n):
        net = rng.choice(["192.0.2", "198.51.100"])
        ips = [f"{net}.{rng.randint(1, 199)}" for _ in range(rng.choice([1, 2]))]
        start = rng.randint(6, 8)
        accounts.append(
            {
                "name": f"user{i:02d}",
                "country": rng.choice(USER_COUNTRIES),
                "ips": ips,
                "work_start": start,
                "work_end": start + rng.randint(6, 8),
                "logins": rng.randint(2, 5),
            }
        )
    return accounts


def _attacker_ip(rng: random.Random) -> str:
    return f"203.0.113.{rng.randint(1, 254)}"


def _normal_events(rng, accounts):
    events = []
    for day in range(N_DAYS):
        base = START + timedelta(days=day)
        weekend = base.weekday() >= 5
        for a in accounts:
            if weekend and rng.random() > 0.15:
                continue
            for _ in range(a["logins"]):
                secs = rng.uniform(a["work_start"] * 3600, a["work_end"] * 3600)
                ts = base + timedelta(seconds=secs)
                ip = rng.choice(a["ips"])
                # occasional forgotten password: 2-4 failures, then success
                if rng.random() < 0.03:
                    for k in range(rng.randint(2, 4)):
                        events.append(
                            (ts + timedelta(seconds=15 * k), a["name"], ip, a["country"], "failure", "normal", 0)
                        )
                    ts += timedelta(seconds=75)
                outcome = "failure" if rng.random() < 0.02 else "success"
                events.append((ts, a["name"], ip, a["country"], outcome, "normal", 0))
    return events


def _attack_events(rng, accounts):
    events = []
    names = [a["name"] for a in accounts]
    for scenario, days in SCHEDULE.items():
        for day in days:
            base = START + timedelta(days=day - 1, hours=rng.randint(0, 23), minutes=rng.randrange(0, 60, 10))
            atk_ip, atk_c = _attacker_ip(rng), rng.choice(ATTACK_COUNTRIES)
            victim = rng.choice(accounts)
            if scenario == "brute_force":
                for k in range(60):
                    ts = base + timedelta(seconds=8 * k)
                    events.append((ts, victim["name"], atk_ip, atk_c, "failure", scenario, 1))
            elif scenario == "password_spraying":
                targets = rng.sample(names, 30)
                for k, name in enumerate(targets):
                    ts = base + timedelta(seconds=30 * k)
                    events.append((ts, name, atk_ip, atk_c, "failure", scenario, 1))
            elif scenario == "impossible_travel":
                events.append((base + timedelta(minutes=2), victim["name"], victim["ips"][0], victim["country"], "success", scenario, 1))
                far = rng.choice([c for c in ATTACK_COUNTRIES if c != victim["country"]])
                events.append((base + timedelta(minutes=7), victim["name"], atk_ip, far, "success", scenario, 1))
            elif scenario == "success_after_failures":
                for k in range(8):
                    events.append((base + timedelta(seconds=30 * k), victim["name"], atk_ip, atk_c, "failure", scenario, 1))
                events.append((base + timedelta(minutes=5), victim["name"], atk_ip, atk_c, "success", scenario, 1))
    return events


def generate(out_dir, seed: int = 42, n_accounts: int = 50):
    """Write events.csv and ground_truth.csv into out_dir. Returns (events_path, truth_path)."""
    rng = random.Random(seed)
    accounts = _make_accounts(rng, n_accounts)
    rows = _normal_events(rng, accounts) + _attack_events(rng, accounts)
    rows.sort(key=lambda r: (r[0], r[1]))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ev_path, gt_path = out / "events.csv", out / "ground_truth.csv"
    with ev_path.open("w", newline="", encoding="utf-8") as fe, gt_path.open("w", newline="", encoding="utf-8") as fg:
        we, wg = csv.writer(fe), csv.writer(fg)
        we.writerow(["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"])
        wg.writerow(["event_id", "scenario", "is_attack"])
        for n, (ts, acct, ip, country, outcome, scenario, is_attack) in enumerate(rows, 1):
            eid = f"E{n:06d}"
            we.writerow([eid, _fmt(ts), acct, ip, country, outcome])
            wg.writerow([eid, scenario, is_attack])
    return ev_path, gt_path
