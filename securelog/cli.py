"""Command line: python -m securelog generate | analyze"""
from __future__ import annotations

import argparse
import json

from .generator import generate
from .pipeline import run_analysis


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="securelog", description="Detect suspicious sign-in activity.")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="create synthetic logs with injected attacks")
    g.add_argument("--out", default="data", help="output folder (default: data)")
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--accounts", type=int, default=50)

    a = sub.add_parser("analyze", help="analyze a log and write report.html + alerts.csv")
    a.add_argument("--input", required=True, help="events CSV")
    a.add_argument("--out", default="report", help="output folder (default: report)")
    a.add_argument("--truth", help="ground_truth.csv (optional; enables tuning and evaluation)")
    a.add_argument("--seed", type=int, default=42)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "generate":
        ev, gt = generate(args.out, seed=args.seed, n_accounts=args.accounts)
        print(f"wrote {ev} and {gt}")
        return 0
    try:
        summary = run_analysis(args.input, args.out, truth_path=args.truth, seed=args.seed)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 2
    print(json.dumps(summary, indent=2))
    return 0
