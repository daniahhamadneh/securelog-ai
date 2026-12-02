"""End-to-end run: parse -> features -> split -> rule + model -> evaluate -> report."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from .evaluate import metrics
from .explain import build_baselines, explain_row
from .features import FEATURES, build_windows, label_windows, split_by_time
from .model import anomaly_score, choose_threshold, save_model, train_model
from .parser import MAX_BYTES, parse_events
from .report import render_report, write_alerts_csv
from .rules import apply_rule

MIN_TRAIN_WINDOWS = 20
MAX_ALERTS_IN_REPORT = 100
MAX_ERRORS_IN_REPORT = 50


def run_analysis(input_path, out_dir, truth_path=None, seed: int = 42, max_bytes: int = MAX_BYTES) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    parsed = parse_events(input_path, max_bytes)
    windows = build_windows(parsed.events)
    windows, split_info = split_by_time(windows)
    has_truth = truth_path is not None
    if has_truth and len(windows):
        windows = label_windows(parsed.events, pd.read_csv(truth_path), windows)

    note, threshold, model, results = "", None, None, {}
    if len(windows):
        rule_flag, rule_reason = apply_rule(windows)
        windows["rule_flag"], windows["rule_reason"] = rule_flag, rule_reason
    else:
        windows["rule_flag"], windows["rule_reason"] = pd.Series(dtype=bool), pd.Series(dtype=str)

    train = windows[windows["split"] == "train"] if len(windows) else windows
    if len(train) >= MIN_TRAIN_WINDOWS:
        model = train_model(train, random_state=seed)
        windows["model_score"] = anomaly_score(model, windows)
        fallback = float(np.quantile(windows.loc[train.index, "model_score"], 0.995))
        val = windows[windows["split"] == "validation"]
        if has_truth and len(val):
            threshold = choose_threshold(val["model_score"].to_numpy(), val["is_attack"].to_numpy(), fallback)
        else:
            threshold = fallback
            note = "No ground truth given: threshold set to the 99.5th percentile of training scores."
        windows["model_flag"] = windows["model_score"] >= threshold
        save_model(out / "model.joblib", model, threshold, split_info)
    else:
        windows["model_score"], windows["model_flag"] = np.nan, False
        note = "Not enough training windows for the model; showing rule-only results."

    test = windows[windows["split"] == "test"] if len(windows) else windows
    if has_truth and len(test):
        results["Threshold rule (baseline)"] = metrics(test["is_attack"], test["rule_flag"])
        if model is not None:
            results["Isolation Forest"] = metrics(test["is_attack"], test["model_flag"])

    # ranked alerts with evidence
    alerts = windows[windows["rule_flag"] | windows["model_flag"]].copy() if len(windows) else windows.copy()
    if len(alerts):
        sort_col = "model_score" if model is not None else "failures"
        alerts = alerts.sort_values(sort_col, ascending=False).reset_index(drop=True)
        per_acct, gmed, scale = build_baselines(train)
        ev = []
        for _, row in alerts.iterrows():
            parts = []
            if row["rule_flag"]:
                parts.append(f"rule: {row['rule_reason']}")
            parts.append(explain_row(row, per_acct, gmed, scale))
            ev.append("needs review | " + " | ".join(parts))
        alerts["evidence"] = ev
        alerts["rank"] = alerts.index + 1
        alerts["window_start"] = alerts["window_start"].dt.strftime("%Y-%m-%d %H:%M")
        alerts["model_score"] = alerts["model_score"].round(4)
    cols = ["rank", "account", "window_start", "split", "rule_flag", "model_flag", "model_score", "evidence"]
    if has_truth:
        cols += ["scenario"]
    alerts_out = alerts[cols] if len(alerts) else pd.DataFrame(columns=cols)
    write_alerts_csv(alerts_out, out / "alerts.csv")

    context = {
        "source": Path(input_path).name,
        "total_rows": parsed.total_rows,
        "valid_events": len(parsed.events),
        "errors": parsed.errors[:MAX_ERRORS_IN_REPORT],
        "n_windows": len(windows),
        "n_alerts": len(alerts_out),
        "threshold": threshold,
        "note": note,
        "split_info": split_info,
        "results": results,
        "alerts": alerts_out.head(MAX_ALERTS_IN_REPORT).to_dict("records"),
    }
    (out / "report.html").write_text(render_report(context), encoding="utf-8")
    (out / "metrics.json").write_text(
        json.dumps({"split_info": split_info, "threshold": threshold, "results": results, "features": FEATURES, "bad_rows": len(parsed.errors)}, indent=2),
        encoding="utf-8",
    )
    return {"results": results, "split_info": split_info, "threshold": threshold, "n_alerts": len(alerts_out), "bad_rows": len(parsed.errors), "out_dir": str(out)}
