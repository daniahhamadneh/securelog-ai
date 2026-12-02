import json
import tempfile
from pathlib import Path

from securelog.generator import generate
from securelog.pipeline import run_analysis
from securelog.report import render_report, write_alerts_csv

from helpers import HEADER, write_csv


def _ctx(account):
    return {
        "source": "x.csv", "total_rows": 1, "valid_events": 1, "errors": [], "n_windows": 1, "n_alerts": 1,
        "threshold": None, "note": "", "split_info": {}, "results": {},
        "alerts": [{"rank": 1, "account": account, "window_start": "t", "split": "train", "rule_flag": True, "model_score": 0.5, "evidence": account}],
    }


def test_script_tag_in_account_name_is_plain_text():
    html = render_report(_ctx("<script>alert(1)</script>"))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_csv_formula_injection_is_neutralized():
    import pandas as pd
    out = Path(tempfile.mkdtemp()) / "a.csv"
    write_csv_df = pd.DataFrame({"account": ["=cmd()", "bob"]})
    write_alerts_csv(write_csv_df, out)
    assert out.read_text().splitlines()[1] == "'=cmd()"


def test_script_account_through_full_pipeline_and_bad_rows_do_not_crash():
    rows = HEADER
    for i in range(1, 80):
        rows += f"E{i},2026-11-{1 + i // 6:02d}T08:{i % 60:02d}:00Z,<script>x</script>,192.0.2.1,JO,success\n"
    rows += "BROKEN LINE\n"
    p = write_csv(rows)
    out = Path(tempfile.mkdtemp())
    summary = run_analysis(p, out)
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<script>x</script>" not in html
    assert summary["bad_rows"] == 1


def test_empty_file_runs():
    out = Path(tempfile.mkdtemp())
    summary = run_analysis(write_csv(""), out)
    assert summary["n_alerts"] == 0 and (out / "report.html").exists()


def test_generator_is_deterministic():
    a, b = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
    generate(a, seed=7)
    generate(b, seed=7)
    assert (a / "events.csv").read_bytes() == (b / "events.csv").read_bytes()
    assert "is_attack" not in (a / "events.csv").read_text().splitlines()[0]


def test_labels_never_in_features():
    from securelog.features import FEATURES
    assert not {"scenario", "is_attack"} & set(FEATURES)


def test_model_smoke_and_reproducible_metrics():
    d = Path(tempfile.mkdtemp())
    ev, gt = generate(d, seed=42)
    r1 = run_analysis(ev, d / "r1", truth_path=gt, seed=42)
    r2 = run_analysis(ev, d / "r2", truth_path=gt, seed=42)
    assert r1["results"] == r2["results"]
    assert set(r1["results"]) == {"Threshold rule (baseline)", "Isolation Forest"}
    assert r1["results"]["Isolation Forest"]["f1"] > r1["results"]["Threshold rule (baseline)"]["f1"]
    assert (d / "r1" / "model.joblib").exists() and (d / "r1" / "alerts.csv").exists()
    assert json.loads((d / "r1" / "metrics.json").read_text())["split_info"]["test"]["first_day"] == "2026-11-11"
