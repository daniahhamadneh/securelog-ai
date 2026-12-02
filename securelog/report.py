"""HTML report (Jinja2 with autoescape: every log value is escaped) and CSV output."""
from __future__ import annotations

from pathlib import Path

import pandas as pd
from jinja2 import Environment, FileSystemLoader

TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_report(context: dict) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)
    return env.get_template("report.html").render(**context)


def _csv_safe(value):
    """Neutralize spreadsheet formula injection (=, +, -, @ at the start of a text cell)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def write_alerts_csv(alerts: pd.DataFrame, path) -> None:
    safe = alerts.copy()
    for col in safe.select_dtypes(include="object").columns:
        safe[col] = safe[col].map(_csv_safe)
    safe.to_csv(path, index=False)
