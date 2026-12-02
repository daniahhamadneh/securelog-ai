import tempfile
from pathlib import Path

HEADER = "event_id,timestamp_utc,account,source_ip,country,outcome\n"


def write_csv(text: str) -> Path:
    d = Path(tempfile.mkdtemp())
    p = d / "events.csv"
    p.write_text(text, encoding="utf-8")
    return p
