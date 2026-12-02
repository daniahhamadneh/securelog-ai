# SecureLog AI

A command-line analyzer that reads authentication logs, groups events per account into 10-minute windows, flags suspicious activity with a transparent rule **and** an Isolation Forest, and writes an HTML report plus a ranked CSV where every alert shows its evidence.

## Features
- Reproducible log generator: 14 days, 50 accounts, 4 attacks (brute force, password spraying, impossible travel, success after many failures)
- Strict parser: bad rows reported with line numbers, run never crashes
- Window features incl. a per-source view that catches password spraying
- Rule baseline vs Isolation Forest, compared on an unseen time period
- Safe output: Jinja2 autoescape, CSV formula-injection guard, input size limit

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m securelog generate --out data
python -m securelog analyze --input data/events.csv --truth data/ground_truth.csv --out report/
```
Open `report/report.html` and `report/alerts.csv`.

## Running tests
`python -m pytest -q` (runs on every push in GitHub Actions)

## Results (seed 42, test period 2026-11-11 to 2026-11-14, 532 windows, 36 attack windows)
| Detector | Precision | Recall | F1 |
|---|---|---|---|
| Threshold rule | 1.000 | 0.111 | 0.200 |
| Isolation Forest | 0.655 | 1.000 | 0.791 |

Details and honest limitations: [docs/03-data-and-model.md](docs/03-data-and-model.md).

## Limitations
Synthetic data only; window-level metrics are dominated by password spraying (30 of 36 attack windows); alerts say "needs review", never "attack".

## Documentation
[requirements](docs/01-requirements.md) | [architecture](docs/02-architecture.md) | [data & model](docs/03-data-and-model.md) | [security](docs/04-security.md) | [testing](docs/05-testing.md) | [CLI](docs/06-cli.md) | [operations](docs/07-operations.md) | [user guide](docs/08-user-guide.md) | [AI usage](docs/ai-usage.md)
