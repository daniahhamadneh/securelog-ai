# CLI
```
python -m securelog generate [--out data] [--seed 42] [--accounts 50]
python -m securelog analyze --input events.csv [--truth ground_truth.csv] [--out report] [--seed 42]
```
`generate` writes `events.csv` and `ground_truth.csv`. `analyze` writes `report.html`, `alerts.csv`, `metrics.json`, `model.joblib` into `--out`.
Without `--truth` no evaluation is possible and the threshold is the 99.5th percentile of training scores. Exit code 2 on unreadable or invalid input.
