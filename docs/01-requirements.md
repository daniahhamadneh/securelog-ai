# Requirements
**Story:** As an analyst, I want ranked alerts with evidence so that I review the riskiest accounts first.

| ID | Requirement | Acceptance |
|---|---|---|
| FR-01 | One command turns a raw log into `report.html` and `alerts.csv` | `analyze` creates both files |
| FR-02 | Malformed rows are reported with line numbers | `test_bad_rows_reported_...` |
| FR-03 | Rule and model are compared on the same unseen period | report shows precision/recall/F1 for both on days 11-14 |
| FR-04 | Every alert shows evidence vs the account's normal | evidence column, e.g. `failures: 60 (usual median 0)` |
| FR-05 | Generator injects 4 attacks with ground truth in a separate file | `ground_truth.csv`, `test_labels_never_in_features` |
| NFR-01 | 100,000 events analyzed in under 10 s | measured 2.6 s for 97,352 events |
| NFR-02 | A `<script>` in a log field renders as text | `test_script_tag_...` |
| NFR-03 | A fresh install reproduces the same metrics | `test_model_smoke_and_reproducible_metrics` |
