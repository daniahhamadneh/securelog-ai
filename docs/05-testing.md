# Testing
Strategy: unit tests per stage plus end-to-end pipeline tests. Run: `python -m pytest -q` (17 tests). CI: `.github/workflows/ci.yml`.

| Requirement | Test |
|---|---|
| FR-02 | `test_parser.py::test_bad_rows_reported_...` |
| FR-03 / NFR-03 | `test_model_smoke_and_reproducible_metrics` |
| NFR-02 | `test_script_tag_in_account_name_is_plain_text`, `test_script_account_through_full_pipeline_...` |
| Hand-checked features (20 events) | `test_features.py::test_hand_checked_counts` |
| Window boundaries (09:09:59 vs 09:10:00) | `test_window_boundary_cases` |

Known failures: none.Latest passing CI run: 
https://github.com/daniahhamadneh/securelog-ai/actions/runs/46987477796
