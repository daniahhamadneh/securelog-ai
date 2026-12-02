# Data and model
## Dataset card
Synthetic, seed 42. Fields: `event_id, timestamp_utc, account, source_ip, country, outcome`. 2,179 events, 50 accounts, 14 days from 2026-11-01. IPs only from RFC 5737 ranges. Labels (`scenario`, `is_attack`) are in `ground_truth.csv`.

Attacks (days): brute force 5, 9, 12, 14; password spraying 6, 10, 13; impossible travel 8, 11, 14; success after failures 9, 11, 13. Normal noise: 2% random failures and 3% "forgotten password" bursts of 2-4 failures.

## Split (by time, never random)
| Split | Dates | Windows | Attack windows |
|---|---|---|---|
| train | 2026-11-01 to 11-07 | 858 | 31 |
| validation | 2026-11-08 to 11-10 | 354 | 33 |
| test | 2026-11-11 to 11-14 | 532 | 36 |

## Model card
- Features: failures, successes, distinct_sources, distinct_countries, off_hours, max_source_fanout, fails_before_success
- Baseline: 10+ failures in a window, or a success after 5+ failures
- Model: IsolationForest(n_estimators=200, random_state=42). Score = -score_samples (higher = more abnormal). Threshold 0.6645 chosen on validation by best F1.
- Test metrics (windows): rule TP 4 FP 0 FN 32 TN 496 (P 1.0, R 0.111, F1 0.2); model TP 36 FP 19 FN 0 TN 477 (P 0.655, R 1.0, F1 0.791).
- Versions and seed are saved in `model.joblib`.

## Explained mistakes
1. **Rule misses password spraying (30 windows):** one failure per account, never reaches 10. Only the per-source feature exposes it.
2. **Rule misses impossible travel (2 windows):** two successes, no failures, so no rule fires.
3. **Model false positives (19):** the top ones are accounts with 4 failures then 1 success (forgotten password). Looks like an attack start but is benign.
4. **Model false positive, user45 on 2026-11-11 14:00:** 2 successes from 2 different IPs (a user with two usual IPs), unusual only because it is rare.
5. **Recall of 1.0 is optimistic:** 30 of 36 attack windows are spraying windows with a very strong signal; window-level metrics overweight them.

## Limitations
Synthetic data is cleaner than real logs; the threshold was tuned on only 33 attack windows; training contains 31 attack windows (about 3.6%) because "mostly normal" is not "all normal".
