# Architecture
```mermaid
flowchart LR
  G[generator] --> E[(events.csv)]
  G --> T[(ground_truth.csv)]
  E --> P[parser] --> F[window features] --> S[time split]
  S --> R[rule baseline]
  S --> M[Isolation Forest]
  R --> X[explain]
  M --> X --> O[report.html + alerts.csv]
  T -. evaluation only .-> O
```
Modules: `generator`, `parser`, `features`, `rules`, `model`, `evaluate`, `explain`, `report`, `pipeline`, `cli`. Each stage is a small pure function that can be tested alone.

**Complexity:** sorting events is O(n log n); grouping with hash maps is O(n); a naive pairwise scan of events would be O(n squared).

**Trade-offs**
1. Fixed 10-minute buckets (`floor`) are simple and fast but an attack can straddle a boundary (impossible travel is injected inside one bucket); sliding windows would fix this at higher cost.
2. Labels are joined to windows only after features are built, so they cannot leak into the features.
See [ADR 0001](adr/0001-isolation-forest.md).
