"""Evidence for every alert: compare each feature with the account's normal value."""
from __future__ import annotations

import pandas as pd

from .features import FEATURES


def build_baselines(train: pd.DataFrame):
    per_account = train.groupby("account")[FEATURES].median() if len(train) else pd.DataFrame(columns=FEATURES)
    global_median = train[FEATURES].median() if len(train) else pd.Series(0, index=FEATURES)
    scale = train[FEATURES].std().fillna(0).clip(lower=1.0) if len(train) else pd.Series(1.0, index=FEATURES)
    return per_account, global_median, scale


def explain_row(row, per_account, global_median, scale, top: int = 3) -> str:
    usual = per_account.loc[row["account"]] if row["account"] in per_account.index else global_median
    dev = {f: (row[f] - usual[f]) / scale[f] for f in FEATURES if row[f] > usual[f]}
    parts = [f"{f}: {int(row[f])} (usual median {usual[f]:g})" for f in sorted(dev, key=dev.get, reverse=True)[:top]]
    return "; ".join(parts) if parts else "no feature above the account's normal"
