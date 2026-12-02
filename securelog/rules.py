"""Transparent threshold rule (the baseline)."""
from __future__ import annotations

import pandas as pd


def apply_rule(windows: pd.DataFrame, fail_threshold: int = 10, sfa_failures: int = 5):
    """Flag a window with >= fail_threshold failures, or a success after >= sfa_failures failures."""
    r_many = windows["failures"] >= fail_threshold
    r_sfa = (windows["successes"] > 0) & (windows["fails_before_success"] >= sfa_failures)
    flag = r_many | r_sfa
    reason = pd.Series("", index=windows.index)
    reason = reason.mask(r_many, f"{fail_threshold}+ failures in one window")
    reason = reason.mask(r_sfa & ~r_many, f"success after {sfa_failures}+ failures")
    return flag, reason
