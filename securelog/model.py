"""Isolation Forest detector, threshold selection and model persistence."""
from __future__ import annotations

import platform

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from .features import FEATURES


def train_model(train: pd.DataFrame, random_state: int = 42, n_estimators: int = 200) -> IsolationForest:
    model = IsolationForest(n_estimators=n_estimators, contamination="auto", random_state=random_state)
    return model.fit(train[FEATURES].to_numpy(float))


def anomaly_score(model: IsolationForest, df: pd.DataFrame) -> np.ndarray:
    """Higher = more abnormal. scikit-learn's score_samples is the opposite (lower = more abnormal)."""
    return -model.score_samples(df[FEATURES].to_numpy(float))


def choose_threshold(scores: np.ndarray, y: np.ndarray, fallback: float) -> float:
    """Pick the score threshold with the best F1 on the validation period."""
    y = np.asarray(y).astype(bool)
    if y.sum() == 0 or len(scores) == 0:
        return fallback
    best_t, best_f1 = fallback, -1.0
    for t in np.unique(scores):
        pred = scores >= t
        tp = int((pred & y).sum())
        fp = int((pred & ~y).sum())
        fn = int((~pred & y).sum())
        f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
        if f1 > best_f1:
            best_t, best_f1 = float(t), f1
    return best_t


def save_model(path, model, threshold: float, split_info: dict) -> None:
    joblib.dump(
        {
            "model": model,
            "features": FEATURES,
            "threshold": threshold,
            "split_info": split_info,
            "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__, "numpy": np.__version__, "pandas": pd.__version__},
        },
        path,
    )
