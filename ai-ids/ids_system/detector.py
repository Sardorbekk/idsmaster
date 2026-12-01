"""
AI detector: the hybrid model from Week 2 (XGBoost + Autoencoder).

For every network flow it returns:
  - predicted class (Normal, DDoS, DoS, PortScan, ...)
  - confidence of the classifier (0-1)
  - anomaly score from the Autoencoder (1.0 = exactly at the threshold)
  - a short explanation: the 3 features that pushed the decision most (SHAP)
"""
import os
import sys

import joblib
import numpy as np
import pandas as pd
import torch
import xgboost as xgb

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common import NORMAL, log_transform, make_autoencoder  # noqa: E402


class HybridDetector:
    def __init__(self, models_dir="models"):
        b = joblib.load(os.path.join(models_dir, "hybrid.joblib"))
        self.xgb = b["xgb"]
        self.classes = list(b["classes"])
        self.features = list(b["features"])
        self.scaler = b["ae_scaler"]
        self.threshold = float(b["ae_threshold"])
        self.ae = make_autoencoder(len(self.features))
        self.ae.load_state_dict(torch.load(os.path.join(models_dir, "autoencoder.pt"),
                                           weights_only=True))
        self.ae.eval()
        self.normal_idx = self.classes.index(NORMAL)

    @torch.no_grad()
    def anomaly_score(self, X: pd.DataFrame) -> np.ndarray:
        Z = np.clip(self.scaler.transform(log_transform(X)), -10, 10).astype(np.float32)
        t = torch.from_numpy(Z)
        err = ((self.ae(t) - t) ** 2).mean(dim=1).numpy()
        return err / self.threshold

    def explain(self, X: pd.DataFrame, class_idx: np.ndarray, top=3):
        contrib = self.xgb.get_booster().predict(xgb.DMatrix(X), pred_contribs=True)
        out = []
        for i, k in enumerate(class_idx):
            s = contrib[i, k, :-1]
            order = np.argsort(-s)[:top]
            out.append("; ".join(f"{self.features[j]} = {X.iloc[i, j]:,.0f}"
                                 for j in order if s[j] > 0))
        return out

    def analyze(self, flows: pd.DataFrame, explain=True) -> pd.DataFrame:
        X = flows[self.features]
        proba = self.xgb.predict_proba(X)
        pred = proba.argmax(axis=1)
        score = self.anomaly_score(X)
        res = pd.DataFrame({
            "predicted": np.array(self.classes)[pred],
            "confidence": proba.max(axis=1),
            "attack_probability": 1.0 - proba[:, self.normal_idx],
            "anomaly_score": score,
        }, index=flows.index)
        if explain:
            res["why"] = ""
            flagged = (pred != self.normal_idx) | (score > 1.0)
            if flagged.any():
                # for anomalies, explain the most likely attack class
                p = proba[flagged].copy()
                p[:, self.normal_idx] = -1
                k = np.where(pred[flagged] != self.normal_idx, pred[flagged], p.argmax(axis=1))
                res.loc[flagged, "why"] = self.explain(X[flagged], k)
        return res
