"""Gibrid qaror mexanizmi: DNN klassifikator + avtoenkoder."""
from __future__ import annotations

import json
import os
import pickle
from dataclasses import asdict, dataclass

import numpy as np

from .data import CLASSES

SEVERITY = {"Normal": "info", "Anomaly": "low", "Probe": "medium",
            "DoS": "high", "R2L": "high", "U2R": "critical"}


@dataclass
class Verdict:
    label: str            # Normal, DoS, Probe, R2L, U2R yoki Anomaly
    is_attack: bool
    confidence: float     # klassifikatorning eng katta ehtimoli
    p_attack: float       # 1 - P(Normal)
    error: float          # avtoenkoderning tiklash xatosi
    anomaly_ratio: float  # xato / bo'sag'a
    detector: str         # classifier, autoencoder, both, none
    severity: str

    def to_dict(self):
        return asdict(self)


def decide(proba: np.ndarray, err: np.ndarray, threshold: float) -> list[Verdict]:
    """Model chiqishlaridan yakuniy qarorlar ro'yxatini tuzadi (vektor ko'rinishida)."""
    cls = proba.argmax(axis=1)
    conf = proba.max(axis=1)
    p_attack = 1.0 - proba[:, 0]
    ratio = err / threshold
    out = []
    for i in range(len(cls)):
        by_clf = cls[i] != 0
        by_ae = ratio[i] > 1.0
        if by_clf:
            label = CLASSES[cls[i]]
            det = "both" if by_ae else "classifier"
        elif by_ae:
            label, det = "Anomaly", "autoencoder"
        else:
            label, det = "Normal", "none"
        sev = SEVERITY[label]
        if label == "Anomaly" and ratio[i] > 3.0:
            sev = "medium"  # me'yordan kuchli chetlanish
        out.append(Verdict(label, label != "Normal", float(conf[i]), float(p_attack[i]),
                           float(err[i]), float(ratio[i]), det, sev))
    return out


class HybridDetector:
    """Saqlangan modellarni yuklaydi, ikki modelni hisoblaydi va qarorlar ro'yxatini qaytaradi."""

    def __init__(self, models_dir: str = "models", feature_set: str = "full",
                 threshold_key: str = "p99"):
        import keras
        import tensorflow as tf

        with open(os.path.join(models_dir, f"preprocessor_{feature_set}.pkl"), "rb") as fh:
            self.prep = pickle.load(fh)
        self.clf = keras.models.load_model(os.path.join(models_dir, f"dnn_{feature_set}.keras"))
        self.ae = keras.models.load_model(
            os.path.join(models_dir, f"autoencoder_{feature_set}.keras"))
        with open(os.path.join(models_dir, "thresholds.json"), encoding="utf-8") as fh:
            self.threshold = float(json.load(fh)[feature_set][threshold_key])
        self.feature_set = feature_set
        sig = [tf.TensorSpec([None, self.prep.n_features], tf.float32)]

        # modellarni graf ko'rinishida to'g'ridan-to'g'ri chaqirish (predict() dan ancha tez)
        @tf.function(input_signature=sig)
        def _run(x):
            p = self.clf(x, training=False)
            r = self.ae(x, training=False)
            return p, tf.reduce_mean(tf.square(r - x), axis=1)

        self._run = _run

    def score(self, X: np.ndarray):
        p, e = self._run(X)
        return p.numpy(), e.numpy()

    def analyze(self, df) -> tuple[list[Verdict], np.ndarray, np.ndarray]:
        X = self.prep.transform(df)
        proba, err = self.score(X)
        return decide(proba, err, self.threshold), proba, err
