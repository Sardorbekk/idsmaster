"""Namoyish paneli uchun model chiqishlarini oldindan hisoblab saqlaydi.

Panel (dashboard) TensorFlow'siz ishlashi uchun DNN ehtimollari va avtoenkoder xatolari
KDDTest+ ning har bir yozuvi uchun bir marta hisoblanadi va `models/demo_scores_full.npz`
fayliga yoziladi (~0.5 MB). Shu tufayli panelni Streamlit Community Cloud kabi kichik
serverlarga ham joylash mumkin.

    python experiments/export_demo_scores.py
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

from aiqalqon.data import load_nsl  # noqa: E402
from aiqalqon.detector import HybridDetector  # noqa: E402


def main(feature_set="full", data="data/KDDTest+.txt", out="models/demo_scores_full.npz"):
    det = HybridDetector("models", feature_set)
    df = load_nsl(data)
    proba, err = [], []
    for s in range(0, len(df), 2048):
        p, e = det.score(det.prep.transform(df.iloc[s:s + 2048]))
        proba.append(p)
        err.append(e)
    proba = np.vstack(proba).astype(np.float32)
    err = np.concatenate(err).astype(np.float32)
    np.savez_compressed(out, proba=proba, err=err, n=len(df))
    print(f"Saqlandi: {out} ({len(df)} yozuv, {os.path.getsize(out) / 1e6:.2f} MB)")


if __name__ == "__main__":
    main()
