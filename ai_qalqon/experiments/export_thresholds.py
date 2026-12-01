"""Avtoenkoder bo'sag'alarini validatsiya qismidagi normal yozuvlar asosida saqlash.

Bo'sag'a test natijalarini ko'rishdan oldin belgilanadi: normal validatsiya
yozuvlaridagi tiklash xatosining protsentillari (asosiysi - 99-protsentil).

    python experiments/export_thresholds.py
"""
import json
import os

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

PERCENTILES = {"p99_5": 99.5, "p99": 99.0, "p97_5": 97.5, "p95": 95.0, "p90": 90.0}


def thresholds_for(feature_set: str, seed: int = 42) -> dict:
    meta = json.load(open("results/meta.json", encoding="utf-8"))
    yva = np.array(meta["val_y"])
    r = np.load(f"results/runs/{feature_set}_autoencoder_{seed}.npz")
    normal_err = r["val_err"][yva == 0]
    return {k: float(np.percentile(normal_err, q)) for k, q in PERCENTILES.items()}


def main():
    out = {fs: thresholds_for(fs) for fs in ("full", "header")
           if os.path.exists(f"results/runs/{fs}_autoencoder_42.npz")}
    with open("models/thresholds.json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    for fs, t in out.items():
        print(fs, {k: round(v, 6) for k, v in t.items()})
    print("Saqlandi: models/thresholds.json")


if __name__ == "__main__":
    main()
